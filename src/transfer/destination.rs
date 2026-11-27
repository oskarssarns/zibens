use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::{Dir, OpenOptions, OpenOptionsExt};
use ring::rand::{SecureRandom, SystemRandom};

use crate::protocol::MAX_NAME_BYTES;

const SPACE_RESERVE_MIB: u64 = 64;
const SPACE_RESERVE: u64 = SPACE_RESERVE_MIB * 1024 * 1024;

/// The receiver binds this directory when accepting the invitation. All later
/// writes resolve relative to the same directory, including collision retries.
pub(crate) struct Destination(Dir);

impl Destination {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let dir = Dir::open_ambient_dir(path, cap_std::ambient_authority())?;
        Ok(Self(dir))
    }

    pub(super) fn ensure_space(&self, bytes: u64) -> io::Result<()> {
        let available = self.available_space().map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("Could not check free space in the destination folder. {err}"),
            )
        })?;
        if available
            .checked_sub(SPACE_RESERVE)
            .is_none_or(|space| bytes > space)
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "Not enough space in the destination folder to keep {SPACE_RESERVE_MIB} MiB free."
                ),
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn available_space(&self) -> io::Result<u64> {
        let info = rustix::fs::fstatvfs(&self.0)?;
        Ok(info.f_bavail.saturating_mul(info.f_frsize))
    }

    #[cfg(windows)]
    fn available_space(&self) -> io::Result<u64> {
        windows::available_space(&self.0)
    }

    pub(super) fn stage(&self) -> io::Result<StagedFile<'_>> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, openat};
            let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
            match openat(&self.0, ".", flags, Mode::RUSR | Mode::WUSR) {
                Ok(fd) => {
                    return Ok(StagedFile {
                        destination: self,
                        file: fd.into(),
                        name: None,
                        published: false,
                    });
                }
                Err(
                    rustix::io::Errno::OPNOTSUPP
                    | rustix::io::Errno::ISDIR
                    | rustix::io::Errno::INVAL,
                ) => {}
                Err(err) => return Err(err.into()),
            }
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            self.require_private_directory()?;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::{Foundation::GENERIC_WRITE, Storage::FileSystem::DELETE};
            // DELETE is needed for both handle-relative publication and cleanup.
            // A zero sharing mode protects the staging contents throughout.
            options.access_mode(GENERIC_WRITE | DELETE).share_mode(0);
        }

        let rng = SystemRandom::new();
        for _ in 0..8 {
            let mut nonce = [0u8; 16];
            rng.fill(&mut nonce)
                .map_err(|_| io::Error::other("Could not generate a temporary file name."))?;
            let name = format!(".zibens-{:032x}.part", u128::from_be_bytes(nonce));
            match self.0.open_with(&name, &options) {
                Ok(file) => {
                    return Ok(StagedFile {
                        destination: self,
                        file: file.into_std(),
                        #[cfg(unix)]
                        name: Some(name),
                        published: false,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Could not create a unique temporary file.",
        ))
    }

    #[cfg(unix)]
    fn require_private_directory(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let metadata = self.0.try_clone()?.into_std_file().metadata()?;
        let private =
            metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o022 == 0;
        if !private {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Choose a folder you own that other accounts cannot write to.",
            ));
        }
        #[cfg(target_os = "macos")]
        macos::check_acl(&self.0, metadata.uid())?;
        Ok(())
    }
}

pub(super) struct StagedFile<'a> {
    destination: &'a Destination,
    file: File,
    #[cfg(unix)]
    name: Option<String>,
    published: bool,
}

impl Write for StagedFile<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.destination.ensure_space(bytes.len() as u64)?;
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl StagedFile<'_> {
    pub(super) fn publish(mut self, name: &str, cancelled: &AtomicBool) -> io::Result<()> {
        self.file.sync_all()?;
        for number in 0..=10_000 {
            let target = if number == 0 {
                name.to_owned()
            } else {
                numbered_name(name, number)
            };
            // Cancellation can overlap one atomic publication already in flight.
            if cancelled.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Transfer cancelled before saving.",
                ));
            }
            match self.publish_as(&target) {
                Ok(()) => {
                    self.published = true;
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "No unused numbered file name was available.",
        ))
    }

    #[cfg(unix)]
    fn publish_as(&self, target: &str) -> io::Result<()> {
        let dir = &self.destination.0;
        if let Some(name) = &self.name {
            // The containing directory is owner-controlled for named staging.
            // Both supported Unix kernels provide a no-replace rename.
            return rustix::fs::renameat_with(
                dir,
                name.as_str(),
                dir,
                target,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(Into::into);
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{AtFlags, CWD, linkat};
            use std::os::fd::AsRawFd;
            // /proc/self/fd refers to the exact anonymous inode even without
            // the CAP_DAC_READ_SEARCH privilege required by AT_EMPTY_PATH.
            let source = format!("/proc/self/fd/{}", self.file.as_raw_fd());
            match linkat(CWD, source.as_str(), dir, target, AtFlags::SYMLINK_FOLLOW) {
                Err(rustix::io::Errno::NOENT) => {
                    linkat(&self.file, "", dir, target, AtFlags::EMPTY_PATH)
                }
                result => result,
            }
            .map_err(Into::into)
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("only Linux creates an anonymous staged file")
    }

    #[cfg(windows)]
    fn publish_as(&self, target: &str) -> io::Result<()> {
        windows::rename(&self.file, &self.destination.0, target)
    }
}

impl Drop for StagedFile<'_> {
    fn drop(&mut self) {
        if !self.published {
            #[cfg(unix)]
            if let Some(name) = &self.name {
                let _ = self.destination.0.remove_file(name);
            }
            #[cfg(windows)]
            windows::discard(&self.file);
        }
    }
}

fn numbered_name(name: &str, number: u32) -> String {
    let (stem, extension) = name
        .rfind('.')
        .filter(|&index| index > 0)
        .map(|index| name.split_at(index))
        .unwrap_or((name, ""));
    let suffix = format!(" ({number})");
    let available = MAX_NAME_BYTES - suffix.len();
    let extension = prefix(extension, available - 4);
    let stem = prefix(stem, available - extension.len());
    format!("{stem}{suffix}{extension}")
}

fn prefix(value: &str, max_bytes: usize) -> &str {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
