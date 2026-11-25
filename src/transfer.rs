use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime};

use same_file::Handle;

use crate::protocol::{FileInfo, MAX_FILES, Manifest, Refusal, Signal};

mod destination;
pub(crate) use destination::Destination;

const BUFFER_SIZE: usize = 64 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

struct Source {
    path: PathBuf,
    handle: Handle,
    modified: SystemTime,
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    // Inspect the entry both before and after opening. On Unix a FIFO can
    // replace a regular file between the two operations.
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select ordinary files.",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The selected entry is no longer a regular file.",
        ));
    }
    Ok(file)
}

impl Source {
    fn check(&self, info: &FileInfo) -> io::Result<()> {
        let current = Handle::from_file(open_regular_file(&self.path)?)?;
        let metadata = self.handle.as_file().metadata()?;
        if self.handle != current
            || metadata.len() != info.size
            || metadata.modified()? != self.modified
        {
            return Err(io::Error::other(
                "The selected file was replaced or changed.",
            ));
        }
        Ok(())
    }
}

/// Holds the exact file handles selected by the sender until the offer ends.
pub(crate) struct Selection {
    sources: Vec<Source>,
    manifest: Manifest,
}

impl Selection {
    pub fn open(paths: &[PathBuf]) -> io::Result<Self> {
        if !(1..=MAX_FILES).contains(&paths.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Select between 1 and 128 files.",
            ));
        }
        let mut sources = Vec::with_capacity(paths.len());
        let mut files = Vec::with_capacity(paths.len());
        for (index, path) in paths.iter().enumerate() {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Selected file names must be valid UTF-8.",
                    )
                })?;
            let file = open_regular_file(path)?;
            let metadata = file.metadata()?;
            files.push(FileInfo::new(index, name.to_owned(), metadata.len())?);
            sources.push(Source {
                path: path.clone(),
                handle: Handle::from_file(file)?,
                modified: metadata.modified()?,
            });
        }
        Ok(Self {
            sources,
            manifest: Manifest::new(files)?,
        })
    }

    pub fn files(&self) -> impl Iterator<Item = (&str, u64)> {
        self.manifest
            .files
            .iter()
            .map(|file| (file.name.as_str(), file.size))
    }

    pub fn total_bytes(&self) -> u64 {
        self.manifest.total_size
    }
}

#[derive(Clone, Debug)]
pub struct Progress {
    pub name: String,
    pub file_number: usize,
    pub file_count: usize,
    pub file_bytes: u64,
    pub file_size: u64,
    pub total_bytes: u64,
    pub total_size: u64,
}

impl Progress {
    fn for_file(file: &FileInfo, manifest: &Manifest, previous_bytes: u64) -> Self {
        Self {
            name: file.name.clone(),
            file_number: usize::from(file.id),
            file_count: manifest.files.len(),
            file_bytes: 0,
            file_size: file.size,
            total_bytes: previous_bytes,
            total_size: manifest.total_size,
        }
    }
}

fn copy_bytes(
    reader: &mut impl Read,
    writer: &mut impl Write,
    buffer: &mut [u8],
    mut state: Progress,
    progress: &mut impl FnMut(Progress),
) -> io::Result<()> {
    progress(state.clone());
    let mut previous = Instant::now();
    while state.file_bytes < state.file_size {
        let remaining = state.file_size - state.file_bytes;
        let count = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..count])?;
        writer.write_all(&buffer[..count])?;
        state.file_bytes += count as u64;
        state.total_bytes += count as u64;
        if previous.elapsed() >= PROGRESS_INTERVAL || state.file_bytes == state.file_size {
            progress(state.clone());
            previous = Instant::now();
        }
    }
    Ok(())
}

fn interrupted(saved: usize, count: usize, name: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{saved} of {count} files saved. Transfer stopped during {name}. {error}"),
    )
}

fn unconfirmed(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("Receiver completion unconfirmed. {error}"),
    )
}

pub(crate) fn send(
    stream: &mut (impl Read + Write),
    selection: &mut Selection,
    mut progress: impl FnMut(Progress),
) -> io::Result<String> {
    let manifest = &selection.manifest;
    let count = manifest.files.len();
    manifest.write_to(stream).map_err(|err| {
        io::Error::new(err.kind(), format!("Could not send the file list. {err}"))
    })?;
    let mut buffer = vec![0; BUFFER_SIZE];
    let mut previous_bytes = 0;
    for (index, (file, source)) in manifest
        .files
        .iter()
        .zip(&mut selection.sources)
        .enumerate()
    {
        let state = Progress::for_file(file, manifest, previous_bytes);
        let result = send_file(stream, file, source, &mut buffer, state, &mut progress);
        result.map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "{index} of {count} files confirmed saved. Transfer stopped during {}. {err}",
                    file.name
                ),
            )
        })?;
        previous_bytes += file.size;
    }
    Ok(format!("Receiver confirmed all {count} files saved."))
}

fn send_file(
    stream: &mut (impl Read + Write),
    file: &FileInfo,
    source: &mut Source,
    buffer: &mut [u8],
    state: Progress,
    progress: &mut impl FnMut(Progress),
) -> io::Result<()> {
    source.check(file)?;
    source.handle.as_file_mut().rewind()?;
    Signal::Start.write_to(stream, file.id)?;
    Signal::Ready.expect(stream, file.id)?;
    copy_bytes(source.handle.as_file_mut(), stream, buffer, state, progress)?;
    // Withhold End if the source changed during the copy. A receiver may
    // publish only after it has received both the bytes and this message.
    source.check(file)?;
    Signal::End.write_to(stream, file.id).map_err(unconfirmed)?;
    match Signal::read_from(stream, file.id).map_err(unconfirmed)? {
        Signal::Saved => Ok(()),
        Signal::Failed(reason) => Err(io::Error::other(reason.description())),
        _ => Err(unconfirmed(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid receipt.",
        ))),
    }
}

pub(crate) fn receive(
    stream: &mut (impl Read + Write),
    destination: &Destination,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(Progress),
) -> io::Result<String> {
    let manifest = Manifest::read_from(stream).map_err(|err| {
        let _ = Signal::Failed(Refusal::from_error(&err)).write_to(stream, 0);
        io::Error::new(err.kind(), format!("No files saved. {err}"))
    })?;
    let count = manifest.files.len();
    let mut buffer = vec![0; BUFFER_SIZE];
    let mut previous_bytes = 0;
    for (index, file) in manifest.files.iter().enumerate() {
        let state = Progress::for_file(file, &manifest, previous_bytes);
        receive_file(
            stream,
            file,
            destination,
            cancelled,
            &mut buffer,
            state,
            &mut progress,
        )
        .map_err(|err| {
            let _ = Signal::Failed(Refusal::from_error(&err)).write_to(stream, file.id);
            interrupted(index, count, &file.name, err)
        })?;
        previous_bytes += file.size;
        if let Err(err) = Signal::Saved.write_to(stream, file.id) {
            let saved = index + 1;
            let message = format!(
                "{saved} of {count} files saved. Could not send the receipt for {}. {err}",
                file.name
            );
            return if saved == count {
                Ok(message)
            } else {
                Err(io::Error::new(err.kind(), message))
            };
        }
    }
    Ok(format!("All {count} files saved."))
}

fn receive_file(
    stream: &mut (impl Read + Write),
    file: &FileInfo,
    destination: &Destination,
    cancelled: &AtomicBool,
    buffer: &mut [u8],
    state: Progress,
    progress: &mut impl FnMut(Progress),
) -> io::Result<()> {
    Signal::Start.expect(stream, file.id)?;
    let mut temporary = destination.stage()?;
    Signal::Ready.write_to(stream, file.id)?;
    copy_bytes(stream, &mut temporary.file, buffer, state, progress)?;
    Signal::End.expect(stream, file.id)?;
    temporary.file.sync_all()?;
    temporary.publish(&file.name, cancelled)
}
