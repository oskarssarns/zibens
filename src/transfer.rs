use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use same_file::Handle;
use tempfile::{Builder, NamedTempFile};

use crate::protocol::{FileInfo, MAX_FILES, MAX_NAME_BYTES, Manifest, Refusal, Signal};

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
pub struct Selection {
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

pub fn send(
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

pub fn receive(
    stream: &mut (impl Read + Write),
    destination: &Path,
    mut progress: impl FnMut(Progress),
) -> io::Result<String> {
    let manifest = Manifest::read_from(stream).map_err(|err| {
        let _ = Signal::Failed(Refusal::from_error(&err)).write_to(stream, 0);
        io::Error::new(err.kind(), format!("No files saved. {err}"))
    })?;
    let count = manifest.files.len();
    let destination = fs::canonicalize(destination).map_err(|err| {
        let _ = Signal::Failed(Refusal::from_error(&err)).write_to(stream, 0);
        interrupted(0, count, "destination selection", err)
    })?;
    let mut buffer = vec![0; BUFFER_SIZE];
    let mut previous_bytes = 0;
    for (index, file) in manifest.files.iter().enumerate() {
        let state = Progress::for_file(file, &manifest, previous_bytes);
        receive_file(
            stream,
            file,
            &destination,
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
    destination: &Path,
    buffer: &mut [u8],
    state: Progress,
    progress: &mut impl FnMut(Progress),
) -> io::Result<()> {
    Signal::Start.expect(stream, file.id)?;
    let mut temporary = Builder::new()
        .prefix(".zibens-")
        .suffix(".part")
        .tempfile_in(destination)?;
    Signal::Ready.write_to(stream, file.id)?;
    copy_bytes(stream, temporary.as_file_mut(), buffer, state, progress)?;
    Signal::End.expect(stream, file.id)?;
    temporary.as_file().sync_all()?;
    publish(temporary, destination, &file.name)
}

fn publish(mut temporary: NamedTempFile, destination: &Path, name: &str) -> io::Result<()> {
    // Each attempt is a no-overwrite operation, even if another application
    // creates the same name while the transfer is in progress.
    for number in 0..=10_000 {
        let target = if number == 0 {
            name.to_owned()
        } else {
            numbered_name(name, number)
        };
        match temporary.persist_noclobber(destination.join(target)) {
            Ok(_) => return Ok(()),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => temporary = err.file,
            Err(err) => return Err(err.error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "No unused numbered file name was available.",
    ))
}

fn numbered_name(name: &str, number: u32) -> String {
    let (stem, extension) = name
        .rfind('.')
        .filter(|&index| index > 0)
        .map(|index| name.split_at(index))
        .unwrap_or((name, ""));
    let suffix = format!(" ({number})");
    let available = MAX_NAME_BYTES - suffix.len();
    // Reserve room for at least one UTF-8 scalar of the original stem.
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
