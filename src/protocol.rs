use std::io::{self, Read, Write};

// All integers on the wire are big-endian. After the manifest, each file is
// Start → Ready → exactly size raw bytes → End → Saved, with the same file ID.
const PREAMBLE: &[u8; 4] = b"ZBF\x01";
pub(crate) const MAX_FILES: usize = 128;
pub(crate) const MAX_NAME_BYTES: usize = 255;
const MAX_MANIFEST_BYTES: usize = 2 + MAX_FILES * (2 + 8 + 2 + MAX_NAME_BYTES);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_bytes<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[derive(Debug)]
pub(crate) struct FileInfo {
    pub id: u16,
    pub name: String,
    pub size: u64,
}

impl FileInfo {
    pub(crate) fn new(index: usize, name: String, size: u64) -> io::Result<Self> {
        if index >= MAX_FILES || !valid_name(&name) {
            return Err(invalid("The file name is unsupported on this device."));
        }
        Ok(Self {
            id: (index + 1) as u16,
            name,
            size,
        })
    }
}

fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || matches!(name, "." | "..")
        || name.contains(['/', '\\']) || name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return false;
    }
    #[cfg(windows)]
    {
        // Windows recognizes these devices even with an extension, and also
        // interprets a colon as an alternate data stream.
        if name.ends_with(['.', ' ']) || name.contains(['<', '>', ':', '"', '|', '?', '*']) {
            return false;
        }
        let device = name
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        if matches!(
            device.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) {
            return false;
        }
        if let Some(number) = device
            .strip_prefix("COM")
            .or_else(|| device.strip_prefix("LPT"))
        {
            if matches!(
                number,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            ) {
                return false;
            }
        }
    }
    true
}

#[derive(Debug)]
pub(crate) struct Manifest {
    pub files: Vec<FileInfo>,
    pub total_size: u64,
}

impl Manifest {
    pub fn new(files: Vec<FileInfo>) -> io::Result<Self> {
        if !(1..=MAX_FILES).contains(&files.len()) {
            return Err(invalid("Select between 1 and 128 files."));
        }
        let total_size = files
            .iter()
            .try_fold(0u64, |sum, file| sum.checked_add(file.size))
            .ok_or_else(|| invalid("The total size of the selection is too large."))?;
        Ok(Self { files, total_size })
    }

    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        let mut body = Vec::new();
        body.extend_from_slice(&(self.files.len() as u16).to_be_bytes());
        for file in &self.files {
            body.extend_from_slice(&file.id.to_be_bytes());
            body.extend_from_slice(&file.size.to_be_bytes());
            body.extend_from_slice(&(file.name.len() as u16).to_be_bytes());
            body.extend_from_slice(file.name.as_bytes());
        }
        writer.write_all(PREAMBLE)?;
        writer.write_all(&(body.len() as u32).to_be_bytes())?;
        writer.write_all(&body)
    }

    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        if &read_bytes::<4>(reader)? != PREAMBLE {
            return Err(invalid("Unsupported file transfer version."));
        }
        let length = u32::from_be_bytes(read_bytes(reader)?) as usize;
        if !(2..=MAX_MANIFEST_BYTES).contains(&length) {
            return Err(invalid("Invalid file manifest size."));
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let mut input = body.as_slice();
        let count = u16::from_be_bytes(read_bytes(&mut input)?) as usize;
        if !(1..=MAX_FILES).contains(&count) {
            return Err(invalid("Invalid number of files in the manifest."));
        }
        let mut files = Vec::with_capacity(count);
        for index in 0..count {
            let id = u16::from_be_bytes(read_bytes(&mut input)?);
            let size = u64::from_be_bytes(read_bytes(&mut input)?);
            let name_len = u16::from_be_bytes(read_bytes(&mut input)?) as usize;
            if id as usize != index + 1 || name_len > MAX_NAME_BYTES || input.len() < name_len {
                return Err(invalid("Invalid file entry in the manifest."));
            }
            let (name, rest) = input.split_at(name_len);
            input = rest;
            let name =
                std::str::from_utf8(name).map_err(|_| invalid("Invalid UTF-8 file name."))?;
            files.push(FileInfo::new(index, name.to_owned(), size)?);
        }
        if !input.is_empty() {
            return Err(invalid("Unexpected data in the file manifest."));
        }
        Self::new(files)
    }
}

// Only these coarse reasons leave the receiver. Local paths and raw OS error
// strings stay on the machine that encountered the problem.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    Invalid,
    Space,
    Permission,
    Storage,
}

impl Refusal {
    pub fn from_error(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => Self::Invalid,
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::Space,
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => Self::Permission,
            _ => Self::Storage,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Invalid => "The receiver rejected the transfer data or a file name.",
            Self::Space => "The receiver ran out of storage space.",
            Self::Permission => "The receiver lacks permission to save the file.",
            Self::Storage => "The receiver could not save the file.",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Signal {
    Start,
    Ready,
    End,
    Saved,
    Failed(Refusal),
}

impl Signal {
    pub fn write_to(self, writer: &mut impl Write, id: u16) -> io::Result<()> {
        let tag = match self {
            Self::Start => 1,
            Self::Ready => 2,
            Self::End => 3,
            Self::Saved => 4,
            Self::Failed(Refusal::Invalid) => 5,
            Self::Failed(Refusal::Space) => 6,
            Self::Failed(Refusal::Permission) => 7,
            Self::Failed(Refusal::Storage) => 8,
        };
        let [high, low] = id.to_be_bytes();
        writer.write_all(&[0, 0, 0, 3, tag, high, low])?;
        writer.flush()
    }

    pub fn read_from(reader: &mut impl Read, id: u16) -> io::Result<Self> {
        let length = u32::from_be_bytes(read_bytes(reader)?);
        if length != 3 {
            return Err(invalid("Invalid file control message size."));
        }
        let [tag, high, low] = read_bytes(reader)?;
        let signal = match tag {
            1 => Self::Start,
            2 => Self::Ready,
            3 => Self::End,
            4 => Self::Saved,
            5 => Self::Failed(Refusal::Invalid),
            6 => Self::Failed(Refusal::Space),
            7 => Self::Failed(Refusal::Permission),
            8 => Self::Failed(Refusal::Storage),
            _ => return Err(invalid("Unknown file control message.")),
        };
        let wire_id = u16::from_be_bytes([high, low]);
        if wire_id != id && !(wire_id == 0 && matches!(signal, Self::Failed(_))) {
            return Err(invalid("The peer sent an unexpected file ID."));
        }
        Ok(signal)
    }

    pub fn expect(self, reader: &mut impl Read, id: u16) -> io::Result<()> {
        match Self::read_from(reader, id)? {
            received if received == self => Ok(()),
            Self::Failed(reason) => Err(io::Error::other(reason.description())),
            _ => Err(invalid(
                "The peer sent an out-of-order file control message.",
            )),
        }
    }
}
