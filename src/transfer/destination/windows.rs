use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle;
use std::ptr;

use cap_std::fs::Dir;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0, FileFsFullSizeInformation,
    FileRenameInformation, NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::MAX_NAME_BYTES;

pub(super) fn available_space(directory: &Dir) -> io::Result<u64> {
    let mut info = FILE_FS_FULL_SIZE_INFORMATION::default();
    let mut result = IO_STATUS_BLOCK::default();
    // SAFETY: The directory has a synchronous handle. Both output buffers
    // remain live and match the sizes and types for this information class.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            directory.as_raw_handle(),
            &mut result,
            ptr::from_mut(&mut info).cast(),
            size_of::<FILE_FS_FULL_SIZE_INFORMATION>() as u32,
            FileFsFullSizeInformation,
        )
    };
    if status < 0 {
        // SAFETY: All NTSTATUS values may be passed to this conversion.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    let available_units = u64::try_from(info.CallerAvailableAllocationUnits).unwrap_or(0);
    Ok(available_units
        .saturating_mul(u64::from(info.SectorsPerAllocationUnit))
        .saturating_mul(u64::from(info.BytesPerSector)))
}

// FILE_RENAME_INFORMATION ends in a variable-length array. The protocol's
// UTF-8 length bound is also an upper bound on the number of UTF-16 units.
#[repr(C)]
struct Rename {
    options: FILE_RENAME_INFORMATION_0,
    directory: HANDLE,
    byte_length: u32,
    name: [u16; MAX_NAME_BYTES + size_of::<FILE_RENAME_INFORMATION>() / 2],
}
const _: () = assert!(offset_of!(Rename, name) == offset_of!(FILE_RENAME_INFORMATION, FileName));

pub(super) fn rename(file: &File, directory: &Dir, target: &str) -> io::Result<()> {
    let mut request = Rename {
        options: FILE_RENAME_INFORMATION_0 { Flags: 0 }, // ReplaceIfExists = FALSE
        directory: directory.as_raw_handle(),
        byte_length: 0,
        name: [0; MAX_NAME_BYTES + size_of::<FILE_RENAME_INFORMATION>() / 2],
    };
    for (index, unit) in target.encode_utf16().enumerate() {
        let slot = request
            .name
            .get_mut(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "File name is too long."))?;
        *slot = unit;
        request.byte_length += 2;
    }
    let mut result = IO_STATUS_BLOCK::default();
    // SAFETY: Both handles stay open. Staging uses synchronous I/O, so
    // neither stack buffer is retained. The aligned repr(C) request has
    // the SDK header layout and contains every byte named by byte_length.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut result,
            ptr::from_ref(&request).cast(),
            size_of::<Rename>() as u32,
            FileRenameInformation,
        )
    };
    if status >= 0 {
        Ok(())
    } else {
        // SAFETY: All NTSTATUS values may be passed to this conversion.
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ))
    }
}

pub(super) fn discard(file: &File) {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The handle remains open and the buffer contains the exact
    // fixed-size structure required by FileDispositionInfo.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            ptr::from_ref(&disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}
