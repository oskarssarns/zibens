use std::ffi::c_void;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};

use cap_std::fs::Dir;

// Darwin <sys/acl.h> uses opaque ACL/entry pointers and a 64-bit
// permission mask. Its read, search, read-attributes, read-extattrs,
// read-security and synchronize rights cannot change staging.
const READ_ONLY_RIGHTS: u64 = 0x2 | 0x8 | 0x80 | 0x200 | 0x800 | 0x10_0000;
const ALLOW: u32 = 1;
const DENY: u32 = 2;

unsafe extern "C" {
    fn acl_get_fd(fd: i32) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, index: i32, entry: *mut *mut c_void) -> i32;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> i32;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> i32;
    fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
    fn acl_free(object: *mut c_void) -> i32;
    fn mbr_uid_to_uuid(uid: u32, uuid: *mut u8) -> i32;
}

struct Allocation(NonNull<c_void>);
impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: Only owned ACL library allocations enter this wrapper.
        unsafe {
            acl_free(self.0.as_ptr());
        }
    }
}

pub(super) fn check_acl(dir: &Dir, uid: u32) -> io::Result<()> {
    // SAFETY: The directory remains open for the duration of the call.
    let pointer = unsafe { acl_get_fd(dir.as_raw_fd()) };
    let Some(acl) = NonNull::new(pointer).map(Allocation) else {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(error)
        };
    };
    let mut index = 0; // ACL_FIRST_ENTRY
    loop {
        let mut entry = ptr::null_mut();
        // SAFETY: The snapshot stays alive, and entry is a writable out pointer.
        if unsafe { acl_get_entry(acl.0.as_ptr(), index, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            // Darwin signals the end of a valid snapshot with EINVAL.
            return if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(error)
            };
        }
        index = -1; // ACL_NEXT_ENTRY
        let (mut tag, mut rights) = (0, 0);
        // SAFETY: The entry belongs to the live ACL and both outputs match the SDK types.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
            || unsafe { acl_get_permset_mask_np(entry, &mut rights) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if tag == DENY || (tag == ALLOW && rights & !READ_ONLY_RIGHTS == 0) {
            continue;
        }
        if tag != ALLOW {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unrecognized destination access entry.",
            ));
        }
        let mut owner = [0u8; 16];
        // SAFETY: The membership API writes one Darwin UUID into this 16-byte buffer.
        let status = unsafe { mbr_uid_to_uuid(uid, owner.as_mut_ptr()) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        // SAFETY: An ALLOW entry returns an owned qualifier containing one UUID.
        let qualifier = NonNull::new(unsafe { acl_get_qualifier(entry) })
            .map(Allocation)
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: The allocated 16 bytes remain live and [u8; 16] needs no alignment.
        if unsafe { qualifier.0.cast::<[u8; 16]>().read() } != owner {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Choose a folder whose sharing permissions prevent other accounts from modifying downloads.",
            ));
        }
    }
}
