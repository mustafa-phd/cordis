//! Isolated OS-specific `libc` helpers for [`super::LocalFs`].

#[cfg(unix)]
use std::io;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) fn try_ficlone(src: &std::fs::File, dest: &std::fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // Linux FICLONE ioctl constant: _IOW(0x94, 9, int) = 0x40049409
    const FICLONE: libc::c_ulong = 0x4004_9409;
    // SAFETY: Both descriptors are valid open files owned for the duration of the ioctl call.
    let rc = unsafe { libc::ioctl(dest.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(super) fn check_write_access(c_path: &std::ffi::CStr) -> io::Result<()> {
    // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of the call.
    let rc = unsafe { libc::access(c_path.as_ptr(), libc::W_OK) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(test, unix))]
#[allow(unsafe_code)]
pub(super) fn is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    unsafe { libc::geteuid() == 0 }
}
