//! Isolated OS-specific `libc` helpers for [`super::LocalFs`].

#[cfg(unix)]
use std::ffi::{CString, OsStr};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::path::{Component, Path};

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) fn try_ficlone(src: &std::fs::File, dest: &std::fs::File) -> io::Result<()> {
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
pub(super) fn check_access(c_path: &std::ffi::CStr, mode: crate::AccessMode) -> io::Result<()> {
    let amode = match mode {
        crate::AccessMode::Exists => libc::F_OK,
        crate::AccessMode::Read => libc::R_OK,
        crate::AccessMode::Write => libc::W_OK,
        crate::AccessMode::Execute => libc::X_OK,
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of the call.
    let rc = unsafe { libc::access(c_path.as_ptr(), amode) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn os_str_to_cstring(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

/// Pin a directory path as an [`OwnedFd`] opened with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(super) fn open_pinned_root(root: &Path) -> io::Result<OwnedFd> {
    let c_root = os_str_to_cstring(root.as_os_str())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `c_root` is a valid NUL-terminated C string; `open` with `O_RDONLY | O_DIRECTORY`
    // does not require a `mode` argument.
    let fd = unsafe { libc::open(c_root.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened, valid file descriptor owned exclusively by the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Linux `struct open_how` layout for `SYS_openat2` (stable kernel ABI since Linux 5.6).
#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Linux `RESOLVE_BENEATH` flag for `openat2`: forbid path resolution escaping `dirfd`.
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

/// Open `rel_path` strictly beneath `root_fd` using `openat2(RESOLVE_BENEATH)` on Linux
/// (falling back cleanly to component-wise `openat` on `ENOSYS`) or component-wise `openat`
/// with `O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY` on other Unix platforms.
#[cfg(unix)]
pub(super) fn open_beneath(
    root_fd: &OwnedFd,
    rel_path: &Path,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        match open_beneath_via_openat2(root_fd, rel_path, flags, mode) {
            Ok(file) => return Ok(file),
            Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {}
            Err(err) => return Err(err),
        }
    }
    open_beneath_via_openat(root_fd, rel_path, flags, mode)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn open_beneath_via_openat2(
    root_fd: &OwnedFd,
    rel_path: &Path,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<std::fs::File> {
    let rel_os = if rel_path.as_os_str().is_empty() {
        OsStr::new(".")
    } else {
        rel_path.as_os_str()
    };
    let c_rel = os_str_to_cstring(rel_os)?;
    let full_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let create_mode = if (full_flags & (libc::O_CREAT | libc::O_TMPFILE)) != 0 {
        u64::from(mode & 0o7777)
    } else {
        0
    };
    let how = OpenHow {
        flags: u64::from(full_flags as libc::c_uint),
        mode: create_mode,
        resolve: RESOLVE_BENEATH,
    };
    // SAFETY: `root_fd` is a valid open directory fd, `c_rel` is a valid NUL-terminated C string,
    // and `how` is a valid `OpenHow` struct whose exact byte size is passed to `SYS_openat2`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened, valid file descriptor returned by `openat2`.
    Ok(unsafe { std::fs::File::from_raw_fd(fd as RawFd) })
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn open_beneath_via_openat(
    root_fd: &OwnedFd,
    rel_path: &Path,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<std::fs::File> {
    let mut segments: Vec<&OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::from_raw_os_error(libc::EXDEV));
            }
        }
    }

    let full_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let create_mode = (mode & 0o7777) as libc::c_uint;

    if segments.is_empty() {
        let dot = c".";
        // SAFETY: `root_fd` is a valid open directory fd and `dot` is a valid C string.
        let fd =
            unsafe { libc::openat(root_fd.as_raw_fd(), dot.as_ptr(), full_flags, create_mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, valid file descriptor.
        return Ok(unsafe { std::fs::File::from_raw_fd(fd) });
    }

    let mut owned_dir: Option<OwnedFd> = None;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    for seg in &segments[..segments.len() - 1] {
        let c_seg = os_str_to_cstring(seg)?;
        let parent_fd = owned_dir
            .as_ref()
            .map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        // SAFETY: `parent_fd` is a valid open directory fd and `c_seg` is a valid C string.
        let next_fd = unsafe { libc::openat(parent_fd, c_seg.as_ptr(), dir_flags) };
        if next_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `next_fd` is a newly opened, valid directory descriptor.
        owned_dir = Some(unsafe { OwnedFd::from_raw_fd(next_fd) });
    }

    let leaf = segments[segments.len() - 1];
    let c_leaf = os_str_to_cstring(leaf)?;
    let parent_fd = owned_dir
        .as_ref()
        .map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
    // SAFETY: `parent_fd` is a valid open directory fd and `c_leaf` is a valid C string.
    let fd = unsafe { libc::openat(parent_fd, c_leaf.as_ptr(), full_flags, create_mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened, valid file descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}
