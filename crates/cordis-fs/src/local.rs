//! Pure-Rust local filesystem provider for Cordis.
//!
//! On native targets (`cfg(not(target_arch = "wasm32"))`), [`LocalFs`] implements
//! [`crate::FsProvider`] on `tokio::fs` and `notify`.
//! On `wasm32`, a minimal stub is provided so `wasm32-unknown-unknown` builds succeed.

#[cfg(target_arch = "wasm32")]
mod wasm_stub {
    use crate::{Capabilities, FsProvider, SupportedOps};

    /// Stub local filesystem provider on `wasm32` targets where no native OS filesystem exists.
    #[derive(Debug, Default, Clone)]
    pub struct LocalFs;

    impl LocalFs {
        pub fn new() -> Self {
            Self
        }
    }

    impl FsProvider for LocalFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps::default()
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_stub::LocalFs;

#[cfg(not(target_arch = "wasm32"))]
pub mod error {
    use std::io;
    use url::Url;

    use crate::{FsError, FsErrorCode};

    /// Filesystem operation category used to disambiguate OS errno mappings.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Operation {
        Read,
        Write,
        Access,
        Rename,
        Remove,
        Stat,
        Readdir,
        Mkdir,
        Copy,
        Symlink,
        Readlink,
        Realpath,
        SetPermissions,
        SetTimes,
        SetLen,
    }

    impl Operation {
        fn is_mutating_existing(self) -> bool {
            matches!(
                self,
                Self::Write
                    | Self::Rename
                    | Self::Remove
                    | Self::Copy
                    | Self::SetPermissions
                    | Self::SetTimes
                    | Self::SetLen
            )
        }
    }

    /// Map a raw OS errno (or `io::ErrorKind`) to an [`FsErrorCode`] without extra I/O.
    pub fn classify_io_error(err: &io::Error, operation: Operation) -> FsErrorCode {
        #[cfg(unix)]
        if let Some(errno) = err.raw_os_error() {
            return match errno {
                libc::ENOENT => FsErrorCode::NotFound,
                libc::EEXIST => {
                    if matches!(operation, Operation::Remove | Operation::Rename) {
                        FsErrorCode::DirectoryNotEmpty
                    } else {
                        FsErrorCode::AlreadyExists
                    }
                }
                libc::ENOTDIR => FsErrorCode::NotADirectory,
                libc::EISDIR => FsErrorCode::IsADirectory,
                libc::EINVAL => {
                    if operation == Operation::Readlink {
                        FsErrorCode::NotALink
                    } else {
                        FsErrorCode::Unknown
                    }
                }
                libc::ENOTEMPTY => FsErrorCode::DirectoryNotEmpty,
                libc::EPERM | libc::EACCES | libc::EROFS => FsErrorCode::PermissionDenied,
                libc::EBUSY => FsErrorCode::Busy,
                libc::EXDEV => FsErrorCode::CrossesDevices,
                libc::ENAMETOOLONG | libc::ELOOP => FsErrorCode::InvalidPath,
                other if other == libc::ENOTSUP || other == libc::EOPNOTSUPP => {
                    FsErrorCode::NotSupported
                }
                _ => classify_kind(err.kind(), operation),
            };
        }

        #[cfg(windows)]
        if let Some(code) = err.raw_os_error() {
            if code == 5 && operation.is_mutating_existing() {
                return FsErrorCode::Busy;
            }
            if code == 32 || code == 33 {
                return FsErrorCode::Busy;
            }
            if code == 17 {
                return FsErrorCode::CrossesDevices;
            }
            if code == 145 {
                return FsErrorCode::DirectoryNotEmpty;
            }
            if code == 1921 || code == 206 {
                return FsErrorCode::InvalidPath;
            }
        }

        let _ = operation.is_mutating_existing();
        classify_kind(err.kind(), operation)
    }

    fn classify_kind(kind: io::ErrorKind, operation: Operation) -> FsErrorCode {
        match kind {
            io::ErrorKind::NotFound => FsErrorCode::NotFound,
            io::ErrorKind::AlreadyExists => {
                if matches!(operation, Operation::Remove | Operation::Rename) {
                    FsErrorCode::DirectoryNotEmpty
                } else {
                    FsErrorCode::AlreadyExists
                }
            }
            io::ErrorKind::NotADirectory => FsErrorCode::NotADirectory,
            io::ErrorKind::IsADirectory => FsErrorCode::IsADirectory,
            io::ErrorKind::DirectoryNotEmpty => FsErrorCode::DirectoryNotEmpty,
            io::ErrorKind::PermissionDenied => {
                if cfg!(windows) && operation.is_mutating_existing() {
                    FsErrorCode::Busy
                } else {
                    FsErrorCode::PermissionDenied
                }
            }
            io::ErrorKind::ResourceBusy => FsErrorCode::Busy,
            io::ErrorKind::CrossesDevices => FsErrorCode::CrossesDevices,
            io::ErrorKind::Unsupported => FsErrorCode::NotSupported,
            io::ErrorKind::InvalidInput => {
                if operation == Operation::Readlink {
                    FsErrorCode::NotALink
                } else {
                    FsErrorCode::Unknown
                }
            }
            _ => FsErrorCode::Unknown,
        }
    }

    /// Convert a [`std::io::Error`] into an [`FsError`] preserving the original error as cause.
    pub fn to_fs_error(err: io::Error, url: &Url, operation: Operation) -> FsError {
        let code = classify_io_error(&err, operation);
        let message = err.to_string();
        FsError::new(code, Some(url.clone()), message).with_cause(err)
    }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
mod sys {
    use std::ffi::{CStr, CString, OsStr};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::{Component, Path};

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    pub(super) fn try_ficlone(src: &std::fs::File, dest: &std::fs::File) -> io::Result<()> {
        const FICLONE: libc::c_ulong = 0x4004_9409;
        // SAFETY: Both descriptors are valid open files owned for the duration of the ioctl call.
        let rc = unsafe { libc::ioctl(dest.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn check_access(c_path: &CStr, mode: crate::AccessMode) -> io::Result<()> {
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

    fn os_str_to_cstring(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path component contains interior NUL byte",
            )
        })
    }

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

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    #[cfg(target_os = "linux")]
    const RESOLVE_BENEATH: u64 = 0x08;

    pub(super) fn open_beneath(
        root_fd: &OwnedFd,
        rel_path: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        #[cfg(target_os = "linux")]
        match open_beneath_via_openat2(root_fd, rel_path, flags, mode) {
            Ok(file) => return Ok(file),
            Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {}
            Err(err) => return Err(err),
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
            // SAFETY: `root_fd` is a valid open directory fd and `c"."` is a valid C string.
            let fd = unsafe {
                libc::openat(root_fd.as_raw_fd(), c".".as_ptr(), full_flags, create_mode)
            };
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

        let c_leaf = os_str_to_cstring(segments[segments.len() - 1])?;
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
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
    use std::cmp::{Ordering as CmpOrdering, Reverse};
    use std::collections::{BinaryHeap, HashMap, HashSet};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::{Duration, Instant as StdInstant};

    use notify::{
        Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    };
    use url::Url;

    use crate::{
        CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult,
        WatchDisposer, WatchEvent, WatchEventKind, Watcher, is_temporary_file,
    };

    use super::error::{Operation, classify_io_error, to_fs_error};

    const WATCH_CHANNEL_CAPACITY: usize = 4096;

    #[doc(hidden)]
    pub mod __test_support {
        pub use super::{
            DebounceQueue, EventProcessor, OsWatcher, WatchMsg, WatchRegistry, compile_filter,
            map_event_kind, merge_event_kind, passes_filter, policy_permits_path,
            register_dir_tree, run_async_event_loop, run_event_loop, unwatch_dir_tree,
        };
    }

    /// Map a [`notify::EventKind`] to a [`WatchEventKind`], returning `None` for ignored access/other events.
    pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
        match kind {
            EventKind::Create(_) => Some(WatchEventKind::Create),
            EventKind::Modify(_) => Some(WatchEventKind::Modify),
            EventKind::Remove(_) => Some(WatchEventKind::Remove),
            EventKind::Any => Some(WatchEventKind::Any),
            EventKind::Access(_) | EventKind::Other => None,
        }
    }

    /// Coalesce two consecutive [`WatchEventKind`] values for the same path.
    pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
        match (prev, next) {
            (_, WatchEventKind::Remove) => WatchEventKind::Remove,
            (_, WatchEventKind::RemoveDir) => WatchEventKind::RemoveDir,
            (_, WatchEventKind::CreateDir) => WatchEventKind::CreateDir,
            (WatchEventKind::Remove | WatchEventKind::RemoveDir, WatchEventKind::Create) => {
                WatchEventKind::Create
            }
            (
                WatchEventKind::Remove | WatchEventKind::RemoveDir,
                WatchEventKind::Modify | WatchEventKind::Any,
            ) => WatchEventKind::Modify,
            (
                WatchEventKind::Create,
                WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any,
            ) => WatchEventKind::Create,
            (WatchEventKind::Modify, WatchEventKind::Modify | WatchEventKind::Any) => {
                WatchEventKind::Modify
            }
            (WatchEventKind::Modify, WatchEventKind::Create) => WatchEventKind::Create,
            (WatchEventKind::CreateDir, WatchEventKind::Create) => WatchEventKind::Create,
            (WatchEventKind::CreateDir, WatchEventKind::Modify | WatchEventKind::Any) => {
                WatchEventKind::Modify
            }
            (WatchEventKind::Any, other) => other,
        }
    }

    /// Map a [`notify::ErrorKind`] to an [`FsErrorCode`].
    pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
        match kind {
            notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
            notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
            notify::ErrorKind::Io(io_err) => classify_io_error(io_err, Operation::Stat),
            notify::ErrorKind::WatchNotFound
            | notify::ErrorKind::InvalidConfig(_)
            | notify::ErrorKind::Generic(_) => FsErrorCode::Unknown,
        }
    }

    /// Convert a [`notify::Error`] into an [`FsError`] preserving the original error as cause.
    pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
        let code = classify_notify_error(&err.kind);
        let message = err.to_string();
        FsError::new(code, Some(url.clone()), message).with_cause(err)
    }

    fn path_to_dir_url(path: &Path, fallback: &Url) -> Url {
        Url::from_directory_path(path)
            .or_else(|_| Url::from_file_path(path))
            .unwrap_or_else(|_| fallback.clone())
    }

    pub fn policy_permits_path(policy: Option<&FsPolicy>, canonical: &Path, is_dir: bool) -> bool {
        let Some(policy) = policy else {
            return true;
        };
        let url = if is_dir {
            Url::from_directory_path(canonical)
        } else {
            Url::from_file_path(canonical)
        };
        url.is_ok_and(|u| policy.permits(&u, FsPermissionSet::WATCH))
    }

    fn is_non_regular_special(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| {
            let ft = m.file_type();
            !ft.is_file() && !ft.is_dir() && !ft.is_symlink()
        })
    }

    fn is_temporary_path(path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_temporary_file)
    }

    fn is_transient_not_found(err: &notify::Error) -> bool {
        matches!(
            &err.kind,
            notify::ErrorKind::PathNotFound | notify::ErrorKind::WatchNotFound
        ) || matches!(&err.kind, notify::ErrorKind::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound)
    }

    fn is_symlink_loop_or_not_found(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::NotFound
            || classify_io_error(err, Operation::Stat) == FsErrorCode::InvalidPath
    }

    fn relative_posix(root: &Path, path: &Path) -> Option<String> {
        let parts: Vec<&str> = path
            .strip_prefix(root)
            .ok()?
            .components()
            .map(|c| c.as_os_str().to_str())
            .collect::<Option<Vec<_>>>()?;
        (!parts.is_empty()).then(|| parts.join("/"))
    }

    pub fn compile_filter(filter: &crate::WatchFilter) -> FsResult<CompiledWatchFilter> {
        CompiledWatchFilter::compile(filter)
    }

    pub fn passes_filter(filter: &CompiledWatchFilter, rel: &str, is_dir: bool) -> bool {
        filter.matches(rel, is_dir)
    }

    fn filter_allows(
        filter: Option<&CompiledWatchFilter>,
        watch_root: &Path,
        child_logical: &Path,
        is_dir: bool,
    ) -> bool {
        let Some(f) = filter else {
            return true;
        };
        relative_posix(watch_root, child_logical).is_some_and(|rel| passes_filter(f, &rel, is_dir))
    }

    // --- Watch registry ---

    pub trait OsWatcher: Send {
        fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()>;
        fn unwatch(&mut self, path: &Path) -> notify::Result<()>;
    }

    impl OsWatcher for RecommendedWatcher {
        fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()> {
            NotifyWatcher::watch(self, path, recursive_mode)
        }
        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            NotifyWatcher::unwatch(self, path)
        }
    }

    pub struct WatchRegistry {
        notify_watcher: Option<Box<dyn OsWatcher>>,
        logical_to_canonical: HashMap<PathBuf, PathBuf>,
        canonical_to_logicals: HashMap<PathBuf, HashSet<PathBuf>>,
        canonical_refcounts: HashMap<PathBuf, usize>,
        children: HashMap<PathBuf, HashSet<PathBuf>>,
        parent_of: HashMap<PathBuf, PathBuf>,
    }

    impl WatchRegistry {
        pub fn new(notify_watcher: Box<dyn OsWatcher>) -> Self {
            Self {
                notify_watcher: Some(notify_watcher),
                logical_to_canonical: HashMap::new(),
                canonical_to_logicals: HashMap::new(),
                canonical_refcounts: HashMap::new(),
                children: HashMap::new(),
                parent_of: HashMap::new(),
            }
        }

        pub fn register_dir(
            &mut self,
            logical_dir: PathBuf,
            canonical_dir: PathBuf,
            parent_logical: Option<&Path>,
        ) -> notify::Result<bool> {
            if let Some(existing) = self.logical_to_canonical.get(&logical_dir) {
                if *existing == canonical_dir {
                    return Ok(false);
                }
                unwatch_dir_tree(self, &logical_dir);
            }
            if let Some(count) = self.canonical_refcounts.get_mut(&canonical_dir) {
                *count += 1;
            } else {
                let Some(nw) = self.notify_watcher.as_mut() else {
                    return Ok(false);
                };
                nw.watch(&canonical_dir, RecursiveMode::NonRecursive)?;
                self.canonical_refcounts.insert(canonical_dir.clone(), 1);
            }
            self.logical_to_canonical
                .insert(logical_dir.clone(), canonical_dir.clone());
            self.canonical_to_logicals
                .entry(canonical_dir)
                .or_default()
                .insert(logical_dir.clone());
            if let Some(parent) = parent_logical
                && parent != logical_dir
            {
                self.children
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(logical_dir.clone());
                self.parent_of.insert(logical_dir, parent.to_path_buf());
            }
            Ok(true)
        }

        fn ancestor_canonicals(&self, start_logical: Option<&Path>) -> HashSet<PathBuf> {
            let mut ancestors = HashSet::new();
            let mut seen = HashSet::new();
            let mut current = start_logical.map(Path::to_path_buf);
            while let Some(logical) = current {
                if !seen.insert(logical.clone()) {
                    break;
                }
                if let Some(canon) = self.logical_to_canonical.get(&logical) {
                    ancestors.insert(canon.clone());
                }
                current = self.parent_of.get(&logical).cloned();
            }
            ancestors
        }

        pub fn map_canonical_event_path(&self, event_path: &Path) -> Vec<PathBuf> {
            let mut out = Vec::new();
            if let (Some(parent), Some(file_name)) = (event_path.parent(), event_path.file_name())
                && let Some(parent_aliases) = self.canonical_to_logicals.get(parent)
            {
                for logical_parent in parent_aliases {
                    out.push(logical_parent.join(file_name));
                }
            }
            if let Some(self_aliases) = self.canonical_to_logicals.get(event_path) {
                for logical_self in self_aliases {
                    if !out.contains(logical_self) {
                        out.push(logical_self.clone());
                    }
                }
            }
            out
        }

        pub fn watched_logical_dirs(&self) -> HashSet<PathBuf> {
            self.logical_to_canonical.keys().cloned().collect()
        }

        pub fn watched_canonical_dirs(&self) -> HashSet<PathBuf> {
            self.canonical_refcounts.keys().cloned().collect()
        }

        pub fn dispose(&mut self) {
            if let Some(mut nw) = self.notify_watcher.take() {
                for (canonical_dir, _) in self.canonical_refcounts.drain() {
                    let _ = nw.unwatch(&canonical_dir);
                }
            } else {
                self.canonical_refcounts.clear();
            }
            self.logical_to_canonical.clear();
            self.canonical_to_logicals.clear();
            self.children.clear();
            self.parent_of.clear();
        }
    }

    enum WalkFrame {
        Enter {
            logical: PathBuf,
            canonical: PathBuf,
            parent: Option<PathBuf>,
            is_start: bool,
        },
        Exit(PathBuf),
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_dir_tree(
        registry: &mut WatchRegistry,
        watch_root: &Path,
        start_logical: &Path,
        parent_logical: Option<&Path>,
        filter: Option<&CompiledWatchFilter>,
        policy: Option<&FsPolicy>,
        watcher_url: &Url,
        strict_start: bool,
        collect_files: bool,
        stop_flag: &AtomicBool,
        errors: &mut Vec<FsError>,
    ) -> FsResult<Vec<PathBuf>> {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let start_canonical = match std::fs::canonicalize(start_logical) {
            Ok(canon) => canon,
            Err(err) if strict_start => return Err(to_fs_error(err, watcher_url, Operation::Stat)),
            Err(err) if is_symlink_loop_or_not_found(&err) => return Ok(Vec::new()),
            Err(err) => {
                let dir_url = path_to_dir_url(start_logical, watcher_url);
                errors.push(to_fs_error(err, &dir_url, Operation::Stat));
                return Ok(Vec::new());
            }
        };
        register_dir_tree_with_canonical(
            registry,
            watch_root,
            start_logical,
            start_canonical,
            parent_logical,
            filter,
            policy,
            watcher_url,
            strict_start,
            collect_files,
            stop_flag,
            errors,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_dir_tree_with_canonical(
        registry: &mut WatchRegistry,
        watch_root: &Path,
        start_logical: &Path,
        start_canonical: PathBuf,
        parent_logical: Option<&Path>,
        filter: Option<&CompiledWatchFilter>,
        policy: Option<&FsPolicy>,
        watcher_url: &Url,
        strict_start: bool,
        collect_files: bool,
        stop_flag: &AtomicBool,
        errors: &mut Vec<FsError>,
    ) -> FsResult<Vec<PathBuf>> {
        if stop_flag.load(Ordering::Acquire) || !policy_permits_path(policy, &start_canonical, true)
        {
            return Ok(Vec::new());
        }
        let mut visited_ancestors = registry.ancestor_canonicals(parent_logical);
        if visited_ancestors.contains(&start_canonical) {
            return Ok(Vec::new());
        }

        let mut discovered_files = Vec::new();
        let mut stack = vec![WalkFrame::Enter {
            logical: start_logical.to_path_buf(),
            canonical: start_canonical,
            parent: parent_logical.map(Path::to_path_buf),
            is_start: true,
        }];

        while let Some(frame) = stack.pop() {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            match frame {
                WalkFrame::Exit(canonical) => {
                    visited_ancestors.remove(&canonical);
                }
                WalkFrame::Enter {
                    logical,
                    canonical,
                    parent,
                    is_start,
                } => {
                    if !visited_ancestors.insert(canonical.clone()) {
                        continue;
                    }
                    stack.push(WalkFrame::Exit(canonical.clone()));

                    match registry.register_dir(
                        logical.clone(),
                        canonical.clone(),
                        parent.as_deref(),
                    ) {
                        Ok(_) => {}
                        Err(err) if strict_start && is_start => {
                            return Err(notify_error_to_fs_error(err, watcher_url));
                        }
                        Err(err) if is_transient_not_found(&err) => continue,
                        Err(err) => {
                            let dir_url = path_to_dir_url(&logical, watcher_url);
                            errors.push(notify_error_to_fs_error(err, &dir_url));
                            continue;
                        }
                    }

                    let entries = match std::fs::read_dir(&canonical) {
                        Ok(entries) => entries,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => {
                            let dir_url = path_to_dir_url(&logical, watcher_url);
                            errors.push(to_fs_error(err, &dir_url, Operation::Readdir));
                            continue;
                        }
                    };

                    for entry_res in entries {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let (Ok(entry), true) = (entry_res, true) else {
                            continue;
                        };
                        let Ok(ft) = entry.file_type() else {
                            continue;
                        };
                        let name = entry.file_name();
                        let child_logical = logical.join(&name);

                        if ft.is_dir() {
                            if !filter_allows(filter, watch_root, &child_logical, true) {
                                continue;
                            }
                            let child_canonical = canonical.join(&name);
                            if policy_permits_path(policy, &child_canonical, true)
                                && !visited_ancestors.contains(&child_canonical)
                                && !registry.logical_to_canonical.contains_key(&child_logical)
                            {
                                stack.push(WalkFrame::Enter {
                                    logical: child_logical,
                                    canonical: child_canonical,
                                    parent: Some(logical.clone()),
                                    is_start: false,
                                });
                            }
                        } else if ft.is_symlink() {
                            match std::fs::metadata(&child_logical) {
                                Ok(meta) if meta.is_dir() => {
                                    if !filter_allows(filter, watch_root, &child_logical, true) {
                                        continue;
                                    }
                                    match std::fs::canonicalize(&child_logical) {
                                        Ok(child_canonical) => {
                                            if policy_permits_path(policy, &child_canonical, true)
                                                && !visited_ancestors.contains(&child_canonical)
                                                && !registry
                                                    .logical_to_canonical
                                                    .contains_key(&child_logical)
                                            {
                                                stack.push(WalkFrame::Enter {
                                                    logical: child_logical,
                                                    canonical: child_canonical,
                                                    parent: Some(logical.clone()),
                                                    is_start: false,
                                                });
                                            }
                                        }
                                        Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                                        Err(err) => {
                                            let dir_url =
                                                path_to_dir_url(&child_logical, watcher_url);
                                            errors.push(to_fs_error(
                                                err,
                                                &dir_url,
                                                Operation::Stat,
                                            ));
                                        }
                                    }
                                }
                                Ok(meta) if collect_files && meta.is_file() => {
                                    if !filter_allows(filter, watch_root, &child_logical, false) {
                                        continue;
                                    }
                                    if policy.is_some() {
                                        let Ok(file_canon) = std::fs::canonicalize(&child_logical)
                                        else {
                                            continue;
                                        };
                                        if !policy_permits_path(policy, &file_canon, false) {
                                            continue;
                                        }
                                    }
                                    discovered_files.push(child_logical);
                                }
                                Ok(_) => {}
                                Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                                Err(err) => {
                                    let dir_url = path_to_dir_url(&child_logical, watcher_url);
                                    errors.push(to_fs_error(err, &dir_url, Operation::Stat));
                                }
                            }
                        } else if collect_files && ft.is_file() {
                            if !filter_allows(filter, watch_root, &child_logical, false) {
                                continue;
                            }
                            if policy.is_some()
                                && !policy_permits_path(policy, &canonical.join(&name), false)
                            {
                                continue;
                            }
                            discovered_files.push(child_logical);
                        }
                    }
                }
            }
        }
        Ok(discovered_files)
    }

    pub fn unwatch_dir_tree(registry: &mut WatchRegistry, logical_path: &Path) -> bool {
        if !registry.logical_to_canonical.contains_key(logical_path) {
            return false;
        }
        if let Some(parent) = registry.parent_of.remove(logical_path)
            && let Some(siblings) = registry.children.get_mut(&parent)
        {
            siblings.remove(logical_path);
            if siblings.is_empty() {
                registry.children.remove(&parent);
            }
        }
        let mut stack = vec![logical_path.to_path_buf()];
        while let Some(curr) = stack.pop() {
            if let Some(child_set) = registry.children.remove(&curr) {
                for child in child_set {
                    registry.parent_of.remove(&child);
                    stack.push(child);
                }
            }
            if let Some(canonical) = registry.logical_to_canonical.remove(&curr) {
                if let Some(aliases) = registry.canonical_to_logicals.get_mut(&canonical) {
                    aliases.remove(&curr);
                    if aliases.is_empty() {
                        registry.canonical_to_logicals.remove(&canonical);
                    }
                }
                if let Some(count) = registry.canonical_refcounts.get_mut(&canonical) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        registry.canonical_refcounts.remove(&canonical);
                        if let Some(nw) = registry.notify_watcher.as_mut() {
                            let _ = nw.unwatch(&canonical);
                        }
                    }
                }
            }
        }
        true
    }

    // --- Event processor ---

    pub enum WatchMsg {
        Event(Event),
        Error(notify::Error),
        Dispose,
    }

    pub struct EventProcessor {
        pub watcher: Weak<Watcher>,
        pub registry: Arc<Mutex<WatchRegistry>>,
        pub canonical_root: PathBuf,
        pub target_file: PathBuf,
        pub is_file: bool,
        pub keep: Option<Arc<CompiledWatchFilter>>,
        pub stop_flag: Arc<AtomicBool>,
    }

    impl EventProcessor {
        pub fn process(&self, event: Event) -> Vec<(PathBuf, WatchEvent)> {
            let Some(watcher) = self.watcher.upgrade() else {
                self.stop_flag.store(true, Ordering::Release);
                return Vec::new();
            };
            if watcher.is_closed() {
                self.stop_flag.store(true, Ordering::Release);
                return Vec::new();
            }
            let Some(kind) = map_event_kind(&event.kind) else {
                return Vec::new();
            };
            let policy = watcher.policy().map(Arc::as_ref);
            let mut out = Vec::new();

            for raw_path in event.paths {
                if self.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if self.is_file {
                    if raw_path != self.target_file || is_non_regular_special(&raw_path) {
                        continue;
                    }
                    if let Ok(meta) = std::fs::metadata(&raw_path) {
                        if policy.is_some()
                            && !std::fs::canonicalize(&raw_path)
                                .ok()
                                .is_some_and(|c| policy_permits_path(policy, &c, meta.is_dir()))
                        {
                            continue;
                        }
                        if meta.is_dir() {
                            let dir_kind = match kind {
                                WatchEventKind::Create => WatchEventKind::CreateDir,
                                WatchEventKind::Remove => WatchEventKind::RemoveDir,
                                _ => continue,
                            };
                            if let Ok(url) = Url::from_file_path(&raw_path) {
                                out.push((
                                    raw_path,
                                    WatchEvent {
                                        url,
                                        kind: dir_kind,
                                    },
                                ));
                            }
                            continue;
                        }
                    } else if kind == WatchEventKind::Remove
                        && matches!(
                            event.kind,
                            EventKind::Remove(notify::event::RemoveKind::Folder)
                        )
                    {
                        if let Ok(url) = Url::from_file_path(&raw_path) {
                            out.push((
                                raw_path,
                                WatchEvent {
                                    url,
                                    kind: WatchEventKind::RemoveDir,
                                },
                            ));
                        }
                        continue;
                    }
                    if let Ok(url) = Url::from_file_path(&raw_path) {
                        out.push((raw_path, WatchEvent { url, kind }));
                    }
                    continue;
                }

                let logical_paths = {
                    let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    let mapped = reg.map_canonical_event_path(&raw_path);
                    if mapped.is_empty() && raw_path.starts_with(&self.canonical_root) {
                        vec![raw_path]
                    } else {
                        mapped
                    }
                };

                for path in logical_paths {
                    if self.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    if is_non_regular_special(&path) || is_temporary_path(&path) {
                        continue;
                    }
                    let Some(rel) = relative_posix(&self.canonical_root, &path) else {
                        if kind == WatchEventKind::Remove && path == self.canonical_root {
                            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                            unwatch_dir_tree(&mut reg, &path);
                        }
                        continue;
                    };

                    let emitted_kind = match kind {
                        WatchEventKind::Remove => {
                            let was_watched_dir = {
                                let mut reg =
                                    self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                unwatch_dir_tree(&mut reg, &path)
                            };
                            let is_dir = was_watched_dir
                                || matches!(
                                    event.kind,
                                    EventKind::Remove(notify::event::RemoveKind::Folder)
                                );
                            if let Some(ref f) = self.keep
                                && !passes_filter(f, &rel, is_dir)
                            {
                                continue;
                            }
                            if is_dir {
                                WatchEventKind::RemoveDir
                            } else {
                                WatchEventKind::Remove
                            }
                        }
                        WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                            match std::fs::metadata(&path) {
                                Ok(meta) if meta.is_dir() => {
                                    if self
                                        .keep
                                        .as_deref()
                                        .is_some_and(|f| !passes_filter(f, &rel, true))
                                    {
                                        continue;
                                    }
                                    let mut scan_errors = Vec::new();
                                    let canon_now = std::fs::canonicalize(&path).ok();
                                    if policy.is_some()
                                        && !canon_now
                                            .as_deref()
                                            .is_some_and(|c| policy_permits_path(policy, c, true))
                                    {
                                        let mut reg =
                                            self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                        unwatch_dir_tree(&mut reg, &path);
                                        continue;
                                    }
                                    let discovered_files = {
                                        let mut reg =
                                            self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                        let needs_register = match (
                                            reg.logical_to_canonical.get(&path),
                                            canon_now.as_ref(),
                                        ) {
                                            (Some(existing), Some(current))
                                                if existing == current =>
                                            {
                                                false
                                            }
                                            (Some(_), _) => {
                                                unwatch_dir_tree(&mut reg, &path);
                                                true
                                            }
                                            (None, _) => true,
                                        };
                                        if !needs_register {
                                            Vec::new()
                                        } else if let Some(canon) = canon_now {
                                            register_dir_tree_with_canonical(
                                                &mut reg,
                                                &self.canonical_root,
                                                &path,
                                                canon,
                                                path.parent(),
                                                self.keep.as_deref(),
                                                policy,
                                                watcher.url(),
                                                false,
                                                true,
                                                &self.stop_flag,
                                                &mut scan_errors,
                                            )
                                            .unwrap_or_default()
                                        } else {
                                            register_dir_tree(
                                                &mut reg,
                                                &self.canonical_root,
                                                &path,
                                                path.parent(),
                                                self.keep.as_deref(),
                                                policy,
                                                watcher.url(),
                                                false,
                                                true,
                                                &self.stop_flag,
                                                &mut scan_errors,
                                            )
                                            .unwrap_or_default()
                                        }
                                    };
                                    for err in scan_errors {
                                        if self.stop_flag.load(Ordering::Acquire)
                                            || watcher.is_closed()
                                        {
                                            break;
                                        }
                                        watcher.emit_error(err);
                                    }
                                    for file_path in discovered_files {
                                        if !is_temporary_path(&file_path)
                                            && let Ok(file_url) = Url::from_file_path(&file_path)
                                        {
                                            out.push((
                                                file_path,
                                                WatchEvent {
                                                    url: file_url,
                                                    kind: WatchEventKind::Create,
                                                },
                                            ));
                                        }
                                    }
                                    if kind == WatchEventKind::Create {
                                        WatchEventKind::CreateDir
                                    } else {
                                        continue;
                                    }
                                }
                                Ok(_) => {
                                    {
                                        let mut reg =
                                            self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                        if reg.logical_to_canonical.contains_key(&path) {
                                            unwatch_dir_tree(&mut reg, &path);
                                        }
                                    }
                                    if self
                                        .keep
                                        .as_deref()
                                        .is_some_and(|f| !passes_filter(f, &rel, false))
                                    {
                                        continue;
                                    }
                                    if policy.is_some()
                                        && !std::fs::canonicalize(&path)
                                            .ok()
                                            .is_some_and(|c| policy_permits_path(policy, &c, false))
                                    {
                                        continue;
                                    }
                                    kind
                                }
                                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                    let was_watched_dir = {
                                        let mut reg =
                                            self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                        unwatch_dir_tree(&mut reg, &path)
                                    };
                                    if policy.is_some()
                                        && std::fs::symlink_metadata(&path)
                                            .is_ok_and(|m| m.file_type().is_symlink())
                                    {
                                        continue;
                                    }
                                    let is_dir = was_watched_dir
                                        || matches!(
                                            event.kind,
                                            EventKind::Create(notify::event::CreateKind::Folder)
                                                | EventKind::Remove(
                                                    notify::event::RemoveKind::Folder
                                                )
                                        );
                                    if self
                                        .keep
                                        .as_deref()
                                        .is_some_and(|f| !passes_filter(f, &rel, is_dir))
                                    {
                                        continue;
                                    }
                                    if is_dir {
                                        if kind == WatchEventKind::Create {
                                            WatchEventKind::CreateDir
                                        } else {
                                            continue;
                                        }
                                    } else {
                                        kind
                                    }
                                }
                                Err(err) => {
                                    if classify_io_error(&err, Operation::Stat)
                                        != FsErrorCode::InvalidPath
                                    {
                                        let err_url = path_to_dir_url(&path, watcher.url());
                                        watcher.emit_error(to_fs_error(
                                            err,
                                            &err_url,
                                            Operation::Stat,
                                        ));
                                    }
                                    continue;
                                }
                            }
                        }
                        WatchEventKind::CreateDir | WatchEventKind::RemoveDir => kind,
                    };

                    if let Ok(url) = Url::from_file_path(&path) {
                        out.push((
                            path,
                            WatchEvent {
                                url,
                                kind: emitted_kind,
                            },
                        ));
                    }
                }
            }
            out
        }
    }

    // --- O(log n) min-heap debounce queue & event loops ---

    struct PendingEntry {
        url: Url,
        kind: WatchEventKind,
        deadline: StdInstant,
        generation: u64,
    }

    #[derive(Eq, PartialEq)]
    struct HeapItem {
        deadline: Reverse<StdInstant>,
        generation: u64,
        path: PathBuf,
    }

    impl Ord for HeapItem {
        fn cmp(&self, other: &Self) -> CmpOrdering {
            self.deadline
                .cmp(&other.deadline)
                .then_with(|| other.generation.cmp(&self.generation))
                .then_with(|| other.path.cmp(&self.path))
        }
    }

    impl PartialOrd for HeapItem {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
            Some(self.cmp(other))
        }
    }

    #[derive(Default)]
    pub struct DebounceQueue {
        pending: HashMap<PathBuf, PendingEntry>,
        heap: BinaryHeap<HeapItem>,
        next_generation: u64,
    }

    impl DebounceQueue {
        pub fn push(&mut self, path: PathBuf, event: WatchEvent, deadline: StdInstant) {
            let generation = self.next_generation;
            self.next_generation = self.next_generation.wrapping_add(1);
            self.pending
                .entry(path.clone())
                .and_modify(|e| {
                    e.url = event.url.clone();
                    e.kind = merge_event_kind(e.kind, event.kind);
                    e.deadline = deadline;
                    e.generation = generation;
                })
                .or_insert(PendingEntry {
                    url: event.url,
                    kind: event.kind,
                    deadline,
                    generation,
                });
            self.heap.push(HeapItem {
                deadline: Reverse(deadline),
                generation,
                path,
            });
        }

        pub fn peek_deadline(&mut self) -> Option<StdInstant> {
            while let Some(top) = self.heap.peek() {
                match self.pending.get(&top.path) {
                    Some(entry) if entry.generation == top.generation => {
                        return Some(entry.deadline);
                    }
                    _ => {
                        self.heap.pop();
                    }
                }
            }
            None
        }

        pub fn pop_expired(&mut self, now: StdInstant, out: &mut Vec<WatchEvent>) {
            while let Some(top) = self.heap.peek() {
                if top.deadline.0 > now {
                    break;
                }
                let Some(item) = self.heap.pop() else {
                    break;
                };
                if self
                    .pending
                    .get(&item.path)
                    .is_some_and(|e| e.generation == item.generation)
                    && let Some(entry) = self.pending.remove(&item.path)
                {
                    out.push(WatchEvent {
                        url: entry.url,
                        kind: entry.kind,
                    });
                }
            }
        }

        pub fn clear(&mut self) {
            self.pending.clear();
            self.heap.clear();
        }

        #[allow(clippy::len_without_is_empty)]
        pub fn len(&self) -> usize {
            self.pending.len()
        }
    }

    enum FlushOutcome {
        WaitUntil(StdInstant),
        WaitIndefinitely,
        Flushed,
        Stopped,
    }

    struct DebounceLoopState {
        queue: DebounceQueue,
        expired: Vec<WatchEvent>,
        debounce: Option<Duration>,
        overflow: Arc<AtomicBool>,
        stop_flag: Arc<AtomicBool>,
    }

    impl DebounceLoopState {
        fn new(
            debounce: Option<Duration>,
            overflow: Arc<AtomicBool>,
            stop_flag: Arc<AtomicBool>,
        ) -> Self {
            Self {
                queue: DebounceQueue::default(),
                expired: Vec::new(),
                debounce,
                overflow,
                stop_flag,
            }
        }

        fn active_watcher(&mut self, processor: &EventProcessor) -> Option<Arc<Watcher>> {
            if self.stop_flag.load(Ordering::Acquire) {
                self.queue.clear();
                return None;
            }
            let watcher = processor.watcher.upgrade().filter(|w| !w.is_closed());
            if watcher.is_none() {
                self.stop_flag.store(true, Ordering::Release);
                self.queue.clear();
            }
            watcher
        }

        fn check_overflow(&mut self, processor: &EventProcessor) -> bool {
            let Some(watcher) = self.active_watcher(processor) else {
                return false;
            };
            if self.overflow.swap(false, Ordering::AcqRel) {
                watcher.emit_error(FsError::new(
                    FsErrorCode::Busy,
                    Some(watcher.url().clone()),
                    "watch event queue overflowed; some filesystem events may have been dropped",
                ));
            }
            true
        }

        fn flush_expired(&mut self, processor: &EventProcessor) -> FlushOutcome {
            let Some(next_deadline) = self.queue.peek_deadline() else {
                return FlushOutcome::WaitIndefinitely;
            };
            let now = StdInstant::now();
            if next_deadline > now {
                return FlushOutcome::WaitUntil(next_deadline);
            }
            self.expired.clear();
            self.queue.pop_expired(now, &mut self.expired);
            let Some(watcher) = self.active_watcher(processor) else {
                return FlushOutcome::Stopped;
            };
            for ev in self.expired.drain(..) {
                if self.stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                    self.stop_flag.store(true, Ordering::Release);
                    self.queue.clear();
                    return FlushOutcome::Stopped;
                }
                watcher.emit_event(ev);
            }
            FlushOutcome::Flushed
        }

        fn apply_events(
            &mut self,
            processor: &EventProcessor,
            events: Vec<(PathBuf, WatchEvent)>,
        ) -> bool {
            let Some(watcher) = self.active_watcher(processor) else {
                return false;
            };
            match self.debounce {
                Some(window) => {
                    let deadline = StdInstant::now() + window;
                    for (path, ev) in events {
                        self.queue.push(path, ev, deadline);
                    }
                }
                None => {
                    for (_, ev) in events {
                        if self.stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                            self.stop_flag.store(true, Ordering::Release);
                            self.queue.clear();
                            return false;
                        }
                        watcher.emit_event(ev);
                    }
                }
            }
            true
        }

        fn handle_error(&mut self, processor: &EventProcessor, err: notify::Error) -> bool {
            let Some(watcher) = self.active_watcher(processor) else {
                return false;
            };
            watcher.emit_error(notify_error_to_fs_error(err, watcher.url()));
            true
        }

        fn handle_dispose(&mut self) -> bool {
            self.stop_flag.store(true, Ordering::Release);
            self.queue.clear();
            false
        }

        fn finish(mut self, processor: &EventProcessor) {
            self.queue.clear();
            self.stop_flag.store(true, Ordering::Release);
            processor
                .registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .dispose();
        }
    }

    pub fn run_event_loop(
        processor: EventProcessor,
        rx: mpsc::Receiver<WatchMsg>,
        debounce: Option<Duration>,
        overflow: Arc<AtomicBool>,
        stop_flag: Arc<AtomicBool>,
    ) {
        let mut state = DebounceLoopState::new(debounce, overflow, stop_flag);
        loop {
            if !state.check_overflow(&processor) {
                break;
            }
            let msg = match state.flush_expired(&processor) {
                FlushOutcome::Flushed => continue,
                FlushOutcome::Stopped => break,
                FlushOutcome::WaitUntil(deadline) => {
                    match rx.recv_timeout(deadline.saturating_duration_since(StdInstant::now())) {
                        Ok(msg) => msg,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                FlushOutcome::WaitIndefinitely => match rx.recv() {
                    Ok(msg) => msg,
                    Err(mpsc::RecvError) => break,
                },
            };
            let keep = match msg {
                WatchMsg::Event(event) => {
                    state.active_watcher(&processor).is_some()
                        && state.apply_events(&processor, processor.process(event))
                }
                WatchMsg::Error(err) => state.handle_error(&processor, err),
                WatchMsg::Dispose => state.handle_dispose(),
            };
            if !keep {
                break;
            }
        }
        state.finish(&processor);
    }

    pub async fn run_async_event_loop(
        processor: Arc<EventProcessor>,
        mut rx: tokio::sync::mpsc::Receiver<WatchMsg>,
        debounce: Option<Duration>,
        overflow: Arc<AtomicBool>,
        stop_flag: Arc<AtomicBool>,
    ) {
        let mut state = DebounceLoopState::new(debounce, overflow, stop_flag);
        loop {
            if !state.check_overflow(&processor) {
                break;
            }
            let msg = match state.flush_expired(&processor) {
                FlushOutcome::Flushed => continue,
                FlushOutcome::Stopped => break,
                FlushOutcome::WaitUntil(deadline) => {
                    let tokio_deadline = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        biased;
                        maybe_msg = rx.recv() => match maybe_msg {
                            Some(msg) => msg,
                            None => break,
                        },
                        () = tokio::time::sleep_until(tokio_deadline) => continue,
                    }
                }
                FlushOutcome::WaitIndefinitely => match rx.recv().await {
                    Some(msg) => msg,
                    None => break,
                },
            };
            let keep = match msg {
                WatchMsg::Event(event) => {
                    if state.active_watcher(&processor).is_none() {
                        false
                    } else {
                        let proc_clone = Arc::clone(&processor);
                        match tokio::task::spawn_blocking(move || proc_clone.process(event)).await {
                            Ok(events) => state.apply_events(&processor, events),
                            Err(_) => false,
                        }
                    }
                }
                WatchMsg::Error(err) => state.handle_error(&processor, err),
                WatchMsg::Dispose => state.handle_dispose(),
            };
            if !keep {
                break;
            }
        }
        state.finish(&processor);
    }

    // --- WatchSession & entry points ---

    pub struct WatchSession {
        registry: Arc<Mutex<WatchRegistry>>,
        disposer: Option<WatchDisposer>,
    }

    impl WatchSession {
        pub fn watched_dirs(&self) -> HashSet<PathBuf> {
            self.registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .watched_logical_dirs()
        }

        pub fn into_disposer(mut self) -> WatchDisposer {
            self.disposer.take().unwrap_or_else(|| Box::new(|| {}))
        }

        pub fn dispose(&mut self) {
            if let Some(disposer) = self.disposer.take() {
                disposer();
            }
        }
    }

    impl Drop for WatchSession {
        fn drop(&mut self) {
            self.dispose();
        }
    }

    fn create_notify_watcher(
        url: &Url,
        stop_cb: Arc<AtomicBool>,
        overflow_cb: Arc<AtomicBool>,
        try_send: impl Fn(WatchMsg) -> Result<(), bool> + Send + 'static,
    ) -> FsResult<RecommendedWatcher> {
        RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if stop_cb.load(Ordering::Acquire) {
                    return;
                }
                let msg = match res {
                    Ok(event) => WatchMsg::Event(event),
                    Err(err) => WatchMsg::Error(err),
                };
                if let Err(true) = try_send(msg) {
                    overflow_cb.store(true, Ordering::Release);
                }
            },
            Config::default(),
        )
        .map_err(|err| notify_error_to_fs_error(err, url))
    }

    pub fn start_watch(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchSession> {
        let keep = watcher
            .options()
            .filter
            .as_ref()
            .map(compile_filter)
            .transpose()?
            .map(Arc::new);
        let debounce = watcher
            .options()
            .debounce_ms
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis);

        let (is_file, canonical_root, target_file) = match std::fs::canonicalize(&filename) {
            Ok(canonical) => {
                if std::fs::metadata(&canonical).is_ok_and(|m| m.is_dir()) {
                    (false, canonical.clone(), canonical)
                } else {
                    let root = canonical
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| canonical.clone());
                    (true, root, canonical)
                }
            }
            Err(_) => {
                let root = filename
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| filename.clone());
                let canonical_root = std::fs::canonicalize(&root).unwrap_or(root);
                let target_file = filename
                    .file_name()
                    .map(|name| canonical_root.join(name))
                    .unwrap_or_else(|| filename.clone());
                (true, canonical_root, target_file)
            }
        };

        let capacity = WATCH_CHANNEL_CAPACITY.max(1);
        let overflow = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (tx, rx) = tokio::sync::mpsc::channel::<WatchMsg>(capacity);
            let tx_cb = tx.clone();
            let notify_watcher = create_notify_watcher(
                watcher.url(),
                Arc::clone(&stop_flag),
                Arc::clone(&overflow),
                move |msg| {
                    tx_cb
                        .try_send(msg)
                        .map_err(|e| matches!(e, tokio::sync::mpsc::error::TrySendError::Full(_)))
                },
            )?;
            let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(notify_watcher))));
            registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .register_dir(canonical_root.clone(), canonical_root.clone(), None)
                .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

            let processor = Arc::new(EventProcessor {
                watcher: Arc::downgrade(&watcher),
                registry: Arc::clone(&registry),
                canonical_root: canonical_root.clone(),
                target_file,
                is_file,
                keep: keep.clone(),
                stop_flag: Arc::clone(&stop_flag),
            });
            handle.spawn(run_async_event_loop(
                processor,
                rx,
                debounce,
                overflow,
                Arc::clone(&stop_flag),
            ));

            if is_file {
                watcher.emit_ready();
            } else {
                let (scan_registry, scan_watcher, scan_url, scan_stop) = (
                    Arc::clone(&registry),
                    Arc::downgrade(&watcher),
                    watcher.url().clone(),
                    Arc::clone(&stop_flag),
                );
                handle.spawn_blocking(move || {
                    let mut scan_errors = Vec::new();
                    {
                        let Some(w) = scan_watcher.upgrade().filter(|w| !w.is_closed()) else {
                            scan_stop.store(true, Ordering::Release);
                            scan_registry
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .dispose();
                            return;
                        };
                        let policy = w.policy().cloned();
                        drop(w);
                        let mut reg = scan_registry.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = register_dir_tree_with_canonical(
                            &mut reg,
                            &canonical_root,
                            &canonical_root,
                            canonical_root.clone(),
                            None,
                            keep.as_deref(),
                            policy.as_deref(),
                            &scan_url,
                            false,
                            false,
                            &scan_stop,
                            &mut scan_errors,
                        );
                    }
                    let Some(w) = scan_watcher.upgrade() else {
                        scan_stop.store(true, Ordering::Release);
                        scan_registry
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .dispose();
                        return;
                    };
                    for err in scan_errors {
                        if scan_stop.load(Ordering::Acquire) || w.is_closed() {
                            break;
                        }
                        w.emit_error(err);
                    }
                    if !scan_stop.load(Ordering::Acquire) && !w.is_closed() {
                        w.emit_ready();
                    }
                });
            }

            let (registry_dispose, stop_dispose) = (Arc::clone(&registry), Arc::clone(&stop_flag));
            return Ok(WatchSession {
                registry,
                disposer: Some(Box::new(move || {
                    stop_dispose.store(true, Ordering::Release);
                    let _ = tx.try_send(WatchMsg::Dispose);
                    registry_dispose
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .dispose();
                })),
            });
        }

        let (tx, rx) = mpsc::sync_channel::<WatchMsg>(capacity);
        let tx_cb = tx.clone();
        let notify_watcher = create_notify_watcher(
            watcher.url(),
            Arc::clone(&stop_flag),
            Arc::clone(&overflow),
            move |msg| {
                tx_cb
                    .try_send(msg)
                    .map_err(|e| matches!(e, TrySendError::Full(_)))
            },
        )?;
        let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(notify_watcher))));

        let mut scan_errors = Vec::new();
        {
            let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
            if is_file {
                reg.register_dir(canonical_root.clone(), canonical_root.clone(), None)
                    .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;
            } else {
                register_dir_tree_with_canonical(
                    &mut reg,
                    &canonical_root,
                    &canonical_root,
                    canonical_root.clone(),
                    None,
                    keep.as_deref(),
                    watcher.policy().map(Arc::as_ref),
                    watcher.url(),
                    true,
                    false,
                    &stop_flag,
                    &mut scan_errors,
                )?;
            }
        }
        for err in scan_errors {
            if stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                break;
            }
            watcher.emit_error(err);
        }

        let processor = EventProcessor {
            watcher: Arc::downgrade(&watcher),
            registry: Arc::clone(&registry),
            canonical_root,
            target_file,
            is_file,
            keep,
            stop_flag: Arc::clone(&stop_flag),
        };
        let stop_worker = Arc::clone(&stop_flag);
        if let Err(err) = std::thread::Builder::new()
            .name("cordis-fs-watcher".to_owned())
            .spawn(move || run_event_loop(processor, rx, debounce, overflow, stop_worker))
        {
            stop_flag.store(true, Ordering::Release);
            registry.lock().unwrap_or_else(|e| e.into_inner()).dispose();
            return Err(to_fs_error(err, watcher.url(), Operation::Stat));
        }
        watcher.emit_ready();

        let (registry_dispose, stop_dispose) = (Arc::clone(&registry), Arc::clone(&stop_flag));
        Ok(WatchSession {
            registry,
            disposer: Some(Box::new(move || {
                stop_dispose.store(true, Ordering::Release);
                let _ = tx.try_send(WatchMsg::Dispose);
                registry_dispose
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .dispose();
            })),
        })
    }

    pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
        start_watch(watcher, filename).map(WatchSession::into_disposer)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod provider {
    use std::collections::VecDeque;
    use std::ffi::OsStr;
    use std::fs::{FileType, Metadata};
    use std::io::{self, Read, Seek};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;

    use futures_util::{StreamExt, stream};
    use tokio::io::AsyncWriteExt;
    use url::Url;

    use crate::fs::current_local_confinement;
    use crate::{
        AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
        DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability,
        ReadOptions, ReadResult, ReadlinkResult, RealpathResult, ResolveAndStatResult, Stats,
        SupportedOps, TransferOptions, WatchDisposer, Watcher, WriteResult,
    };

    use super::error::{Operation, to_fs_error};
    use super::watcher::watch_path;

    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// Maximum number of symbolic links followed by `realpath()` to a missing entry.
    pub const MAX_LINKS: usize = 40;
    pub const CHUNK_SIZE: usize = 256 * 1024;
    const READDIR_BATCH_SIZE: usize = 128;
    const READAHEAD_CAP: usize = 4;

    struct ResolvedFilePath {
        path: PathBuf,
        trailing_sep: bool,
    }

    async fn spawn_fs<T: Send + 'static>(
        url: &Url,
        f: impl FnOnce() -> FsResult<T> + Send + 'static,
    ) -> FsResult<T> {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string()))?
    }

    fn is_drive_relative(path: &Path) -> bool {
        let Some(s) = path.to_str() else {
            return false;
        };
        let b = s.as_bytes();
        b.len() >= 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && !b.get(2).is_some_and(|&c| c == b'/' || c == b'\\')
    }

    fn to_path(url: &Url) -> FsResult<ResolvedFilePath> {
        if url.scheme() != "file" {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("invalid file URL {:?}", url.as_str()),
            ));
        }
        #[cfg(not(windows))]
        if let Some(host) = url.host_str()
            && !host.is_empty()
            && host != "localhost"
        {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("invalid file URL {:?}", url.as_str()),
            ));
        }
        let path = url.to_file_path().map_err(|()| {
            FsError::invalid_path(
                Some(url.clone()),
                format!("invalid file URL {:?}", url.as_str()),
            )
        })?;
        #[cfg(windows)]
        if is_drive_relative(&path) {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!(
                    "expected an absolute path, got drive-relative {:?} from {:?}",
                    path,
                    url.as_str()
                ),
            ));
        }
        let _ = is_drive_relative(&path);
        let trailing_sep = path.parent().is_some() && url.path().ends_with('/');
        Ok(ResolvedFilePath { path, trailing_sep })
    }

    fn to_entry(path: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            let bytes = path.as_os_str().as_bytes();
            let mut end = bytes.len();
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            PathBuf::from(OsStr::from_bytes(&bytes[..end]))
        }
        #[cfg(not(unix))]
        {
            let s = path.to_string_lossy();
            let trimmed = s.trim_end_matches(['/', '\\']);
            if trimmed.is_empty() || (trimmed.len() == 2 && trimmed.ends_with(':')) {
                path.to_path_buf()
            } else {
                PathBuf::from(trimmed)
            }
        }
    }

    fn assert_file(resolved: &ResolvedFilePath, url: &Url) -> FsResult<()> {
        if resolved.trailing_sep {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("expected a file at {url}"),
            ));
        }
        Ok(())
    }

    async fn assert_directory(
        entry: &Path,
        meta: &Metadata,
        url: &Url,
        op: Operation,
    ) -> FsResult<Metadata> {
        let target = if meta.file_type().is_symlink() {
            tokio::fs::metadata(entry)
                .await
                .map_err(|err| to_fs_error(err, url, op))?
        } else {
            meta.clone()
        };
        if !target.is_dir() {
            return Err(FsError::new(
                FsErrorCode::NotADirectory,
                Some(url.clone()),
                format!("expected a directory at {url}"),
            ));
        }
        Ok(target)
    }

    fn entry_type_from_ft(ft: FileType) -> EntryType {
        if ft.is_file() {
            EntryType::File
        } else if ft.is_dir() {
            EntryType::Directory
        } else if ft.is_symlink() {
            EntryType::Symlink
        } else {
            EntryType::Other
        }
    }

    fn mtime_millis(meta: &Metadata) -> i64 {
        match meta.modified() {
            Ok(time) => match time.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_millis() as i64,
                Err(e) => -(e.duration().as_millis() as i64),
            },
            Err(_) => 0,
        }
    }

    fn to_version(meta: &Metadata) -> String {
        #[cfg(unix)]
        {
            let mtime_ns = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
            let ctime_ns = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
            format!(
                "{}-{}-{}-{}-{}",
                meta.dev(),
                meta.ino(),
                mtime_ns,
                ctime_ns,
                meta.size()
            )
        }
        #[cfg(not(unix))]
        {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let ctime_ns = meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            format!("0-0-{mtime_ns}-{ctime_ns}-{}", meta.len())
        }
    }

    fn to_stats(meta: &Metadata) -> Stats {
        let entry_type = entry_type_from_ft(meta.file_type());
        #[cfg(unix)]
        let (mode, ino, dev) = (
            Some(meta.mode() & 0o7777),
            Some(meta.ino()),
            Some(meta.dev()),
        );
        #[cfg(not(unix))]
        let (mode, ino, dev) = (None, None, None);
        Stats {
            entry_type,
            size: meta.len(),
            mtime_ms: mtime_millis(meta),
            mode,
            ino,
            dev,
            version: (entry_type == EntryType::File).then(|| to_version(meta)),
        }
    }

    fn mismatch(url: &Url, if_match: &str, found: &str) -> FsError {
        FsError::new(
            FsErrorCode::VersionMismatch,
            Some(url.clone()),
            format!("expected a file of version {if_match:?} at {url}, found {found}"),
        )
    }

    fn match_file(url: &Url, meta: &Metadata, if_match: &str) -> FsResult<()> {
        if !meta.is_file() {
            return Err(mismatch(
                url,
                if_match,
                if meta.is_dir() {
                    "a directory"
                } else {
                    "an entry of another type"
                },
            ));
        }
        let version = to_version(meta);
        if version != if_match {
            return Err(mismatch(url, if_match, &format!("version {version:?}")));
        }
        Ok(())
    }

    fn decode_os_str(os: &OsStr, url: &Url) -> FsResult<String> {
        os.to_str().map(str::to_owned).ok_or_else(|| {
            FsError::invalid_path(
                Some(url.clone()),
                format!("cannot represent a path below {url}, which is not valid UTF-8"),
            )
        })
    }

    fn decode_path_to_url(path: &Path, trailing_sep: bool, url: &Url) -> FsResult<Url> {
        let final_path = PathBuf::from(decode_os_str(path.as_os_str(), url)?);
        let converted = if trailing_sep {
            Url::from_directory_path(&final_path)
        } else {
            Url::from_file_path(&final_path)
        };
        converted.map_err(|()| {
            FsError::invalid_path(
                Some(url.clone()),
                format!("cannot convert {final_path:?} to a file URL"),
            )
        })
    }

    fn link_target(filename: &Path, target: &str) -> PathBuf {
        #[cfg(windows)]
        {
            filename
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(target)
        }
        #[cfg(not(windows))]
        {
            let target_path = Path::new(target);
            if target_path.is_absolute() {
                return target_path.to_path_buf();
            }
            let mut joined = filename
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .as_os_str()
                .to_os_string();
            if !joined.as_bytes().ends_with(b"/") {
                joined.push("/");
            }
            joined.push(target);
            PathBuf::from(joined)
        }
    }

    fn has_trailing_sep_str(s: &str) -> bool {
        #[cfg(windows)]
        {
            s.ends_with('/') || s.ends_with('\\')
        }
        #[cfg(not(windows))]
        {
            s.ends_with('/')
        }
    }

    #[derive(Clone, Copy, Default)]
    struct LocalOpenSpec {
        read: bool,
        write: bool,
        append: bool,
        create: bool,
        create_new: bool,
        truncate: bool,
        mode: Option<u32>,
        allow_dir: bool,
    }

    #[cfg(unix)]
    fn build_unix_flags(spec: LocalOpenSpec) -> libc::c_int {
        let mut flags = if spec.read && (spec.write || spec.append) {
            libc::O_RDWR
        } else if spec.write || spec.append {
            libc::O_WRONLY
        } else {
            libc::O_RDONLY
        };
        if spec.append {
            flags |= libc::O_APPEND;
        }
        if spec.create_new {
            flags |= libc::O_CREAT | libc::O_EXCL;
        } else if spec.create {
            flags |= libc::O_CREAT;
        }
        if spec.truncate {
            flags |= libc::O_TRUNC;
        }
        flags | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }

    fn map_open_error(
        err: io::Error,
        url: &Url,
        op: Operation,
        if_match: Option<&str>,
        confined: bool,
    ) -> FsError {
        #[cfg(unix)]
        if let Some(errno) = err.raw_os_error() {
            if confined && (errno == libc::EXDEV || errno == libc::ELOOP) {
                return FsError::intercept_denied(
                    Some(url.clone()),
                    format!("confinement policy blocked symlink or escape while opening {url}"),
                )
                .with_cause(err);
            }
            if let Some(expected) = if_match {
                if errno == libc::ENOENT {
                    return mismatch(url, expected, "no entry").with_cause(err);
                }
                if errno == libc::ENXIO {
                    return mismatch(url, expected, "an entry of another type").with_cause(err);
                }
                if errno == libc::EISDIR {
                    return mismatch(url, expected, "a directory").with_cause(err);
                }
            }
            if errno == libc::ENXIO {
                return FsError::not_supported(
                    Some(url.clone()),
                    format!("cannot open non-regular file: {url}"),
                )
                .with_cause(err);
            }
        }
        if let Some(expected) = if_match {
            if err.kind() == io::ErrorKind::NotFound {
                return mismatch(url, expected, "no entry").with_cause(err);
            }
            if err.kind() == io::ErrorKind::IsADirectory {
                return mismatch(url, expected, "a directory").with_cause(err);
            }
        }
        let _ = confined;
        to_fs_error(err, url, op)
    }

    #[cfg(unix)]
    fn resolve_unrestricted_symlink_target(
        path: &Path,
        allow_missing_leaf: bool,
        url: &Url,
        op: Operation,
    ) -> FsResult<PathBuf> {
        let mut current = to_entry(path);
        for _ in 0..MAX_LINKS {
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let raw =
                        std::fs::read_link(&current).map_err(|err| to_fs_error(err, url, op))?;
                    let target = decode_os_str(raw.as_os_str(), url)?;
                    current = to_entry(&link_target(&current, &target));
                }
                Ok(_) => return Ok(current),
                Err(err) if allow_missing_leaf && err.kind() == io::ErrorKind::NotFound => {
                    return Ok(current);
                }
                Err(err) => return Err(to_fs_error(err, url, op)),
            }
        }
        Err(FsError::invalid_path(
            Some(url.clone()),
            format!("too many symbolic links at {url}"),
        ))
    }

    #[cfg(unix)]
    fn open_unrestricted_unix(
        path: &Path,
        spec: LocalOpenSpec,
        url: &Url,
        op: Operation,
        if_match: Option<&str>,
    ) -> FsResult<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;

        let build_opts = || {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(spec.read)
                .write(spec.write)
                .append(spec.append)
                .create_new(spec.create_new)
                .create(!spec.create_new && spec.create)
                .truncate(spec.truncate);
            if let Some(mode) = spec.mode {
                opts.mode(mode & 0o7777);
            }
            opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            opts
        };

        match build_opts().open(path) {
            Ok(file) => Ok(file),
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                let resolved = resolve_unrestricted_symlink_target(
                    path,
                    spec.create || spec.create_new,
                    url,
                    op,
                )?;
                build_opts()
                    .open(&resolved)
                    .map_err(|e| map_open_error(e, url, op, if_match, false))
            }
            Err(err) => Err(map_open_error(err, url, op, if_match, false)),
        }
    }

    #[cfg(unix)]
    fn open_confined_unix(
        path: &Path,
        root: &Path,
        spec: LocalOpenSpec,
        url: &Url,
        op: Operation,
        if_match: Option<&str>,
    ) -> FsResult<std::fs::File> {
        use super::sys::{open_beneath, open_pinned_root};

        let rel = path.strip_prefix(root).map_err(|_| {
            FsError::intercept_denied(
                Some(url.clone()),
                format!("path {url} escapes policy confinement root"),
            )
        })?;
        let flags = build_unix_flags(spec);
        let create_mode = spec.mode.unwrap_or(0o666) & 0o7777;

        let (root_fd, open_rel) = match open_pinned_root(root) {
            Ok(fd) => (fd, rel),
            Err(err)
                if rel.as_os_str().is_empty()
                    && (err.raw_os_error() == Some(libc::ENOTDIR)
                        || (err.raw_os_error() == Some(libc::ENOENT)
                            && (spec.create || spec.create_new)))
                    && root.parent().is_some()
                    && root.file_name().is_some() =>
            {
                let parent = root.parent().expect("checked parent");
                let leaf = root.file_name().expect("checked file_name");
                let fd = open_pinned_root(parent)
                    .map_err(|e| map_open_error(e, url, op, if_match, true))?;
                (fd, Path::new(leaf))
            }
            Err(err) => return Err(map_open_error(err, url, op, if_match, true)),
        };

        open_beneath(&root_fd, open_rel, flags, create_mode)
            .map_err(|err| map_open_error(err, url, op, if_match, true))
    }

    fn open_local_file(
        path: &Path,
        root: Option<&Path>,
        url: &Url,
        op: Operation,
        spec: LocalOpenSpec,
        if_match: Option<&str>,
    ) -> FsResult<(std::fs::File, Metadata)> {
        #[cfg(unix)]
        let file = if let Some(root_path) = root {
            open_confined_unix(path, root_path, spec, url, op, if_match)?
        } else {
            open_unrestricted_unix(path, spec, url, op, if_match)?
        };
        #[cfg(not(unix))]
        let file = {
            let _ = root;
            let mut opts = std::fs::OpenOptions::new();
            opts.read(spec.read)
                .write(spec.write)
                .append(spec.append)
                .create_new(spec.create_new)
                .create(!spec.create_new && spec.create)
                .truncate(spec.truncate);
            opts.open(path)
                .map_err(|err| map_open_error(err, url, op, if_match, false))?
        };

        let meta = file.metadata().map_err(|err| to_fs_error(err, url, op))?;
        if let Some(expected) = if_match {
            match_file(url, &meta, expected)?;
        } else if spec.allow_dir {
            if !meta.is_file() && !meta.is_dir() {
                return Err(FsError::not_supported(
                    Some(url.clone()),
                    format!("cannot operate on non-regular file: {url}"),
                ));
            }
        } else if meta.is_dir() {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("is a directory: {url}"),
            ));
        } else if !meta.is_file() {
            return Err(FsError::not_supported(
                Some(url.clone()),
                format!("cannot operate on non-regular file: {url}"),
            ));
        }
        Ok((file, meta))
    }

    struct ReaddirState {
        dir: Option<std::fs::ReadDir>,
        buffer: VecDeque<FsResult<DirEntry>>,
        url: Url,
    }

    pub fn read_dir_batch(
        mut dir: std::fs::ReadDir,
        url: &Url,
        batch_size: usize,
    ) -> (Option<std::fs::ReadDir>, VecDeque<FsResult<DirEntry>>) {
        let mut batch = VecDeque::with_capacity(batch_size);
        while batch.len() < batch_size {
            match dir.next() {
                Some(Ok(item)) => {
                    let name = match decode_os_str(&item.file_name(), url) {
                        Ok(name) => name,
                        Err(err) => {
                            batch.push_back(Err(err));
                            return (None, batch);
                        }
                    };
                    let ft = match item.file_type() {
                        Ok(ft) => ft,
                        Err(err) => {
                            batch.push_back(Err(to_fs_error(err, url, Operation::Readdir)));
                            return (None, batch);
                        }
                    };
                    batch.push_back(Ok(DirEntry {
                        name,
                        entry_type: entry_type_from_ft(ft),
                    }));
                }
                Some(Err(err)) => {
                    batch.push_back(Err(to_fs_error(err, url, Operation::Readdir)));
                    return (None, batch);
                }
                None => return (None, batch),
            }
        }
        (Some(dir), batch)
    }

    enum ReadInit {
        Empty {
            version: Option<String>,
        },
        Single {
            buf: Vec<u8>,
            version: Option<String>,
        },
        Stream {
            file: std::fs::File,
            first_chunk: Option<Vec<u8>>,
            offset: u64,
            effective_end: u64,
            version: Option<String>,
        },
    }

    pub fn read_regular_chunk(file: &mut std::fs::File, to_read: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(to_read);
        file.take(to_read as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn resolve_missing_canonical_url(path: &Path, trailing_sep: bool, url: &Url) -> Option<Url> {
        let mut entry = to_entry(path);
        let mut directory = trailing_sep;
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        let mut links = 0usize;
        loop {
            match std::fs::symlink_metadata(&entry) {
                Ok(m) if m.file_type().is_symlink() => {
                    if links >= MAX_LINKS {
                        return None;
                    }
                    links += 1;
                    let target =
                        decode_os_str(std::fs::read_link(&entry).ok()?.as_os_str(), url).ok()?;
                    if suffix.is_empty() && has_trailing_sep_str(&target) {
                        directory = true;
                    }
                    let mut next = to_entry(&link_target(&entry, &target));
                    for seg in suffix.drain(..).rev() {
                        next.push(seg);
                    }
                    entry = next;
                }
                Ok(_) => {
                    let mut canon = std::fs::canonicalize(&entry).ok()?;
                    for seg in suffix.iter().rev() {
                        canon.push(decode_os_str(seg, url).ok()?);
                    }
                    return decode_path_to_url(&canon, directory, url).ok();
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    suffix.push(entry.file_name()?.to_os_string());
                    entry = entry.parent()?.to_path_buf();
                }
                Err(_) => return None,
            }
        }
    }

    fn millis_to_system_time(ms: i64, url: &Url) -> FsResult<std::time::SystemTime> {
        let time = if ms >= 0 {
            UNIX_EPOCH.checked_add(std::time::Duration::from_millis(ms as u64))
        } else {
            UNIX_EPOCH.checked_sub(std::time::Duration::from_millis(ms.unsigned_abs()))
        };
        time.ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("timestamp {ms} ms out of range for {url}"),
            )
        })
    }

    /// Pure-Rust local OS filesystem provider on `tokio::fs` and `notify`.
    #[derive(Debug, Default, Clone)]
    pub struct LocalFs;

    impl LocalFs {
        pub fn new() -> Self {
            Self
        }
    }

    impl FsProvider for LocalFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                range: Some(RangeCapability::Unsigned),
                atomic: false,
                exclusive: true,
                conditional: ConditionalCapabilities {
                    stat: true,
                    read: true,
                    write: true,
                },
                append: true,
            }
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps::ALL
        }

        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                assert_file(&resolved, &url)?;
                let start = options.start.unwrap_or(0).max(0) as u64;
                let end = options.end.map(|e| e.max(0) as u64);
                let (open_path, open_root, open_url, if_match) = (
                    resolved.path,
                    current_local_confinement().primary,
                    url.clone(),
                    options.if_match,
                );
                let init = spawn_fs(&url, move || {
                    let (mut file, meta) = open_local_file(
                        &open_path,
                        open_root.as_deref(),
                        &open_url,
                        Operation::Read,
                        LocalOpenSpec {
                            read: true,
                            ..Default::default()
                        },
                        if_match.as_deref(),
                    )?;
                    let version = Some(to_version(&meta));
                    let file_len = meta.len();
                    if end.is_some_and(|e| e <= start) || start >= file_len {
                        return Ok(ReadInit::Empty { version });
                    }
                    if start > 0 {
                        file.seek(io::SeekFrom::Start(start))
                            .map_err(|err| to_fs_error(err, &open_url, Operation::Read))?;
                    }
                    let effective_end = end.map_or(file_len, |e| e.min(file_len));
                    let to_read = (effective_end - start).min(CHUNK_SIZE as u64) as usize;
                    let buf = read_regular_chunk(&mut file, to_read)
                        .map_err(|err| to_fs_error(err, &open_url, Operation::Read))?;
                    let n = buf.len();
                    if n == 0 {
                        return Ok(ReadInit::Empty { version });
                    }
                    let offset = start + n as u64;
                    if offset >= effective_end || n < to_read {
                        return Ok(ReadInit::Single { buf, version });
                    }
                    Ok(ReadInit::Stream {
                        file,
                        first_chunk: Some(buf),
                        offset,
                        effective_end,
                        version,
                    })
                })
                .await?;

                match init {
                    ReadInit::Empty { version } => Ok(ReadResult {
                        stream: crate::empty_stream(),
                        version,
                    }),
                    ReadInit::Single { buf, version } => Ok(ReadResult {
                        stream: crate::bytes_stream(buf),
                        version,
                    }),
                    ReadInit::Stream {
                        mut file,
                        first_chunk,
                        mut offset,
                        effective_end,
                        version,
                    } => {
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<FsResult<Vec<u8>>>(READAHEAD_CAP);
                        tokio::task::spawn_blocking(move || {
                            while offset < effective_end {
                                let to_read =
                                    (effective_end - offset).min(CHUNK_SIZE as u64) as usize;
                                match read_regular_chunk(&mut file, to_read) {
                                    Ok(buf) if buf.is_empty() => break,
                                    Ok(buf) => {
                                        let n = buf.len();
                                        offset += n as u64;
                                        if tx.blocking_send(Ok(buf)).is_err() || n < to_read {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        let _ = tx.blocking_send(Err(to_fs_error(
                                            err,
                                            &url,
                                            Operation::Read,
                                        )));
                                        break;
                                    }
                                }
                            }
                        });
                        let s = stream::unfold(
                            (first_chunk, rx),
                            |(mut first_chunk, mut rx)| async move {
                                if let Some(chunk) = first_chunk.take() {
                                    return Some((Ok(chunk), (first_chunk, rx)));
                                }
                                rx.recv().await.map(|item| (item, (first_chunk, rx)))
                            },
                        );
                        Ok(ReadResult {
                            stream: Box::pin(s),
                            version,
                        })
                    }
                }
            })
        }

        fn write(
            &self,
            url: Url,
            mut body: ByteStream,
            options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                assert_file(&resolved, &url)?;
                let open_root = current_local_confinement().primary;
                let (open_path, open_url, if_match) =
                    (resolved.path.clone(), url.clone(), options.if_match.clone());
                let spec = if if_match.is_some() {
                    LocalOpenSpec {
                        write: !options.append,
                        append: options.append,
                        ..Default::default()
                    }
                } else {
                    LocalOpenSpec {
                        write: !options.append,
                        append: options.append,
                        create: !options.exclusive,
                        create_new: options.exclusive,
                        truncate: !options.append && !options.exclusive,
                        mode: options.mode,
                        ..Default::default()
                    }
                };
                let std_file = spawn_fs(&url, move || {
                    open_local_file(
                        &open_path,
                        open_root.as_deref(),
                        &open_url,
                        Operation::Write,
                        spec,
                        if_match.as_deref(),
                    )
                    .map(|(f, _)| f)
                })
                .await?;
                let mut file = tokio::fs::File::from_std(std_file);

                let created_id: Option<(u64, u64)> = if options.exclusive {
                    #[cfg(unix)]
                    {
                        file.metadata().await.ok().map(|m| (m.dev(), m.ino()))
                    }
                    #[cfg(not(unix))]
                    {
                        Some((0, 0))
                    }
                } else {
                    None
                };

                let write_res: FsResult<()> = async {
                    #[cfg(unix)]
                    if let Some(mode) = options.mode {
                        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                    }
                    if options.if_match.is_some() && !options.append {
                        file.set_len(0)
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                    }
                    while let Some(chunk) = body.next().await {
                        file.write_all(&chunk?)
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                    }
                    file.flush()
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Write))
                }
                .await;

                drop(file);
                if let Err(err) = write_res {
                    if let Some((created_dev, created_ino)) = created_id {
                        #[cfg(unix)]
                        if let Ok(entry) = tokio::fs::symlink_metadata(&resolved.path).await
                            && entry.dev() == created_dev
                            && entry.ino() == created_ino
                        {
                            let _ = tokio::fs::remove_file(&resolved.path).await;
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (created_dev, created_ino);
                            let _ = tokio::fs::remove_file(&resolved.path).await;
                        }
                    }
                    return Err(err);
                }
                Ok(WriteResult::default())
            })
        }

        fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                if resolved.trailing_sep {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Access))?;
                    assert_directory(&entry, &meta, &url, Operation::Access).await?;
                }
                #[cfg(unix)]
                {
                    let c_path =
                        std::ffi::CString::new(entry.as_os_str().as_bytes()).map_err(|_| {
                            FsError::invalid_path(
                                Some(url.clone()),
                                format!("path contains NUL byte: {url}"),
                            )
                        })?;
                    let op_url = url.clone();
                    spawn_fs(&url, move || {
                        super::sys::check_access(&c_path, mode)
                            .map_err(|err| to_fs_error(err, &op_url, Operation::Access))
                    })
                    .await
                }
                #[cfg(not(unix))]
                {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Access))?;
                    if matches!(mode, AccessMode::Write) && meta.permissions().readonly() {
                        return Err(FsError::new(
                            FsErrorCode::PermissionDenied,
                            Some(url.clone()),
                            format!("permission denied: {url}"),
                        ));
                    }
                    Ok(())
                }
            })
        }

        fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                if resolved.trailing_sep {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::SetPermissions))?;
                    assert_directory(&entry, &meta, &url, Operation::SetPermissions).await?;
                }
                #[cfg(unix)]
                {
                    tokio::fs::set_permissions(
                        &entry,
                        std::fs::Permissions::from_mode(mode & 0o7777),
                    )
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::SetPermissions))
                }
                #[cfg(not(unix))]
                {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::SetPermissions))?;
                    let mut perms = meta.permissions();
                    perms.set_readonly((mode & 0o222) == 0);
                    tokio::fs::set_permissions(&entry, perms)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::SetPermissions))
                }
            })
        }

        fn set_times(
            &self,
            url: Url,
            atime_ms: Option<i64>,
            mtime_ms: Option<i64>,
        ) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                let open_root = current_local_confinement().primary;
                let trailing_sep = resolved.trailing_sep;
                let atime = atime_ms
                    .map(|ms| millis_to_system_time(ms, &url))
                    .transpose()?;
                let mtime = mtime_ms
                    .map(|ms| millis_to_system_time(ms, &url))
                    .transpose()?;
                let op_url = url.clone();
                spawn_fs(&url, move || {
                    let (first_spec, second_spec) = if cfg!(unix) {
                        (
                            LocalOpenSpec {
                                read: true,
                                allow_dir: true,
                                ..Default::default()
                            },
                            LocalOpenSpec {
                                write: true,
                                allow_dir: true,
                                ..Default::default()
                            },
                        )
                    } else {
                        (
                            LocalOpenSpec {
                                write: true,
                                allow_dir: true,
                                ..Default::default()
                            },
                            LocalOpenSpec {
                                read: true,
                                allow_dir: true,
                                ..Default::default()
                            },
                        )
                    };
                    let (file, meta) = match open_local_file(
                        &entry,
                        open_root.as_deref(),
                        &op_url,
                        Operation::SetTimes,
                        first_spec,
                        None,
                    ) {
                        Ok(pair) => pair,
                        Err(err) if !cfg!(unix) || err.code == FsErrorCode::PermissionDenied => {
                            open_local_file(
                                &entry,
                                open_root.as_deref(),
                                &op_url,
                                Operation::SetTimes,
                                second_spec,
                                None,
                            )?
                        }
                        Err(err) => return Err(err),
                    };
                    if trailing_sep && !meta.is_dir() {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(op_url.clone()),
                            format!("expected a directory at {op_url}"),
                        ));
                    }
                    let mut times = std::fs::FileTimes::new();
                    if let Some(a) = atime {
                        times = times.set_accessed(a);
                    }
                    if let Some(m) = mtime {
                        times = times.set_modified(m);
                    }
                    file.set_times(times)
                        .map_err(|err| to_fs_error(err, &op_url, Operation::SetTimes))
                })
                .await
            })
        }

        fn set_len(&self, url: Url, size: u64) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                assert_file(&resolved, &url)?;
                let (open_path, open_root, op_url) = (
                    resolved.path,
                    current_local_confinement().primary,
                    url.clone(),
                );
                spawn_fs(&url, move || {
                    let (file, _) = match open_local_file(
                        &open_path,
                        open_root.as_deref(),
                        &op_url,
                        Operation::SetLen,
                        LocalOpenSpec {
                            write: true,
                            ..Default::default()
                        },
                        None,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => {
                            #[cfg(windows)]
                            if err.code == FsErrorCode::PermissionDenied
                                && std::fs::metadata(&open_path).is_ok_and(|m| m.is_dir())
                            {
                                return Err(FsError::new(
                                    FsErrorCode::IsADirectory,
                                    Some(op_url.clone()),
                                    format!("is a directory: {op_url}"),
                                ));
                            }
                            return Err(err);
                        }
                    };
                    file.set_len(size)
                        .map_err(|err| to_fs_error(err, &op_url, Operation::SetLen))
                })
                .await
            })
        }

        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let (from, to) = (to_path(&src)?, to_path(&dest)?);
                let (source, target) = (to_entry(&from.path), to_entry(&to.path));
                if from.trailing_sep || to.trailing_sep {
                    let meta = tokio::fs::metadata(&source)
                        .await
                        .map_err(|err| to_fs_error(err, &src, Operation::Rename))?;
                    assert_directory(&source, &meta, &src, Operation::Rename).await?;
                }
                tokio::fs::rename(&source, &target)
                    .await
                    .map_err(|err| to_fs_error(err, &src, Operation::Rename))
            })
        }

        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                let meta = tokio::fs::symlink_metadata(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Remove))?;
                if resolved.trailing_sep {
                    assert_directory(&entry, &meta, &url, Operation::Remove).await?;
                }
                let res = if !meta.is_dir() {
                    tokio::fs::remove_file(&entry).await
                } else if recursive {
                    tokio::fs::remove_dir_all(&entry).await
                } else {
                    tokio::fs::remove_dir(&entry).await
                };
                res.map_err(|err| to_fs_error(err, &url, Operation::Remove))
            })
        }

        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                if resolved.trailing_sep {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Stat))?;
                    assert_directory(&entry, &meta, &url, Operation::Stat).await?;
                    return Ok(to_stats(&meta));
                }
                let meta = if follow {
                    tokio::fs::metadata(&entry).await
                } else {
                    tokio::fs::symlink_metadata(&entry).await
                }
                .map_err(|err| to_fs_error(err, &url, Operation::Stat))?;
                Ok(to_stats(&meta))
            })
        }

        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
            Box::pin(async move {
                let dir_path = to_path(&url)?.path;
                let op_url = url.clone();
                let dir = spawn_fs(&url, move || {
                    std::fs::read_dir(&dir_path)
                        .map_err(|err| to_fs_error(err, &op_url, Operation::Readdir))
                })
                .await?;
                let state = ReaddirState {
                    dir: Some(dir),
                    buffer: VecDeque::new(),
                    url,
                };
                let s = stream::unfold(state, |mut state| async move {
                    if let Some(item) = state.buffer.pop_front() {
                        return Some((item, state));
                    }
                    let dir = state.dir.take()?;
                    let batch_url = state.url.clone();
                    match tokio::task::spawn_blocking(move || {
                        read_dir_batch(dir, &batch_url, READDIR_BATCH_SIZE)
                    })
                    .await
                    {
                        Ok((next_dir, mut batch)) => {
                            state.dir = next_dir;
                            let item = batch.pop_front()?;
                            state.buffer = batch;
                            Some((item, state))
                        }
                        Err(err) => Some((
                            Err(FsError::new(
                                FsErrorCode::Unknown,
                                Some(state.url.clone()),
                                err.to_string(),
                            )),
                            state,
                        )),
                    }
                });
                Ok(Box::pin(s) as DirEntryStream)
            })
        }

        fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let entry = to_entry(&to_path(&url)?.path);
                if !recursive {
                    return tokio::fs::create_dir(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Mkdir));
                }
                if let Ok(meta) = tokio::fs::metadata(&entry).await {
                    return if meta.is_dir() {
                        Ok(())
                    } else {
                        Err(FsError::new(
                            FsErrorCode::AlreadyExists,
                            Some(url.clone()),
                            format!("file already exists: {url}"),
                        ))
                    };
                }
                tokio::fs::create_dir_all(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Mkdir))
            })
        }

        fn copy(
            &self,
            src: Url,
            dest: Url,
            exclusive: bool,
            _atomic: bool,
        ) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let (from, to) = (to_path(&src)?, to_path(&dest)?);
                assert_file(&from, &src)?;
                assert_file(&to, &dest)?;
                let confinement = current_local_confinement();
                let (from_path, to_path_buf, src_url, dest_url, src_root, dest_root) = (
                    from.path,
                    to.path,
                    src.clone(),
                    dest,
                    confinement.copy_src,
                    confinement.primary,
                );
                spawn_fs(&src, move || {
                    let (mut src_file, src_meta) = open_local_file(
                        &from_path,
                        src_root.as_deref(),
                        &src_url,
                        Operation::Copy,
                        LocalOpenSpec {
                            read: true,
                            ..Default::default()
                        },
                        None,
                    )?;
                    #[cfg(unix)]
                    let src_mode = src_meta.mode() & 0o7777;
                    #[cfg(not(unix))]
                    let _ = &src_meta;

                    let dest_spec = LocalOpenSpec {
                        write: true,
                        create: !exclusive,
                        create_new: exclusive,
                        truncate: !exclusive,
                        #[cfg(unix)]
                        mode: Some(src_mode),
                        ..Default::default()
                    };
                    let (mut dest_file, _) = match open_local_file(
                        &to_path_buf,
                        dest_root.as_deref(),
                        &dest_url,
                        Operation::Copy,
                        dest_spec,
                        None,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => {
                            #[cfg(windows)]
                            if err.code == FsErrorCode::PermissionDenied
                                && std::fs::metadata(&to_path_buf).is_ok_and(|m| m.is_dir())
                            {
                                return Err(FsError::new(
                                    FsErrorCode::IsADirectory,
                                    Some(dest_url.clone()),
                                    format!("is a directory: {dest_url}"),
                                ));
                            }
                            return Err(err);
                        }
                    };
                    #[cfg(unix)]
                    dest_file
                        .set_permissions(std::fs::Permissions::from_mode(src_mode))
                        .map_err(|err| to_fs_error(err, &dest_url, Operation::Copy))?;

                    let mut cloned = false;
                    #[cfg(target_os = "linux")]
                    if super::sys::try_ficlone(&src_file, &dest_file).is_ok() {
                        cloned = true;
                    }
                    if !cloned {
                        io::copy(&mut src_file, &mut dest_file)
                            .map_err(|err| to_fs_error(err, &src_url, Operation::Copy))?;
                    }
                    Ok(())
                })
                .await
            })
        }

        fn symlink(&self, target: String, url: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                if resolved.trailing_sep {
                    tokio::fs::symlink_metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Symlink))?;
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("an entry exists at {url}"),
                    ));
                }
                #[cfg(unix)]
                {
                    tokio::fs::symlink(&target, &entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Symlink))
                }
                #[cfg(windows)]
                {
                    let target_is_dir = entry
                        .parent()
                        .map(|p| p.join(&target))
                        .and_then(|p| std::fs::metadata(p).ok())
                        .is_some_and(|m| m.is_dir());
                    let res = if target_is_dir {
                        tokio::fs::symlink_dir(&target, &entry).await
                    } else {
                        tokio::fs::symlink_file(&target, &entry).await
                    };
                    res.map_err(|err| to_fs_error(err, &url, Operation::Symlink))
                }
            })
        }

        fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<ReadlinkResult>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let entry = to_entry(&resolved.path);
                if resolved.trailing_sep {
                    let meta = tokio::fs::metadata(&entry)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Readlink))?;
                    assert_directory(&entry, &meta, &url, Operation::Readlink).await?;
                    return Err(FsError::new(
                        FsErrorCode::NotALink,
                        Some(url.clone()),
                        format!("expected a symbolic link at {url}"),
                    ));
                }
                let target = tokio::fs::read_link(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Readlink))?;
                Ok(ReadlinkResult {
                    target: decode_os_str(target.as_os_str(), &url)?,
                })
            })
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let (fast_path, trailing_sep, fast_url) =
                    (resolved.path.clone(), resolved.trailing_sep, url.clone());
                let canonical = spawn_fs(&url, move || match std::fs::canonicalize(&fast_path) {
                    Ok(canon) => {
                        if trailing_sep {
                            let meta = std::fs::metadata(&canon)
                                .map_err(|err| to_fs_error(err, &fast_url, Operation::Realpath))?;
                            if !meta.is_dir() {
                                return Err(FsError::new(
                                    FsErrorCode::NotADirectory,
                                    Some(fast_url.clone()),
                                    format!("expected a directory at {fast_url}"),
                                ));
                            }
                        }
                        Ok(Some(canon))
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(err) => Err(to_fs_error(err, &fast_url, Operation::Realpath)),
                })
                .await?;

                if let Some(canon) = canonical {
                    return Ok(RealpathResult {
                        url: decode_path_to_url(&canon, false, &url)?,
                    });
                }

                let mut entry = to_entry(&resolved.path);
                let mut directory = resolved.trailing_sep;
                for links in 0.. {
                    let meta = match tokio::fs::symlink_metadata(&entry).await {
                        Ok(m) => Some(m),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                        Err(err) => return Err(to_fs_error(err, &url, Operation::Realpath)),
                    };
                    if let Some(m) = meta {
                        if m.file_type().is_symlink() {
                            if links == MAX_LINKS {
                                return Err(FsError::invalid_path(
                                    Some(url.clone()),
                                    format!("too many symbolic links at {url}"),
                                ));
                            }
                            let raw = tokio::fs::read_link(&entry)
                                .await
                                .map_err(|err| to_fs_error(err, &url, Operation::Realpath))?;
                            let target = decode_os_str(raw.as_os_str(), &url)?;
                            if has_trailing_sep_str(&target) {
                                directory = true;
                            }
                            entry = to_entry(&link_target(&entry, &target));
                            continue;
                        }
                        if directory && !m.is_dir() {
                            return Err(FsError::new(
                                FsErrorCode::NotADirectory,
                                Some(url.clone()),
                                format!("expected a directory at {url}"),
                            ));
                        }
                        let canon = tokio::fs::canonicalize(&entry)
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Realpath))?;
                        return Ok(RealpathResult {
                            url: decode_path_to_url(&canon, false, &url)?,
                        });
                    }

                    let parent_path = entry.parent().ok_or_else(|| {
                        FsError::new(
                            FsErrorCode::NotFound,
                            Some(url.clone()),
                            format!("no parent directory for {url}"),
                        )
                    })?;
                    let canon_parent = tokio::fs::canonicalize(parent_path)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Realpath))?;
                    let mut full = PathBuf::from(decode_os_str(canon_parent.as_os_str(), &url)?);
                    let leaf = entry.file_name().ok_or_else(|| {
                        FsError::invalid_path(
                            Some(url.clone()),
                            format!("missing filename component in {url}"),
                        )
                    })?;
                    full.push(decode_os_str(leaf, &url)?);
                    return Ok(RealpathResult {
                        url: decode_path_to_url(&full, directory, &url)?,
                    });
                }
                unreachable!()
            })
        }

        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            let entry = to_entry(&to_path(watcher.url())?.path);
            watch_path(watcher, entry)
        }

        fn resolve_and_stat(
            &self,
            url: Url,
            follow: bool,
        ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
            Box::pin(async move {
                let resolved = to_path(&url)?;
                let (fast_path, trailing_sep, fast_url) =
                    (resolved.path, resolved.trailing_sep, url.clone());
                spawn_fs(&url, move || {
                    if follow || trailing_sep {
                        let canon = match std::fs::canonicalize(&fast_path) {
                            Ok(canon) => canon,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                let err_url = resolve_missing_canonical_url(
                                    &fast_path,
                                    trailing_sep,
                                    &fast_url,
                                )
                                .unwrap_or(fast_url);
                                return Err(to_fs_error(err, &err_url, Operation::Stat));
                            }
                            Err(err) => return Err(to_fs_error(err, &fast_url, Operation::Stat)),
                        };
                        let meta = std::fs::metadata(&canon)
                            .map_err(|err| to_fs_error(err, &fast_url, Operation::Stat))?;
                        if trailing_sep && !meta.is_dir() {
                            return Err(FsError::new(
                                FsErrorCode::NotADirectory,
                                Some(fast_url.clone()),
                                format!("expected a directory at {fast_url}"),
                            ));
                        }
                        return Ok(ResolveAndStatResult {
                            url: decode_path_to_url(&canon, false, &fast_url)?,
                            stats: to_stats(&meta),
                        });
                    }

                    let entry = to_entry(&fast_path);
                    let (resolved_path, meta) = if let (Some(parent), Some(file_name)) =
                        (entry.parent(), entry.file_name())
                    {
                        let canon_parent = match std::fs::canonicalize(parent) {
                            Ok(canon) => canon,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                let err_url =
                                    resolve_missing_canonical_url(parent, false, &fast_url)
                                        .and_then(|parent_url| {
                                            let leaf = decode_os_str(file_name, &fast_url).ok()?;
                                            let mut p = parent_url.to_file_path().ok()?;
                                            p.push(leaf);
                                            decode_path_to_url(&p, false, &fast_url).ok()
                                        })
                                        .unwrap_or(fast_url);
                                return Err(to_fs_error(err, &err_url, Operation::Stat));
                            }
                            Err(err) => return Err(to_fs_error(err, &fast_url, Operation::Stat)),
                        };
                        let joined = canon_parent.join(file_name);
                        let meta = match std::fs::symlink_metadata(&joined) {
                            Ok(meta) => meta,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                let err_url = decode_path_to_url(&joined, false, &fast_url)
                                    .unwrap_or(fast_url);
                                return Err(to_fs_error(err, &err_url, Operation::Stat));
                            }
                            Err(err) => return Err(to_fs_error(err, &fast_url, Operation::Stat)),
                        };
                        (joined, meta)
                    } else {
                        let canon = std::fs::canonicalize(&fast_path)
                            .map_err(|err| to_fs_error(err, &fast_url, Operation::Stat))?;
                        let meta = std::fs::symlink_metadata(&canon)
                            .map_err(|err| to_fs_error(err, &fast_url, Operation::Stat))?;
                        (canon, meta)
                    };
                    Ok(ResolveAndStatResult {
                        url: decode_path_to_url(&resolved_path, false, &fast_url)?,
                        stats: to_stats(&meta),
                    })
                })
                .await
            })
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use provider::{CHUNK_SIZE, read_dir_batch, read_regular_chunk};
#[cfg(not(target_arch = "wasm32"))]
pub use provider::{LocalFs, MAX_LINKS};
