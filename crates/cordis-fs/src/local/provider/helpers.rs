use std::ffi::OsStr;
use std::fs::{FileType, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use url::Url;

use crate::{EntryType, FsError, FsErrorCode, FsResult, Stats};

use super::super::error::{Operation, to_fs_error};

/// Maximum number of symbolic links followed by `realpath()` to a missing entry (Linux `SYMLOOP_MAX`).
pub const MAX_LINKS: usize = 40;

pub const CHUNK_SIZE: usize = 256 * 1024;

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub(super) struct ResolvedFilePath {
    pub(super) path: PathBuf,
    pub(super) trailing_sep: bool,
}

fn is_drive_relative(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !bytes.get(2).is_some_and(|&b| b == b'/' || b == b'\\')
}

pub(super) fn to_path(url: &Url) -> FsResult<ResolvedFilePath> {
    if url.scheme() != "file" {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("invalid file URL {:?}", url.as_str()),
        ));
    }
    #[cfg(not(windows))]
    if let Some(host) = url.host_str()
        && !host.is_empty()
        && host != "localhost"
    {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("invalid file URL {:?}", url.as_str()),
        ));
    }
    let path = url.to_file_path().map_err(|()| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("invalid file URL {:?}", url.as_str()),
        )
    })?;
    #[cfg(windows)]
    if is_drive_relative(&path) {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!(
                "expected an absolute path, got drive-relative {:?} from {:?}",
                path,
                url.as_str()
            ),
        ));
    }
    let _ = is_drive_relative(&path);
    let url_path = url.path();
    let is_root = path.parent().is_none();
    let trailing_sep = !is_root && url_path.ends_with('/');
    Ok(ResolvedFilePath { path, trailing_sep })
}

pub(super) fn to_entry(path: &Path) -> PathBuf {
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

pub(super) fn assert_file(resolved: &ResolvedFilePath, url: &Url) -> FsResult<()> {
    if resolved.trailing_sep {
        return Err(FsError::new(
            FsErrorCode::IsADirectory,
            Some(url.clone()),
            format!("expected a file at {url}"),
        ));
    }
    Ok(())
}

pub(super) async fn assert_directory(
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

pub(super) fn entry_type_from_ft(ft: FileType) -> EntryType {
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

/// BigIntStats-compatible version fingerprint: `{dev}-{ino}-{mtime_ns}-{ctime_ns}-{size}`.
pub(super) fn to_version(meta: &Metadata) -> String {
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
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("0-0-{mtime_ns}-{ctime_ns}-{}", meta.len())
    }
}

pub(super) fn to_stats(meta: &Metadata) -> Stats {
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
        version: if entry_type == EntryType::File {
            Some(to_version(meta))
        } else {
            None
        },
    }
}

pub(super) fn mismatch(url: &Url, if_match: &str, found: &str) -> FsError {
    FsError::new(
        FsErrorCode::VersionMismatch,
        Some(url.clone()),
        format!("expected a file of version {if_match:?} at {url}, found {found}"),
    )
}

pub(super) fn match_file(url: &Url, meta: &Metadata, if_match: &str) -> FsResult<()> {
    if !meta.is_file() {
        let found = if meta.is_dir() {
            "a directory"
        } else {
            "an entry of another type"
        };
        return Err(mismatch(url, if_match, found));
    }
    let version = to_version(meta);
    if version != if_match {
        return Err(mismatch(url, if_match, &format!("version {version:?}")));
    }
    Ok(())
}

/// Fatal UTF-8 decoding for OS paths/names: invalid UTF-8 fails with [`FsErrorCode::InvalidPath`].
pub(super) fn decode_os_str(os: &OsStr, url: &Url) -> FsResult<String> {
    os.to_str().map(str::to_owned).ok_or_else(|| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("cannot represent a path below {url}, which is not valid UTF-8"),
        )
    })
}

pub(super) fn decode_path_to_url(path: &Path, trailing_sep: bool, url: &Url) -> FsResult<Url> {
    let s = decode_os_str(path.as_os_str(), url)?;
    let final_path = PathBuf::from(s);
    let converted = if trailing_sep {
        Url::from_directory_path(&final_path)
    } else {
        Url::from_file_path(&final_path)
    };
    converted.map_err(|()| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("cannot convert {final_path:?} to a file URL"),
        )
    })
}

pub(super) fn link_target(filename: &Path, target: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let parent = filename.parent().unwrap_or_else(|| Path::new(""));
        parent.join(target)
    }
    #[cfg(not(windows))]
    {
        let target_path = Path::new(target);
        if target_path.is_absolute() {
            return target_path.to_path_buf();
        }
        let dir = filename.parent().unwrap_or_else(|| Path::new("/"));
        let mut joined = dir.as_os_str().to_os_string();
        if !joined.as_bytes().ends_with(b"/") {
            joined.push("/");
        }
        joined.push(target);
        PathBuf::from(joined)
    }
}

pub(super) fn has_trailing_sep_str(s: &str) -> bool {
    #[cfg(windows)]
    {
        s.ends_with('/') || s.ends_with('\\')
    }
    #[cfg(not(windows))]
    {
        s.ends_with('/')
    }
}

/// Parameters for opening a local OS file descriptor safely.
#[derive(Clone, Copy, Default)]
pub(super) struct LocalOpenSpec {
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) append: bool,
    pub(super) create: bool,
    pub(super) create_new: bool,
    pub(super) truncate: bool,
    pub(super) mode: Option<u32>,
    pub(super) allow_dir: bool,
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
                let raw_target =
                    std::fs::read_link(&current).map_err(|err| to_fs_error(err, url, op))?;
                let target = decode_os_str(raw_target.as_os_str(), url)?;
                current = to_entry(&link_target(&current, &target));
            }
            Ok(_) => return Ok(current),
            Err(err) if allow_missing_leaf && err.kind() == io::ErrorKind::NotFound => {
                return Ok(current);
            }
            Err(err) => return Err(to_fs_error(err, url, op)),
        }
    }
    Err(FsError::new(
        FsErrorCode::InvalidPath,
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
        if spec.read {
            opts.read(true);
        }
        if spec.write {
            opts.write(true);
        }
        if spec.append {
            opts.append(true);
        }
        if spec.create_new {
            opts.create_new(true);
        } else if spec.create {
            opts.create(true);
        }
        if spec.truncate {
            opts.truncate(true);
        }
        if let Some(mode) = spec.mode {
            opts.mode(mode & 0o7777);
        }
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        opts
    };

    match build_opts().open(path) {
        Ok(file) => Ok(file),
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            let resolved =
                resolve_unrestricted_symlink_target(path, spec.create || spec.create_new, url, op)?;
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
    use super::super::sys::{open_beneath, open_pinned_root};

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
            let fd =
                open_pinned_root(parent).map_err(|e| map_open_error(e, url, op, if_match, true))?;
            (fd, Path::new(leaf))
        }
        Err(err) => return Err(map_open_error(err, url, op, if_match, true)),
    };

    open_beneath(&root_fd, open_rel, flags, create_mode)
        .map_err(|err| map_open_error(err, url, op, if_match, true))
}

/// Open a local file safely (using descriptor-pinned `openat2`/`openat` when `root` is present,
/// and `O_NONBLOCK | O_NOFOLLOW` on all Unix opens) and verify `fstat` metadata on the open
/// descriptor to reject FIFOs and non-regular files before I/O.
pub(super) fn open_local_file(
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
        if spec.read {
            opts.read(true);
        }
        if spec.write {
            opts.write(true);
        }
        if spec.append {
            opts.append(true);
        }
        if spec.create_new {
            opts.create_new(true);
        } else if spec.create {
            opts.create(true);
        }
        if spec.truncate {
            opts.truncate(true);
        }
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

/// Open a file for conditional write using `O_WRONLY | O_NONBLOCK | O_NOFOLLOW` (or
/// `O_APPEND | O_NONBLOCK | O_NOFOLLOW` when `append` is true), with no create and no truncate,
/// pinned to `root` when confined, then verify its version on the open descriptor.
pub(super) async fn open_matching_write(
    path: PathBuf,
    root: Option<PathBuf>,
    url: Url,
    if_match: String,
    append: bool,
) -> FsResult<tokio::fs::File> {
    let err_url = url.clone();
    let file = tokio::task::spawn_blocking(move || -> FsResult<std::fs::File> {
        let spec = LocalOpenSpec {
            write: !append,
            append,
            ..Default::default()
        };
        let (file, _meta) = open_local_file(
            &path,
            root.as_deref(),
            &url,
            Operation::Write,
            spec,
            Some(&if_match),
        )?;
        Ok(file)
    })
    .await
    .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(err_url), err.to_string()))??;
    Ok(tokio::fs::File::from_std(file))
}
