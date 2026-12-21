use std::ffi::OsStr;
use std::fs::{FileType, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
    DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability,
    ReadOptions, ReadResult, ReadlinkResult, RealpathResult, Stats, SupportedOps, TransferOptions,
    WatchDisposer, Watcher, WriteResult,
};
use futures_util::{StreamExt, stream};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use url::Url;

use super::error::{Operation, to_fs_error};
use super::watcher::watch_path;

/// Maximum number of symbolic links followed by `realpath()` to a missing entry (Linux `SYMLOOP_MAX`).
pub const MAX_LINKS: usize = 40;

const CHUNK_SIZE: usize = 64 * 1024;

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

struct ResolvedFilePath {
    path: PathBuf,
    trailing_sep: bool,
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

fn to_path(url: &Url) -> FsResult<ResolvedFilePath> {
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

/// BigIntStats-compatible version fingerprint: `{dev}-{ino}-{mtime_ns}-{ctime_ns}-{size}`.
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
        version: if entry_type == EntryType::File {
            Some(to_version(meta))
        } else {
            None
        },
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
fn decode_os_str(os: &OsStr, url: &Url) -> FsResult<String> {
    os.to_str().map(str::to_owned).ok_or_else(|| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("cannot represent a path below {url}, which is not valid UTF-8"),
        )
    })
}

fn decode_path_to_url(path: &Path, trailing_sep: bool, url: &Url) -> FsResult<Url> {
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

fn link_target(filename: &Path, target: &str) -> PathBuf {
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

/// Open a file for conditional write using `O_WRONLY | O_NONBLOCK` (or `O_APPEND | O_NONBLOCK`
/// when `append` is true), with no create and no truncate, then verify its version on the open descriptor.
async fn open_matching_write(
    path: &Path,
    url: &Url,
    if_match: &str,
    append: bool,
) -> FsResult<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    if append {
        opts.append(true);
    } else {
        opts.write(true);
    }
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);

    let file = match opts.open(path).await {
        Ok(f) => f,
        Err(err) => {
            #[cfg(unix)]
            if let Some(errno) = err.raw_os_error() {
                if errno == libc::ENOENT {
                    return Err(mismatch(url, if_match, "no entry").with_cause(err));
                }
                if errno == libc::ENXIO {
                    return Err(mismatch(url, if_match, "an entry of another type").with_cause(err));
                }
                if errno == libc::EISDIR {
                    return Err(mismatch(url, if_match, "a directory").with_cause(err));
                }
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Err(mismatch(url, if_match, "no entry").with_cause(err));
            }
            if err.kind() == io::ErrorKind::IsADirectory {
                return Err(mismatch(url, if_match, "a directory").with_cause(err));
            }
            return Err(to_fs_error(err, url, Operation::Write));
        }
    };

    let meta = file
        .metadata()
        .await
        .map_err(|err| to_fs_error(err, url, Operation::Write))?;
    match_file(url, &meta, if_match)?;
    Ok(file)
}

#[cfg(target_os = "linux")]
use super::sys::try_ficlone;

/// Pure-Rust local OS filesystem provider on `tokio::fs` and `notify`.
#[derive(Debug, Default, Clone)]
pub struct LocalFs;

impl LocalFs {
    /// Create a new [`LocalFs`] provider.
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

            let open_path = resolved.path.clone();
            let nonblock = options.if_match.is_some();
            let mut file = tokio::task::spawn_blocking(move || {
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(unix)]
                if nonblock {
                    opts.custom_flags(libc::O_NONBLOCK);
                }
                opts.open(&open_path)
            })
            .await
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string()))?
            .map_err(|err| {
                if let Some(ref expected) = options.if_match {
                    #[cfg(unix)]
                    if err.raw_os_error() == Some(libc::EISDIR) {
                        return mismatch(&url, expected, "a directory").with_cause(err);
                    }
                    if err.kind() == io::ErrorKind::IsADirectory {
                        return mismatch(&url, expected, "a directory").with_cause(err);
                    }
                }
                to_fs_error(err, &url, Operation::Read)
            })
            .map(tokio::fs::File::from_std)?;

            let meta = file
                .metadata()
                .await
                .map_err(|err| to_fs_error(err, &url, Operation::Read))?;

            if let Some(ref if_match) = options.if_match {
                match_file(&url, &meta, if_match)?;
            } else if meta.is_dir() {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }

            if let Some(e) = end
                && e <= start
            {
                return Ok(ReadResult {
                    stream: crate::empty_stream(),
                    version: None,
                });
            }

            if meta.is_file() && start >= meta.len() {
                return Ok(ReadResult {
                    stream: crate::empty_stream(),
                    version: None,
                });
            }

            let mut offset: u64 = 0;
            if start > 0 && meta.is_file() {
                file.seek(io::SeekFrom::Start(start))
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Read))?;
                offset = start;
            }

            let read_url = url.clone();
            let s = stream::unfold(
                (file, offset, false),
                move |(mut file, mut offset, done)| {
                    let read_url = read_url.clone();
                    async move {
                        if done {
                            return None;
                        }
                        loop {
                            let remaining = match end {
                                Some(e) if offset >= e => return None,
                                Some(e) => (e - offset).min(CHUNK_SIZE as u64) as usize,
                                None => CHUNK_SIZE,
                            };
                            let mut buf = vec![0u8; remaining];
                            match file.read(&mut buf).await {
                                Ok(0) => return None,
                                Ok(n) => {
                                    let skip = start.saturating_sub(offset) as usize;
                                    offset += n as u64;
                                    if skip < n {
                                        let chunk = if skip == 0 {
                                            buf.truncate(n);
                                            buf
                                        } else {
                                            buf[skip..n].to_vec()
                                        };
                                        let finished = end.is_some_and(|e| offset >= e);
                                        return Some((Ok(chunk), (file, offset, finished)));
                                    }
                                    // Skipped entire chunk (sequential skip on FIFO); keep reading.
                                }
                                Err(err) => {
                                    return Some((
                                        Err(to_fs_error(err, &read_url, Operation::Read)),
                                        (file, offset, true),
                                    ));
                                }
                            }
                        }
                    }
                },
            );

            Ok(ReadResult {
                stream: Box::pin(s),
                version: None,
            })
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

            let mut file = if let Some(ref if_match) = options.if_match {
                open_matching_write(&resolved.path, &url, if_match, options.append).await?
            } else {
                let mut opts = tokio::fs::OpenOptions::new();
                if options.append {
                    opts.append(true);
                    if options.exclusive {
                        opts.create_new(true);
                    } else {
                        opts.create(true);
                    }
                } else {
                    opts.write(true);
                    if options.exclusive {
                        opts.create_new(true);
                    } else {
                        opts.create(true).truncate(true);
                    }
                }
                #[cfg(unix)]
                if let Some(mode) = options.mode {
                    opts.mode(mode);
                }
                opts.open(&resolved.path)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Write))?
            };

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
                    let perms = std::fs::Permissions::from_mode(mode & 0o7777);
                    file.set_permissions(perms)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                }
                if options.if_match.is_some() && !options.append {
                    file.set_len(0)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                }
                while let Some(chunk) = body.next().await {
                    let bytes = chunk?;
                    file.write_all(&bytes)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                }
                file.flush()
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Write))?;
                Ok(())
            }
            .await;

            drop(file);

            if let Err(err) = write_res {
                if let Some((created_dev, created_ino)) = created_id {
                    #[cfg(unix)]
                    {
                        if let Ok(entry) = tokio::fs::symlink_metadata(&resolved.path).await
                            && entry.dev() == created_dev
                            && entry.ino() == created_ino
                        {
                            let _ = tokio::fs::remove_file(&resolved.path).await;
                        }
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
            match mode {
                AccessMode::Write => {
                    #[cfg(unix)]
                    {
                        use std::ffi::CString;
                        let c_path = CString::new(entry.as_os_str().as_bytes()).map_err(|_| {
                            FsError::new(
                                FsErrorCode::InvalidPath,
                                Some(url.clone()),
                                format!("path contains NUL byte: {url}"),
                            )
                        })?;
                        tokio::task::spawn_blocking(move || {
                            super::sys::check_write_access(&c_path)
                        })
                        .await
                        .map_err(|err| {
                            FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string())
                        })?
                        .map_err(|err| to_fs_error(err, &url, Operation::Access))?;
                        Ok(())
                    }
                    #[cfg(not(unix))]
                    {
                        let meta = tokio::fs::metadata(&entry)
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Access))?;
                        if meta.permissions().readonly() {
                            return Err(FsError::new(
                                FsErrorCode::PermissionDenied,
                                Some(url.clone()),
                                format!("permission denied: {url}"),
                            ));
                        }
                        Ok(())
                    }
                }
            }
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let from = to_path(&src)?;
            let to = to_path(&dest)?;
            let source = to_entry(&from.path);
            let target = to_entry(&to.path);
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
            if !meta.is_dir() {
                tokio::fs::remove_file(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Remove))
            } else if recursive {
                tokio::fs::remove_dir_all(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Remove))
            } else {
                tokio::fs::remove_dir(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Remove))
            }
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
            let resolved = to_path(&url)?;
            let mut dir = tokio::fs::read_dir(&resolved.path)
                .await
                .map_err(|err| to_fs_error(err, &url, Operation::Readdir))?;
            let mut entries = Vec::new();
            while let Some(item) = dir
                .next_entry()
                .await
                .map_err(|err| to_fs_error(err, &url, Operation::Readdir))?
            {
                let name = decode_os_str(&item.file_name(), &url)?;
                let ft = item
                    .file_type()
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Readdir))?;
                entries.push(Ok(DirEntry {
                    name,
                    entry_type: entry_type_from_ft(ft),
                }));
            }
            Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
        })
    }

    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let resolved = to_path(&url)?;
            let entry = to_entry(&resolved.path);
            if !recursive {
                return tokio::fs::create_dir(&entry)
                    .await
                    .map_err(|err| to_fs_error(err, &url, Operation::Mkdir));
            }
            // Check existing entry so a symlink-to-directory succeeds and an existing file fails with AlreadyExists.
            if let Ok(meta) = tokio::fs::metadata(&entry).await {
                if meta.is_dir() {
                    return Ok(());
                }
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(url.clone()),
                    format!("file already exists: {url}"),
                ));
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
            let from = to_path(&src)?;
            let to = to_path(&dest)?;
            assert_file(&from, &src)?;
            assert_file(&to, &dest)?;

            let from_path = from.path;
            let to_path_buf = to.path;
            let src_url = src.clone();
            let dest_url = dest.clone();

            tokio::task::spawn_blocking(move || -> FsResult<()> {
                let mut src_file = std::fs::File::open(&from_path)
                    .map_err(|err| to_fs_error(err, &src_url, Operation::Copy))?;
                let src_meta = src_file
                    .metadata()
                    .map_err(|err| to_fs_error(err, &src_url, Operation::Copy))?;
                if src_meta.is_dir() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(src_url.clone()),
                        format!("is a directory: {src_url}"),
                    ));
                }

                let mut dest_opts = std::fs::OpenOptions::new();
                dest_opts.write(true);
                if exclusive {
                    dest_opts.create_new(true);
                } else {
                    dest_opts.create(true).truncate(true);
                }
                #[cfg(unix)]
                let src_mode = src_meta.mode() & 0o7777;
                #[cfg(unix)]
                dest_opts.mode(src_mode);

                let mut dest_file = match dest_opts.open(&to_path_buf) {
                    Ok(f) => f,
                    Err(err) => {
                        #[cfg(windows)]
                        if err.kind() == io::ErrorKind::PermissionDenied
                            && std::fs::metadata(&to_path_buf)
                                .map(|m| m.is_dir())
                                .unwrap_or(false)
                        {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(dest_url.clone()),
                                format!("is a directory: {dest_url}"),
                            )
                            .with_cause(err));
                        }
                        let err_url = if err.kind() == io::ErrorKind::AlreadyExists {
                            &dest_url
                        } else {
                            &src_url
                        };
                        return Err(to_fs_error(err, err_url, Operation::Copy));
                    }
                };

                #[cfg(unix)]
                {
                    let perms = std::fs::Permissions::from_mode(src_mode);
                    dest_file
                        .set_permissions(perms)
                        .map_err(|err| to_fs_error(err, &dest_url, Operation::Copy))?;
                }

                let mut cloned = false;
                #[cfg(target_os = "linux")]
                {
                    if try_ficlone(&src_file, &dest_file).is_ok() {
                        cloned = true;
                    }
                }
                if !cloned {
                    io::copy(&mut src_file, &mut dest_file)
                        .map_err(|err| to_fs_error(err, &src_url, Operation::Copy))?;
                }
                Ok(())
            })
            .await
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(src), err.to_string()))?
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
            let decoded = decode_os_str(target.as_os_str(), &url)?;
            Ok(ReadlinkResult { target: decoded })
        })
    }

    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        Box::pin(async move {
            let resolved = to_path(&url)?;
            match tokio::fs::metadata(&resolved.path).await {
                Ok(meta) => {
                    if resolved.trailing_sep && !meta.is_dir() {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(url.clone()),
                            format!("expected a directory at {url}"),
                        ));
                    }
                    let canon = tokio::fs::canonicalize(&resolved.path)
                        .await
                        .map_err(|err| to_fs_error(err, &url, Operation::Realpath))?;
                    let result_url = decode_path_to_url(&canon, false, &url)?;
                    return Ok(RealpathResult { url: result_url });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(to_fs_error(err, &url, Operation::Realpath)),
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
                            return Err(FsError::new(
                                FsErrorCode::InvalidPath,
                                Some(url.clone()),
                                format!("too many symbolic links at {url}"),
                            ));
                        }
                        let raw_target = tokio::fs::read_link(&entry)
                            .await
                            .map_err(|err| to_fs_error(err, &url, Operation::Realpath))?;
                        let target = decode_os_str(raw_target.as_os_str(), &url)?;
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
                    let result_url = decode_path_to_url(&canon, false, &url)?;
                    return Ok(RealpathResult { url: result_url });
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
                let parent_str = decode_os_str(canon_parent.as_os_str(), &url)?;
                let leaf = entry.file_name().ok_or_else(|| {
                    FsError::new(
                        FsErrorCode::InvalidPath,
                        Some(url.clone()),
                        format!("missing filename component in {url}"),
                    )
                })?;
                let leaf_str = decode_os_str(leaf, &url)?;
                let mut full = PathBuf::from(parent_str);
                full.push(leaf_str);
                let result_url = decode_path_to_url(&full, directory, &url)?;
                return Ok(RealpathResult { url: result_url });
            }
            unreachable!()
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let resolved = to_path(watcher.url())?;
        let entry = to_entry(&resolved.path);
        watch_path(watcher, entry)
    }
}
