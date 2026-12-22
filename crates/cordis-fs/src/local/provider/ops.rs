use std::collections::VecDeque;
use std::io::{self, Read, Seek};
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::{StreamExt, stream};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::fs::current_local_confinement;
use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
    DirEntryStream, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability, ReadOptions,
    ReadResult, ReadlinkResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps,
    TransferOptions, WatchDisposer, Watcher, WriteResult,
};

use super::super::error::{Operation, to_fs_error};
use super::super::watcher::watch_path;
use super::helpers::{
    CHUNK_SIZE, LocalOpenSpec, MAX_LINKS, assert_directory, assert_file, decode_os_str,
    decode_path_to_url, entry_type_from_ft, has_trailing_sep_str, link_target, open_local_file,
    open_matching_write, to_entry, to_path, to_stats, to_version,
};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(target_os = "linux")]
use super::super::sys::try_ficlone;

/// Maximum number of directory entries read per `spawn_blocking` batch in [`LocalFs::readdir`].
const READDIR_BATCH_SIZE: usize = 128;

/// Maximum number of 256 KiB chunks buffered ahead by the persistent regular-file reader (1 MiB cap).
const READAHEAD_CAP: usize = 4;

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

fn resolve_missing_canonical_url(
    path: &std::path::Path,
    trailing_sep: bool,
    url: &Url,
) -> Option<Url> {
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
                let raw_target = std::fs::read_link(&entry).ok()?;
                let target = decode_os_str(raw_target.as_os_str(), url).ok()?;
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
                    let s = decode_os_str(seg, url).ok()?;
                    canon.push(s);
                }
                return decode_path_to_url(&canon, directory, url).ok();
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let leaf = entry.file_name()?.to_os_string();
                let parent = entry.parent()?.to_path_buf();
                suffix.push(leaf);
                entry = parent;
            }
            Err(_) => return None,
        }
    }
}

fn millis_to_system_time(ms: i64, url: &Url) -> FsResult<std::time::SystemTime> {
    let time = if ms >= 0 {
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_millis(ms as u64))
    } else {
        std::time::UNIX_EPOCH.checked_sub(std::time::Duration::from_millis(ms.unsigned_abs()))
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

            let open_path = resolved.path;
            let open_root = current_local_confinement().primary;
            let open_url = url.clone();
            let if_match = options.if_match;
            let init = tokio::task::spawn_blocking(move || -> FsResult<ReadInit> {
                let spec = LocalOpenSpec {
                    read: true,
                    ..Default::default()
                };
                let (mut file, meta) = open_local_file(
                    &open_path,
                    open_root.as_deref(),
                    &open_url,
                    Operation::Read,
                    spec,
                    if_match.as_deref(),
                )?;

                let version = Some(to_version(&meta));

                if let Some(e) = end
                    && e <= start
                {
                    return Ok(ReadInit::Empty { version });
                }

                let file_len = meta.len();
                if start >= file_len {
                    return Ok(ReadInit::Empty { version });
                }
                if start > 0 {
                    file.seek(io::SeekFrom::Start(start))
                        .map_err(|err| to_fs_error(err, &open_url, Operation::Read))?;
                }
                let effective_end = match end {
                    Some(e) => e.min(file_len),
                    None => file_len,
                };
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
            .await
            .map_err(|err| {
                FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string())
            })??;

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
                    let (tx, rx) = tokio::sync::mpsc::channel::<FsResult<Vec<u8>>>(READAHEAD_CAP);
                    tokio::task::spawn_blocking(move || {
                        while offset < effective_end {
                            let to_read = (effective_end - offset).min(CHUNK_SIZE as u64) as usize;
                            match read_regular_chunk(&mut file, to_read) {
                                Ok(buf) if buf.is_empty() => break,
                                Ok(buf) => {
                                    let n = buf.len();
                                    offset += n as u64;
                                    if tx.blocking_send(Ok(buf)).is_err() {
                                        break;
                                    }
                                    if n < to_read {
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

                    let s =
                        stream::unfold((first_chunk, rx), |(mut first_chunk, mut rx)| async move {
                            if let Some(chunk) = first_chunk.take() {
                                return Some((Ok(chunk), (first_chunk, rx)));
                            }
                            rx.recv().await.map(|item| (item, (first_chunk, rx)))
                        });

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
            let mut file = if let Some(ref if_match) = options.if_match {
                open_matching_write(
                    resolved.path.clone(),
                    open_root,
                    url.clone(),
                    if_match.clone(),
                    options.append,
                )
                .await?
            } else {
                let open_path = resolved.path.clone();
                let open_url = url.clone();
                let spec = LocalOpenSpec {
                    write: !options.append,
                    append: options.append,
                    create: !options.exclusive,
                    create_new: options.exclusive,
                    truncate: !options.append && !options.exclusive,
                    mode: options.mode,
                    ..Default::default()
                };
                let std_file = tokio::task::spawn_blocking(move || -> FsResult<std::fs::File> {
                    let (file, _meta) = open_local_file(
                        &open_path,
                        open_root.as_deref(),
                        &open_url,
                        Operation::Write,
                        spec,
                        None,
                    )?;
                    Ok(file)
                })
                .await
                .map_err(|err| {
                    FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string())
                })??;
                tokio::fs::File::from_std(std_file)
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
                tokio::task::spawn_blocking(move || super::super::sys::check_access(&c_path, mode))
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
                let perms = std::fs::Permissions::from_mode(mode & 0o7777);
                tokio::fs::set_permissions(&entry, perms)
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
            tokio::task::spawn_blocking(move || -> FsResult<()> {
                let (file, meta) = {
                    #[cfg(unix)]
                    {
                        let read_spec = LocalOpenSpec {
                            read: true,
                            allow_dir: true,
                            ..Default::default()
                        };
                        match open_local_file(
                            &entry,
                            open_root.as_deref(),
                            &op_url,
                            Operation::SetTimes,
                            read_spec,
                            None,
                        ) {
                            Ok(pair) => pair,
                            Err(err) if err.code == FsErrorCode::PermissionDenied => {
                                let write_spec = LocalOpenSpec {
                                    write: true,
                                    allow_dir: true,
                                    ..Default::default()
                                };
                                open_local_file(
                                    &entry,
                                    open_root.as_deref(),
                                    &op_url,
                                    Operation::SetTimes,
                                    write_spec,
                                    None,
                                )?
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let write_spec = LocalOpenSpec {
                            write: true,
                            allow_dir: true,
                            ..Default::default()
                        };
                        match open_local_file(
                            &entry,
                            open_root.as_deref(),
                            &op_url,
                            Operation::SetTimes,
                            write_spec,
                            None,
                        ) {
                            Ok(pair) => pair,
                            Err(_) => {
                                let read_spec = LocalOpenSpec {
                                    read: true,
                                    allow_dir: true,
                                    ..Default::default()
                                };
                                open_local_file(
                                    &entry,
                                    open_root.as_deref(),
                                    &op_url,
                                    Operation::SetTimes,
                                    read_spec,
                                    None,
                                )?
                            }
                        }
                    }
                };
                if trailing_sep && !meta.is_dir() {
                    let msg = format!("expected a directory at {op_url}");
                    return Err(FsError::new(FsErrorCode::NotADirectory, Some(op_url), msg));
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
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(url), err.to_string()))?
        })
    }

    fn set_len(&self, url: Url, size: u64) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let resolved = to_path(&url)?;
            assert_file(&resolved, &url)?;
            let open_path = resolved.path;
            let open_root = current_local_confinement().primary;
            let op_url = url.clone();
            tokio::task::spawn_blocking(move || -> FsResult<()> {
                let spec = LocalOpenSpec {
                    write: true,
                    ..Default::default()
                };
                let (file, _meta) = match open_local_file(
                    &open_path,
                    open_root.as_deref(),
                    &op_url,
                    Operation::SetLen,
                    spec,
                    None,
                ) {
                    Ok(pair) => pair,
                    Err(err) => {
                        #[cfg(windows)]
                        if err.code == FsErrorCode::PermissionDenied
                            && std::fs::metadata(&open_path)
                                .map(|m| m.is_dir())
                                .unwrap_or(false)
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
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(url), err.to_string()))?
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
            let dir_path = resolved.path;
            let dir = tokio::task::spawn_blocking(move || std::fs::read_dir(&dir_path))
                .await
                .map_err(|err| {
                    FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string())
                })?
                .map_err(|err| to_fs_error(err, &url, Operation::Readdir))?;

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
                    Err(err) => {
                        let fs_err = FsError::new(
                            FsErrorCode::Unknown,
                            Some(state.url.clone()),
                            err.to_string(),
                        );
                        Some((Err(fs_err), state))
                    }
                }
            });

            Ok(Box::pin(s) as DirEntryStream)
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
            let confinement = current_local_confinement();
            let src_root = confinement.copy_src;
            let dest_root = confinement.primary;

            tokio::task::spawn_blocking(move || -> FsResult<()> {
                let src_spec = LocalOpenSpec {
                    read: true,
                    ..Default::default()
                };
                let (mut src_file, src_meta) = open_local_file(
                    &from_path,
                    src_root.as_deref(),
                    &src_url,
                    Operation::Copy,
                    src_spec,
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
                let (mut dest_file, _dest_meta) = match open_local_file(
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
                            && std::fs::metadata(&to_path_buf)
                                .map(|m| m.is_dir())
                                .unwrap_or(false)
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
            let fast_path = resolved.path.clone();
            let trailing_sep = resolved.trailing_sep;
            let fast_url = url.clone();
            let canonical = tokio::task::spawn_blocking(move || -> FsResult<Option<PathBuf>> {
                match std::fs::canonicalize(&fast_path) {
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
                }
            })
            .await
            .map_err(|err| {
                FsError::new(FsErrorCode::Unknown, Some(url.clone()), err.to_string())
            })??;

            if let Some(canon) = canonical {
                let result_url = decode_path_to_url(&canon, false, &url)?;
                return Ok(RealpathResult { url: result_url });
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

    fn resolve_and_stat(
        &self,
        url: Url,
        follow: bool,
    ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
        Box::pin(async move {
            let resolved = to_path(&url)?;
            let fast_path = resolved.path;
            let trailing_sep = resolved.trailing_sep;
            let fast_url = url.clone();
            tokio::task::spawn_blocking(move || -> FsResult<ResolveAndStatResult> {
                let follow_leaf = follow || trailing_sep;
                if follow_leaf {
                    let canon = match std::fs::canonicalize(&fast_path) {
                        Ok(canon) => canon,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            let err_url =
                                resolve_missing_canonical_url(&fast_path, trailing_sep, &fast_url)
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
                    let result_url = decode_path_to_url(&canon, false, &fast_url)?;
                    return Ok(ResolveAndStatResult {
                        url: result_url,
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
                            let err_url = resolve_missing_canonical_url(parent, false, &fast_url)
                                .and_then(|parent_url| {
                                    let leaf = decode_os_str(file_name, &fast_url).ok()?;
                                    let mut parent_path = parent_url.to_file_path().ok()?;
                                    parent_path.push(leaf);
                                    decode_path_to_url(&parent_path, false, &fast_url).ok()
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
                            let err_url =
                                decode_path_to_url(&joined, false, &fast_url).unwrap_or(fast_url);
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
                let result_url = decode_path_to_url(&resolved_path, false, &fast_url)?;
                Ok(ResolveAndStatResult {
                    url: result_url,
                    stats: to_stats(&meta),
                })
            })
            .await
            .map_err(|err| FsError::new(FsErrorCode::Unknown, Some(url), err.to_string()))?
        })
    }
}
