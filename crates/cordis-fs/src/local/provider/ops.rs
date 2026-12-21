use std::collections::VecDeque;
use std::io::{self, Read, Seek};
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::{StreamExt, stream};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
    DirEntryStream, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability, ReadOptions,
    ReadResult, ReadlinkResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps,
    TransferOptions, WatchDisposer, Watcher, WriteResult,
};

use super::super::error::{Operation, to_fs_error};
use super::super::watcher::watch_path;
use super::helpers::{
    CHUNK_SIZE, MAX_LINKS, assert_directory, assert_file, decode_os_str, decode_path_to_url,
    entry_type_from_ft, has_trailing_sep_str, link_target, match_file, mismatch,
    open_matching_write, to_entry, to_path, to_stats, to_version,
};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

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

fn read_dir_batch(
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
        known_end: Option<u64>,
        version: Option<String>,
    },
}

struct UnknownReadStreamState {
    file: Option<std::fs::File>,
    scratch: Vec<u8>,
    offset: u64,
    start: u64,
    end: Option<u64>,
    url: Url,
}

enum NextUnknownChunk {
    Data {
        chunk: Vec<u8>,
        file: Option<std::fs::File>,
        scratch: Vec<u8>,
        offset: u64,
    },
    Eof,
    Err(FsError),
}

fn read_regular_chunk(file: &mut std::fs::File, to_read: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(to_read);
    file.take(to_read as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_unknown_chunk(
    mut file: std::fs::File,
    mut scratch: Vec<u8>,
    mut offset: u64,
    start: u64,
    end: Option<u64>,
    url: &Url,
) -> NextUnknownChunk {
    loop {
        let remaining = match end {
            Some(e) if offset >= e => return NextUnknownChunk::Eof,
            Some(e) => (e - offset).min(CHUNK_SIZE as u64) as usize,
            None => CHUNK_SIZE,
        };
        if scratch.len() < remaining {
            scratch.resize(remaining, 0);
        }
        match file.read(&mut scratch[..remaining]) {
            Ok(0) => return NextUnknownChunk::Eof,
            Ok(n) => {
                let skip = start.saturating_sub(offset) as usize;
                offset += n as u64;
                if skip < n {
                    let chunk = scratch[skip..n].to_vec();
                    let next_file = if end.is_some_and(|e| offset >= e) {
                        None
                    } else {
                        Some(file)
                    };
                    return NextUnknownChunk::Data {
                        chunk,
                        file: next_file,
                        scratch,
                        offset,
                    };
                }
                // Skipped entire chunk (sequential skip on FIFO); keep reading.
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return NextUnknownChunk::Err(to_fs_error(err, url, Operation::Read)),
        }
    }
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
            let open_url = url.clone();
            let if_match = options.if_match;
            let init = tokio::task::spawn_blocking(move || -> FsResult<ReadInit> {
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(unix)]
                if if_match.is_some() {
                    opts.custom_flags(libc::O_NONBLOCK);
                }
                let mut file = opts.open(&open_path).map_err(|err| {
                    if let Some(ref expected) = if_match {
                        #[cfg(unix)]
                        if err.raw_os_error() == Some(libc::EISDIR) {
                            return mismatch(&open_url, expected, "a directory").with_cause(err);
                        }
                        if err.kind() == io::ErrorKind::IsADirectory {
                            return mismatch(&open_url, expected, "a directory").with_cause(err);
                        }
                    }
                    to_fs_error(err, &open_url, Operation::Read)
                })?;

                let meta = file
                    .metadata()
                    .map_err(|err| to_fs_error(err, &open_url, Operation::Read))?;

                if let Some(ref expected) = if_match {
                    match_file(&open_url, &meta, expected)?;
                } else if meta.is_dir() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(open_url.clone()),
                        format!("is a directory: {open_url}"),
                    ));
                }

                let version = meta.is_file().then(|| to_version(&meta));

                if let Some(e) = end
                    && e <= start
                {
                    return Ok(ReadInit::Empty { version });
                }

                if meta.is_file() {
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
                    return Ok(ReadInit::Stream {
                        file,
                        first_chunk: Some(buf),
                        offset,
                        known_end: Some(effective_end),
                        version,
                    });
                }

                Ok(ReadInit::Stream {
                    file,
                    first_chunk: None,
                    offset: 0,
                    known_end: None,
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
                    known_end: Some(effective_end),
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
                ReadInit::Stream {
                    file,
                    first_chunk: _,
                    offset,
                    known_end: None,
                    version,
                } => {
                    let state = UnknownReadStreamState {
                        file: Some(file),
                        scratch: Vec::new(),
                        offset,
                        start,
                        end,
                        url,
                    };
                    let s = stream::unfold(state, |mut state| async move {
                        let file = state.file.take()?;
                        let scratch = std::mem::take(&mut state.scratch);
                        let read_url = state.url.clone();
                        let offset = state.offset;
                        let start = state.start;
                        let end = state.end;

                        match tokio::task::spawn_blocking(move || {
                            read_unknown_chunk(file, scratch, offset, start, end, &read_url)
                        })
                        .await
                        {
                            Ok(NextUnknownChunk::Data {
                                chunk,
                                file,
                                scratch,
                                offset,
                            }) => {
                                state.file = file;
                                state.scratch = scratch;
                                state.offset = offset;
                                Some((Ok(chunk), state))
                            }
                            Ok(NextUnknownChunk::Eof) => None,
                            Ok(NextUnknownChunk::Err(err)) => Some((Err(err), state)),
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
                            super::super::sys::check_write_access(&c_path)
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static UNIT_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct UnitTempDir(PathBuf);

    impl UnitTempDir {
        fn new(prefix: &str) -> Self {
            let id = UNIT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cordis-fs-ops-unit-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp unit dir");
            Self(path)
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_dir_batch_reads_bounded_chunks_until_eof() {
        let dir = UnitTempDir::new("batch");
        for i in 0..10 {
            std::fs::write(dir.0.join(format!("f-{i:02}.txt")), b"x").unwrap();
        }
        let url = Url::from_directory_path(&dir.0).unwrap();
        let rd = std::fs::read_dir(&dir.0).unwrap();

        let (rd, b1) = read_dir_batch(rd, &url, 4);
        assert!(rd.is_some());
        assert_eq!(b1.len(), 4);

        let (rd, b2) = read_dir_batch(rd.unwrap(), &url, 4);
        assert!(rd.is_some());
        assert_eq!(b2.len(), 4);

        let (rd, b3) = read_dir_batch(rd.unwrap(), &url, 4);
        assert!(rd.is_none());
        assert_eq!(b3.len(), 2);

        let names: HashSet<String> = b1
            .into_iter()
            .chain(b2)
            .chain(b3)
            .map(|r| r.unwrap().name)
            .collect();
        assert_eq!(names.len(), 10);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_dir_batch_mid_batch_error_preserves_preceding_entries_and_closes_dir() {
        use std::ffi::OsStr;

        let dir = UnitTempDir::new("mid-batch-err");
        for i in 0..10 {
            std::fs::write(dir.0.join(format!("good-{i:02}.txt")), b"ok").unwrap();
        }
        let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
        std::fs::write(dir.0.join(bad_name), b"bad").unwrap();

        let url = Url::from_directory_path(&dir.0).unwrap();
        let rd = std::fs::read_dir(&dir.0).unwrap();

        // Batch size > total entries so the invalid UTF-8 entry is guaranteed to appear in batch 1.
        let (next_dir, mut batch) = read_dir_batch(rd, &url, 32);
        assert!(
            next_dir.is_none(),
            "ReadDir handle must be dropped immediately on error"
        );
        let last = batch.pop_back().expect("batch must contain the error");
        assert_eq!(last.unwrap_err().code, FsErrorCode::InvalidPath);
        for item in batch {
            let entry = item.expect("all entries preceding the error must be Ok");
            assert!(entry.name.starts_with("good-"));
        }
    }

    #[test]
    fn read_regular_chunk_reads_exact_limit_without_overallocating() {
        let dir = UnitTempDir::new("regular-chunk");
        let path = dir.0.join("data.bin");
        let payload: Vec<u8> = (0..(CHUNK_SIZE + 4096)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &payload).unwrap();

        let mut file = std::fs::File::open(&path).unwrap();
        let first = read_regular_chunk(&mut file, CHUNK_SIZE).unwrap();
        assert_eq!(first.len(), CHUNK_SIZE);
        assert_eq!(first.capacity(), CHUNK_SIZE);
        assert_eq!(first, &payload[..CHUNK_SIZE]);

        let second = read_regular_chunk(&mut file, 4096).unwrap();
        assert_eq!(second.len(), 4096);
        assert_eq!(second.capacity(), 4096);
        assert_eq!(second, &payload[CHUNK_SIZE..]);

        let eof = read_regular_chunk(&mut file, 4096).unwrap();
        assert!(eof.is_empty());
    }

    #[tokio::test]
    async fn read_small_exact_and_multi_chunk_files_with_ranges() {
        let dir = UnitTempDir::new("read-chunks");
        let fs = LocalFs::new();

        // 1. Small file (<= CHUNK_SIZE) yields a single chunk with exact length.
        let small_path = dir.0.join("small.bin");
        let small_data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        std::fs::write(&small_path, &small_data).unwrap();
        let small_url = Url::from_file_path(&small_path).unwrap();

        let res = fs
            .read(small_url.clone(), ReadOptions::default())
            .await
            .unwrap();
        let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], small_data);

        // 2. Exact CHUNK_SIZE file yields a single 256 KiB chunk.
        let exact_path = dir.0.join("exact.bin");
        let exact_data: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 241) as u8).collect();
        std::fs::write(&exact_path, &exact_data).unwrap();
        let exact_url = Url::from_file_path(&exact_path).unwrap();

        let res = fs.read(exact_url, ReadOptions::default()).await.unwrap();
        let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), CHUNK_SIZE);
        assert_eq!(chunks[0], exact_data);

        // 3. Multi-chunk file (> 2 * CHUNK_SIZE) streams in 256 KiB chunks with exact final tail.
        let large_len = CHUNK_SIZE * 2 + 12_345;
        let large_path = dir.0.join("large.bin");
        let large_data: Vec<u8> = (0..large_len).map(|i| (i % 239) as u8).collect();
        std::fs::write(&large_path, &large_data).unwrap();
        let large_url = Url::from_file_path(&large_path).unwrap();

        let res = fs
            .read(large_url.clone(), ReadOptions::default())
            .await
            .unwrap();
        let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), CHUNK_SIZE);
        assert_eq!(chunks[1].len(), CHUNK_SIZE);
        assert_eq!(chunks[2].len(), 12_345);
        let combined: Vec<u8> = chunks.into_iter().flatten().collect();
        assert_eq!(combined, large_data);

        // 4. Range read fitting in one chunk on a large file yields a single chunk.
        let res = fs
            .read(
                large_url.clone(),
                ReadOptions {
                    start: Some(100),
                    end: Some(100 + 8192),
                    if_match: None,
                },
            )
            .await
            .unwrap();
        let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], large_data[100..8292]);

        // 5. Range read spanning multiple chunks on a large file.
        let res = fs
            .read(
                large_url,
                ReadOptions {
                    start: Some(1000),
                    end: Some((CHUNK_SIZE + 5000) as i64),
                    if_match: None,
                },
            )
            .await
            .unwrap();
        let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), CHUNK_SIZE);
        assert_eq!(chunks[1].len(), 4000);
        let combined: Vec<u8> = chunks.into_iter().flatten().collect();
        assert_eq!(combined, large_data[1000..CHUNK_SIZE + 5000]);
    }

    #[tokio::test]
    async fn realpath_existing_file_dir_and_trailing_sep() {
        let dir = UnitTempDir::new("realpath-unit");
        let sub_dir = dir.0.join("sub");
        std::fs::create_dir(&sub_dir).unwrap();
        let file_path = sub_dir.join("hello.txt");
        std::fs::write(&file_path, b"hello").unwrap();

        let fs = LocalFs::new();
        let file_url = Url::from_file_path(&file_path).unwrap();
        let res = fs.realpath(file_url).await.unwrap();
        assert_eq!(
            res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&file_path).unwrap()
        );

        let dir_url = Url::from_directory_path(&sub_dir).unwrap();
        let res = fs.realpath(dir_url).await.unwrap();
        assert_eq!(
            res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&sub_dir).unwrap()
        );

        let file_with_slash =
            Url::parse(&format!("{}/", Url::from_file_path(&file_path).unwrap())).unwrap();
        let err = fs.realpath(file_with_slash).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotADirectory);
    }

    #[tokio::test]
    async fn resolve_and_stat_fuses_canonicalize_and_metadata() {
        let dir = UnitTempDir::new("resolve-and-stat");
        let sub_dir = dir.0.join("sub");
        std::fs::create_dir(&sub_dir).unwrap();
        let file_path = sub_dir.join("hello.txt");
        std::fs::write(&file_path, b"hello world").unwrap();

        let fs = LocalFs::new();
        let file_url = Url::from_file_path(&file_path).unwrap();
        let res = fs.resolve_and_stat(file_url.clone(), true).await.unwrap();
        assert_eq!(
            res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&file_path).unwrap()
        );
        assert_eq!(res.stats.entry_type, crate::EntryType::File);
        assert_eq!(res.stats.size, 11);
        assert!(res.stats.version.is_some());

        // Directory with trailing slash succeeds
        let dir_url = Url::from_directory_path(&sub_dir).unwrap();
        let dir_res = fs.resolve_and_stat(dir_url, true).await.unwrap();
        assert_eq!(
            dir_res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&sub_dir).unwrap()
        );
        assert_eq!(dir_res.stats.entry_type, crate::EntryType::Directory);

        // File with trailing slash fails with NotADirectory
        let file_with_slash = Url::parse(&format!("{file_url}/")).unwrap();
        let err = fs
            .resolve_and_stat(file_with_slash, true)
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotADirectory);

        // Missing file returns NotFound with canonical parent in error URL
        let missing_path = sub_dir.join("missing.txt");
        let missing_url = Url::from_file_path(&missing_path).unwrap();
        let err = fs.resolve_and_stat(missing_url, true).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(
            err.url.unwrap().to_file_path().unwrap(),
            std::fs::canonicalize(&sub_dir).unwrap().join("missing.txt")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let canon_dir = std::fs::canonicalize(&dir.0).unwrap();
            let canon_sub = std::fs::canonicalize(&sub_dir).unwrap();

            let link_path = dir.0.join("alias.txt");
            symlink("sub/hello.txt", &link_path).unwrap();
            let link_url = Url::from_file_path(&link_path).unwrap();
            let link_res = fs.resolve_and_stat(link_url.clone(), true).await.unwrap();
            assert_eq!(
                link_res.url.to_file_path().unwrap(),
                std::fs::canonicalize(&file_path).unwrap()
            );
            assert_eq!(link_res.stats.size, 11);

            // follow: false on symlink to file returns EntryType::Symlink at canonical parent + leaf
            let link_nofollow = fs.resolve_and_stat(link_url.clone(), false).await.unwrap();
            assert_eq!(
                link_nofollow.url.to_file_path().unwrap(),
                canon_dir.join("alias.txt")
            );
            assert_eq!(link_nofollow.stats.entry_type, crate::EntryType::Symlink);

            // Trailing slash on symlink to file fails with NotADirectory even when follow is false
            let link_with_slash = Url::parse(&format!("{link_url}/")).unwrap();
            let err = fs
                .resolve_and_stat(link_with_slash, false)
                .await
                .unwrap_err();
            assert_eq!(err.code, FsErrorCode::NotADirectory);

            let dir_link = dir.0.join("sub-link");
            symlink("sub", &dir_link).unwrap();
            let dir_link_url = Url::from_file_path(&dir_link).unwrap();
            // follow: false on symlink to directory returns EntryType::Symlink
            let dir_link_nofollow = fs.resolve_and_stat(dir_link_url, false).await.unwrap();
            assert_eq!(
                dir_link_nofollow.url.to_file_path().unwrap(),
                canon_dir.join("sub-link")
            );
            assert_eq!(
                dir_link_nofollow.stats.entry_type,
                crate::EntryType::Symlink
            );

            // follow: false on dangling symlink returns EntryType::Symlink without reading target
            let dangling_link = dir.0.join("dangling.txt");
            symlink("sub/does-not-exist.txt", &dangling_link).unwrap();
            let dangling_url = Url::from_file_path(&dangling_link).unwrap();
            let dangling_nofollow = fs.resolve_and_stat(dangling_url, false).await.unwrap();
            assert_eq!(
                dangling_nofollow.url.to_file_path().unwrap(),
                canon_dir.join("dangling.txt")
            );
            assert_eq!(
                dangling_nofollow.stats.entry_type,
                crate::EntryType::Symlink
            );

            // follow: false on symlink under a symlinked parent canonicalizes only the parent
            let nested_link = sub_dir.join("nested-link");
            symlink("hello.txt", &nested_link).unwrap();
            let nested_via_dir_link = Url::from_file_path(dir_link.join("nested-link")).unwrap();
            let nested_res = fs
                .resolve_and_stat(nested_via_dir_link, false)
                .await
                .unwrap();
            assert_eq!(
                nested_res.url.to_file_path().unwrap(),
                canon_sub.join("nested-link")
            );
            assert_eq!(nested_res.stats.entry_type, crate::EntryType::Symlink);

            let missing_in_link = Url::from_file_path(dir_link.join("nope.txt")).unwrap();
            let err = fs
                .resolve_and_stat(missing_in_link.clone(), true)
                .await
                .unwrap_err();
            assert_eq!(err.code, FsErrorCode::NotFound);
            assert_eq!(
                err.url.unwrap().to_file_path().unwrap(),
                canon_sub.join("nope.txt")
            );

            // follow: false on missing entry under missing parent resolves missing parent only
            let missing_deep =
                Url::from_file_path(dir_link.join("missing_parent").join("leaf.txt")).unwrap();
            let err = fs.resolve_and_stat(missing_deep, false).await.unwrap_err();
            assert_eq!(err.code, FsErrorCode::NotFound);
            assert_eq!(
                err.url.unwrap().to_file_path().unwrap(),
                canon_sub.join("missing_parent").join("leaf.txt")
            );
        }
    }
}
