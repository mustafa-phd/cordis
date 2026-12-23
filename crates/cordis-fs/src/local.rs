//! Pure-Rust local filesystem provider for Cordis.

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Clone)]
pub struct LocalFs;
#[cfg(target_arch = "wasm32")]
impl LocalFs {
    pub fn new() -> Self {
        Self
    }
}
#[cfg(target_arch = "wasm32")]
impl crate::FsProvider for LocalFs {
    fn capabilities(&self) -> crate::Capabilities {
        Default::default()
    }
    fn supported_ops(&self) -> crate::SupportedOps {
        Default::default()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use super::watcher::watch_path;
    use crate::{
        BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry, DirEntryStream,
        EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability, ReadOptions,
        ReadResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps, TransferOptions,
        WatchDisposer, Watcher, WriteResult, entry::system_time_ms, error::fserr,
        fs::current_local_confinement, path::ensure_trailing_slash,
    };
    use futures_util::{StreamExt, stream};
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::{
        ffi::{OsStr, OsString},
        fs::{FileType, Metadata},
        io::{self, SeekFrom},
        path::{Path, PathBuf},
        sync::Arc,
        time::UNIX_EPOCH,
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    use url::Url;
    const CHUNK: usize = 256 * 1024;
    const MAX_LINKS: usize = 40;
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Op {
        Read,
        Mut,
        DirMut,
        Other,
    }
    pub(super) fn io_err(err: io::Error, url: &Url, op: Op) -> FsError {
        let (c, m) = (classify_io(&err, op), err.to_string());
        fserr(c, url, m).with_cause(err)
    }
    fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
        if url.scheme() != "file" {
            return Err(fserr(FsErrorCode::InvalidPath, url, "expected file URL"));
        }
        let p = url
            .to_file_path()
            .map_err(|()| fserr(FsErrorCode::InvalidPath, url, "invalid file URL"))?;
        let raw = p.as_os_str().to_string_lossy();
        Ok((
            p.clone(),
            (raw.ends_with('/') || (cfg!(windows) && raw.ends_with('\\'))) && p.parent().is_some(),
        ))
    }
    fn to_entry(p: &Path) -> PathBuf {
        let s = p.as_os_str().to_string_lossy();
        let t = if cfg!(windows) {
            s.trim_end_matches(['/', '\\'])
        } else {
            s.trim_end_matches('/')
        };
        if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) {
            p.to_path_buf()
        } else {
            PathBuf::from(t)
        }
    }
    fn assert_file(trail: bool, url: &Url) -> FsResult<()> {
        if trail {
            Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"))
        } else {
            Ok(())
        }
    }
    async fn check_trail_dir(
        e: &Path,
        trail: bool,
        url: &Url,
        op: Op,
    ) -> FsResult<Option<Metadata>> {
        if !trail {
            return Ok(None);
        }
        let m = tokio::fs::metadata(e)
            .await
            .map_err(|err| io_err(err, url, op))?;
        if !m.is_dir() {
            return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
        }
        Ok(Some(m))
    }
    fn decode_os(s: &OsStr, url: &Url) -> FsResult<String> {
        s.to_str()
            .map(str::to_owned)
            .ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "non-UTF-8 path"))
    }
    fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
        let mut u = (if dir {
            Url::from_directory_path(p)
        } else {
            Url::from_file_path(p)
        })
        .map_err(|()| fserr(FsErrorCode::InvalidPath, orig, "invalid path"))?;
        if dir {
            ensure_trailing_slash(&mut u);
        }
        Ok(u)
    }
    fn entry_type(ft: FileType) -> EntryType {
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
    fn mismatch(url: &Url, exp: &str, found: &str) -> FsError {
        fserr(
            FsErrorCode::VersionMismatch,
            url,
            format!("version mismatch: expected {exp:?}, found {found}"),
        )
    }
    async fn spawn_fs<T: Send + 'static>(
        url: &Url,
        f: impl FnOnce() -> FsResult<T> + Send + 'static,
    ) -> FsResult<T> {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| fserr(FsErrorCode::Unknown, url, format!("task failed: {e}")))?
    }
    fn link_target(file: &Path, target: &str) -> PathBuf {
        let t = Path::new(target);
        if t.is_absolute() {
            t.to_path_buf()
        } else {
            file.parent().map_or_else(|| t.to_path_buf(), |p| p.join(t))
        }
    }
    #[derive(Default, Clone, Copy)]
    struct OpenSpec {
        read: bool,
        write: bool,
        append: bool,
        create: bool,
        create_new: bool,
        truncate: bool,
        mode: Option<u32>,
    }
    #[derive(Debug, Default, Clone)]
    pub struct LocalFs;
    impl LocalFs {
        pub fn new() -> Self {
            Self
        }
    }
    pub(super) fn classify_io(err: &io::Error, op: Op) -> FsErrorCode {
        use {FsErrorCode as C, io::ErrorKind as K};
        #[cfg(unix)]
        if let Some(e) = err.raw_os_error() {
            return match e {
                libc::ENOENT => C::NotFound,
                libc::EEXIST if op == Op::DirMut => C::DirectoryNotEmpty,
                libc::EEXIST => C::AlreadyExists,
                libc::ENOTDIR => C::NotADirectory,
                libc::EISDIR => C::IsADirectory,
                libc::ENOTEMPTY => C::DirectoryNotEmpty,
                libc::EPERM | libc::EACCES | libc::EROFS => C::PermissionDenied,
                libc::EBUSY => C::Busy,
                libc::EXDEV => C::CrossesDevices,
                libc::ENAMETOOLONG | libc::ELOOP => C::InvalidPath,
                x if x == libc::ENOTSUP || x == libc::EOPNOTSUPP => C::NotSupported,
                _ => C::Unknown,
            };
        }
        #[cfg(windows)]
        if let Some(c) = err.raw_os_error() {
            match c {
                5 if matches!(op, Op::Mut | Op::DirMut) => return C::Busy,
                32 | 33 => return C::Busy,
                17 => return C::CrossesDevices,
                145 => return C::DirectoryNotEmpty,
                1921 | 206 => return C::InvalidPath,
                _ => {}
            }
        }
        match err.kind() {
            K::NotFound => C::NotFound,
            K::AlreadyExists if op == Op::DirMut => C::DirectoryNotEmpty,
            K::AlreadyExists => C::AlreadyExists,
            K::NotADirectory => C::NotADirectory,
            K::IsADirectory => C::IsADirectory,
            K::DirectoryNotEmpty => C::DirectoryNotEmpty,
            K::PermissionDenied if cfg!(windows) && matches!(op, Op::Mut | Op::DirMut) => C::Busy,
            K::PermissionDenied => C::PermissionDenied,
            K::ResourceBusy => C::Busy,
            K::CrossesDevices => C::CrossesDevices,
            K::Unsupported => C::NotSupported,
            _ => C::Unknown,
        }
    }
    fn to_version(m: &Metadata) -> String {
        let mt = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        return format!("{:x}:{:x}:{:x}:{:x}", m.dev(), m.ino(), m.len(), mt);
        #[cfg(not(unix))]
        return format!("{:x}:{:x}", m.len(), mt);
    }
    fn to_stats(m: &Metadata) -> Stats {
        let (et, mtime_ms) = (
            entry_type(m.file_type()),
            m.modified().ok().map_or(0, system_time_ms),
        );
        #[cfg(unix)]
        let (mode, dev, ino) = (Some(m.mode() & 0o7777), Some(m.dev()), Some(m.ino()));
        #[cfg(not(unix))]
        let (mode, dev, ino) = (
            Some(if m.permissions().readonly() {
                0o444
            } else {
                0o666
            }),
            None,
            None,
        );
        Stats {
            entry_type: et,
            size: if et == EntryType::File { m.len() } else { 0 },
            mtime_ms,
            mode,
            version: (et == EntryType::File).then(|| to_version(m)),
            dev,
            ino,
        }
    }
    fn map_open_err(err: io::Error, url: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
        #[cfg(unix)]
        if let Some(e) = err.raw_os_error() {
            if conf && (e == libc::EXDEV || e == libc::ELOOP) {
                return fserr(FsErrorCode::InterceptDenied, url, "confinement blocked")
                    .with_cause(err);
            }
            if let Some(exp) = im
                && let Some(f) = match e {
                    libc::ENOENT => Some("no entry"),
                    libc::ENXIO => Some("other type"),
                    libc::EISDIR => Some("a directory"),
                    _ => None,
                }
            {
                return mismatch(url, exp, f).with_cause(err);
            }
            if e == libc::ENXIO {
                return fserr(FsErrorCode::NotSupported, url, "non-regular file").with_cause(err);
            }
        }
        if let Some(exp) = im {
            match err.kind() {
                io::ErrorKind::NotFound => return mismatch(url, exp, "no entry").with_cause(err),
                io::ErrorKind::IsADirectory => {
                    return mismatch(url, exp, "a directory").with_cause(err);
                }
                _ => {}
            }
        }
        let _ = conf;
        io_err(err, url, op)
    }
    fn open_std(
        path: &Path,
        url: &Url,
        op: Op,
        s: OpenSpec,
        im: Option<&str>,
    ) -> FsResult<std::fs::File> {
        let mut o = std::fs::OpenOptions::new();
        o.read(s.read)
            .write(s.write)
            .append(s.append)
            .create_new(s.create_new)
            .create(!s.create_new && s.create)
            .truncate(s.truncate);
        #[cfg(unix)]
        {
            if let Some(m) = s.mode {
                o.mode(m & 0o7777);
            }
            o.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        o.open(path)
            .map_err(|e| map_open_err(e, url, op, im, false))
    }
    fn open_local(
        path: &Path,
        root: Option<&Path>,
        url: &Url,
        op: Op,
        s: OpenSpec,
        im: Option<&str>,
    ) -> FsResult<(std::fs::File, Metadata)> {
        #[cfg(unix)]
        let file = if let Some(rp) = root {
            use super::sys::{open_beneath, open_root};
            let me = |e| map_open_err(e, url, op, im, true);
            let rel = path
                .strip_prefix(rp)
                .map_err(|_| fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"))?;
            let mut fl = match (s.read, s.write || s.append) {
                (true, true) => libc::O_RDWR,
                (false, true) => libc::O_WRONLY,
                _ => libc::O_RDONLY,
            } | libc::O_NONBLOCK
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC;
            if s.append {
                fl |= libc::O_APPEND;
            }
            if s.create_new {
                fl |= libc::O_CREAT | libc::O_EXCL;
            } else if s.create {
                fl |= libc::O_CREAT;
            }
            if s.truncate {
                fl |= libc::O_TRUNC;
            }
            let (rfd, orel) = match open_root(rp) {
                Ok(fd) => (fd, rel),
                Err(e)
                    if rel.as_os_str().is_empty()
                        && matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ENOENT))
                        && (e.raw_os_error() == Some(libc::ENOTDIR)
                            || s.create
                            || s.create_new)
                        && rp.parent().is_some()
                        && rp.file_name().is_some() =>
                {
                    (
                        open_root(rp.parent().unwrap()).map_err(me)?,
                        Path::new(rp.file_name().unwrap()),
                    )
                }
                Err(e) => return Err(me(e)),
            };
            open_beneath(&rfd, orel, fl, s.mode.unwrap_or(0o666) & 0o7777).map_err(me)?
        } else {
            open_std(path, url, op, s, im)?
        };
        #[cfg(not(unix))]
        let file = {
            let _ = root;
            open_std(path, url, op, s, im)?
        };
        let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
        if let Some(exp) = im {
            if !meta.is_file() {
                return Err(mismatch(
                    url,
                    exp,
                    if meta.is_dir() {
                        "a directory"
                    } else {
                        "other type"
                    },
                ));
            }
            let ver = to_version(&meta);
            if ver != exp {
                return Err(mismatch(url, exp, &format!("version {ver:?}")));
            }
        } else if meta.is_dir() {
            return Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"));
        } else if !meta.is_file() {
            return Err(fserr(FsErrorCode::NotSupported, url, "non-regular file"));
        }
        Ok((file, meta))
    }
    fn resolve_realpath_sync(
        path: &Path,
        trailing: bool,
        url: &Url,
        deep_missing: bool,
    ) -> FsResult<Url> {
        let me = |e| io_err(e, url, Op::Other);
        if let Ok(c) = std::fs::canonicalize(path) {
            if trailing && !std::fs::metadata(&c).map_err(me)?.is_dir() {
                return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
            }
            return path_to_url(&c, false, url);
        }
        let (mut entry, mut dir, mut suffix, mut links) =
            (to_entry(path), trailing, Vec::<OsString>::new(), 0usize);
        loop {
            match std::fs::symlink_metadata(&entry) {
                Ok(m) if m.file_type().is_symlink() => {
                    if links >= MAX_LINKS {
                        return Err(fserr(FsErrorCode::InvalidPath, url, "too many symlinks"));
                    }
                    links += 1;
                    let t = decode_os(std::fs::read_link(&entry).map_err(me)?.as_os_str(), url)?;
                    if suffix.is_empty()
                        && (t.ends_with('/') || (cfg!(windows) && t.ends_with('\\')))
                    {
                        dir = true;
                    }
                    let mut next = to_entry(&link_target(&entry, &t));
                    suffix.drain(..).rev().for_each(|s| next.push(s));
                    entry = next;
                }
                Ok(m) => {
                    if suffix.is_empty() && dir && !m.is_dir() {
                        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
                    }
                    let mut c = std::fs::canonicalize(&entry).map_err(me)?;
                    for seg in suffix.iter().rev() {
                        c.push(decode_os(seg, url)?);
                    }
                    return path_to_url(&c, !suffix.is_empty() && dir, url);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if !deep_missing && !suffix.is_empty() {
                        return Err(me(e));
                    }
                    let leaf = entry
                        .file_name()
                        .ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?
                        .to_os_string();
                    let par = entry
                        .parent()
                        .ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no parent"))?
                        .to_path_buf();
                    suffix.push(leaf);
                    entry = par;
                }
                Err(e) => return Err(me(e)),
            }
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
        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            let (p, _) = to_path(watcher.url())?;
            watch_path(watcher, to_entry(&p))
        }
        fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
            let (p, t) = match to_path(url) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            Some(resolve_realpath_sync(&p, t, url, true))
        }
        fn read(&self, url: Url, opts: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            Box::pin(async move {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let (start, end, root, u, im) = (
                    opts.start.unwrap_or(0).max(0) as u64,
                    opts.end.map(|e| e.max(0) as u64),
                    current_local_confinement().primary,
                    url.clone(),
                    opts.if_match,
                );
                let (sf, meta) = spawn_fs(&url, move || {
                    open_local(
                        &p,
                        root.as_deref(),
                        &u,
                        Op::Read,
                        OpenSpec {
                            read: true,
                            ..Default::default()
                        },
                        im.as_deref(),
                    )
                })
                .await?;
                let (ver, rem) = (
                    Some(to_version(&meta)),
                    end.map(|e| e.saturating_sub(start)),
                );
                if start >= meta.len() || rem == Some(0) {
                    return Ok(ReadResult {
                        stream: crate::empty_stream(),
                        version: ver,
                    });
                }
                let mut f = tokio::fs::File::from_std(sf);
                if start > 0 {
                    f.seek(SeekFrom::Start(start))
                        .await
                        .map_err(|e| io_err(e, &url, Op::Read))?;
                }
                let st = stream::unfold(
                    (f, rem, url, false),
                    |(mut f, mut rem, u, done)| async move {
                        if done || rem == Some(0) {
                            return None;
                        }
                        let mut buf =
                            vec![0u8; rem.map_or(CHUNK, |r| r.min(CHUNK as u64) as usize)];
                        match f.read(&mut buf).await {
                            Ok(0) => None,
                            Ok(n) => {
                                buf.truncate(n);
                                if let Some(ref mut r) = rem {
                                    *r = r.saturating_sub(n as u64);
                                }
                                Some((Ok(buf), (f, rem, u, false)))
                            }
                            Err(e) => Some((Err(io_err(e, &u, Op::Read)), (f, rem, u, true))),
                        }
                    },
                );
                Ok(ReadResult {
                    stream: Box::pin(st),
                    version: ver,
                })
            })
        }
        fn write(
            &self,
            url: Url,
            mut body: ByteStream,
            opts: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            Box::pin(async move {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let (root, op_p, op_u, im) = (
                    current_local_confinement().primary,
                    p.clone(),
                    url.clone(),
                    opts.if_match.clone(),
                );
                let spec = OpenSpec {
                    write: !opts.append,
                    append: opts.append,
                    create: im.is_none() && !opts.exclusive,
                    create_new: im.is_none() && opts.exclusive,
                    truncate: im.is_none() && !opts.append && !opts.exclusive,
                    mode: im.is_none().then_some(opts.mode).flatten(),
                    ..Default::default()
                };
                let sf = spawn_fs(&url, move || {
                    open_local(&op_p, root.as_deref(), &op_u, Op::Mut, spec, im.as_deref())
                        .map(|(f, _)| f)
                })
                .await?;
                let mut f = tokio::fs::File::from_std(sf);
                let created: Option<(u64, u64)> = if opts.exclusive {
                    #[cfg(unix)]
                    {
                        f.metadata().await.ok().map(|m| (m.dev(), m.ino()))
                    }
                    #[cfg(not(unix))]
                    {
                        Some((0, 0))
                    }
                } else {
                    None
                };
                let me = |e| io_err(e, &url, Op::Mut);
                let res: FsResult<()> = async {
                    #[cfg(unix)]
                    if let Some(m) = opts.mode {
                        f.set_permissions(std::fs::Permissions::from_mode(m & 0o7777))
                            .await
                            .map_err(me)?;
                    }
                    if opts.if_match.is_some() && !opts.append {
                        f.set_len(0).await.map_err(me)?;
                    }
                    while let Some(c) = body.next().await {
                        f.write_all(&c?).await.map_err(me)?;
                    }
                    f.flush().await.map_err(me)?;
                    if opts.sync {
                        f.sync_all().await.map_err(me)?;
                    }
                    Ok(())
                }
                .await;
                drop(f);
                if let Err(err) = res {
                    if let Some((dev, ino)) = created {
                        #[cfg(unix)]
                        if tokio::fs::symlink_metadata(&p)
                            .await
                            .is_ok_and(|m| m.dev() == dev && m.ino() == ino)
                        {
                            let _ = tokio::fs::remove_file(&p).await;
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (dev, ino);
                            let _ = tokio::fs::remove_file(&p).await;
                        }
                    }
                    return Err(err);
                }
                Ok(WriteResult::default())
            })
        }
        fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let ((p, t), me) = (to_path(&url)?, |err| io_err(err, &url, Op::Mut));
                let e = to_entry(&p);
                check_trail_dir(&e, t, &url, Op::Mut).await?;
                #[cfg(unix)]
                {
                    tokio::fs::set_permissions(&e, std::fs::Permissions::from_mode(mode & 0o7777))
                        .await
                        .map_err(me)
                }
                #[cfg(not(unix))]
                {
                    let mut pm = tokio::fs::metadata(&e).await.map_err(me)?.permissions();
                    pm.set_readonly((mode & 0o222) == 0);
                    tokio::fs::set_permissions(&e, pm).await.map_err(me)
                }
            })
        }
        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
                let (s, d) = (to_entry(&fp), to_entry(&tp));
                check_trail_dir(&s, ft || tt, &src, Op::DirMut).await?;
                tokio::fs::rename(&s, &d)
                    .await
                    .map_err(|e| io_err(e, &src, Op::DirMut))
            })
        }
        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let ((p, t), me) = (to_path(&url)?, |err| io_err(err, &url, Op::DirMut));
                let e = to_entry(&p);
                let meta = tokio::fs::symlink_metadata(&e).await.map_err(me)?;
                check_trail_dir(&e, t, &url, Op::DirMut).await?;
                (if !meta.is_dir() {
                    tokio::fs::remove_file(&e).await
                } else if recursive {
                    tokio::fs::remove_dir_all(&e).await
                } else {
                    tokio::fs::remove_dir(&e).await
                })
                .map_err(me)
            })
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async move {
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                if let Some(m) = check_trail_dir(&e, t, &url, Op::Other).await? {
                    return Ok(to_stats(&m));
                }
                let m = if follow {
                    tokio::fs::metadata(&e).await
                } else {
                    tokio::fs::symlink_metadata(&e).await
                }
                .map_err(|e| io_err(e, &url, Op::Other))?;
                Ok(to_stats(&m))
            })
        }
        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
            Box::pin(async move {
                let (p, _) = to_path(&url)?;
                let rd = tokio::fs::read_dir(&p)
                    .await
                    .map_err(|e| io_err(e, &url, Op::Other))?;
                let st = stream::unfold((rd, url, false), |(mut rd, u, done)| async move {
                    if done {
                        return None;
                    }
                    match rd.next_entry().await {
                        Ok(None) => None,
                        Ok(Some(ent)) => {
                            let item = async {
                                Ok(DirEntry {
                                    name: decode_os(&ent.file_name(), &u)?,
                                    entry_type: entry_type(
                                        ent.file_type()
                                            .await
                                            .map_err(|e| io_err(e, &u, Op::Other))?,
                                    ),
                                })
                            }
                            .await;
                            let err = item.is_err();
                            Some((item, (rd, u, err)))
                        }
                        Err(e) => Some((Err(io_err(e, &u, Op::Other)), (rd, u, true))),
                    }
                });
                Ok(Box::pin(st) as DirEntryStream)
            })
        }
        fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let (p, _) = to_path(&url)?;
                let e = to_entry(&p);
                (if recursive {
                    tokio::fs::create_dir_all(&e).await
                } else {
                    tokio::fs::create_dir(&e).await
                })
                .map_err(|e| io_err(e, &url, Op::Other))
            })
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            Box::pin(async move {
                let ((p, t), u) = (to_path(&url)?, url.clone());
                Ok(RealpathResult {
                    url: spawn_fs(&url, move || resolve_realpath_sync(&p, t, &u, false)).await?,
                })
            })
        }
        fn resolve_and_stat(
            &self,
            url: Url,
            follow: bool,
        ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
            Box::pin(async move {
                let ((p, t), u) = (to_path(&url)?, url.clone());
                spawn_fs(&url, move || {
                    let fl = follow || t;
                    let canonical = if fl {
                        resolve_realpath_sync(&p, t, &u, false)?
                    } else {
                        let e = to_entry(&p);
                        if let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
                            let (mut c, _) =
                                to_path(&resolve_realpath_sync(par, false, &u, true)?)?;
                            c.push(decode_os(leaf, &u)?);
                            path_to_url(&c, false, &u)?
                        } else {
                            resolve_realpath_sync(&p, false, &u, false)?
                        }
                    };
                    let (cp, _) = to_path(&canonical)?;
                    let meta = if fl {
                        std::fs::metadata(&cp)
                    } else {
                        std::fs::symlink_metadata(&cp)
                    }
                    .map_err(|err| io_err(err, &canonical, Op::Other))?;
                    if t && !meta.is_dir() {
                        return Err(fserr(
                            FsErrorCode::NotADirectory,
                            &canonical,
                            "expected dir",
                        ));
                    }
                    Ok(ResolveAndStatResult {
                        url: canonical,
                        stats: to_stats(&meta),
                    })
                })
                .await
            })
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
mod sys {
    use std::{
        ffi::{CStr, CString, OsStr},
        io,
        os::unix::{
            ffi::OsStrExt,
            io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        },
        path::{Component, Path},
    };
    fn cstr(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL"))
    }
    fn check_fd(fd: libc::c_int) -> io::Result<RawFd> {
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }
    #[allow(unsafe_code)]
    pub(super) fn open_root(root: &Path) -> io::Result<OwnedFd> {
        let c = cstr(root.as_os_str())?;
        let fd = check_fd(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    #[allow(unsafe_code)]
    pub(super) fn open_beneath(
        root_fd: &OwnedFd,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        let full = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        #[cfg(target_os = "linux")]
        {
            let c = cstr(if rel.as_os_str().is_empty() {
                OsStr::new(".")
            } else {
                rel.as_os_str()
            })?;
            let how = OpenHow {
                flags: u64::from(full as libc::c_uint),
                mode: if (full & (libc::O_CREAT | libc::O_TMPFILE)) != 0 {
                    u64::from(mode & 0o7777)
                } else {
                    0
                },
                resolve: 0x08,
            };
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    root_fd.as_raw_fd(),
                    c.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if fd >= 0 {
                return Ok(unsafe { std::fs::File::from_raw_fd(fd as RawFd) });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
        }
        open_beneath_via_openat(root_fd, rel, full, mode)
    }
    #[allow(unsafe_code)]
    fn open_beneath_via_openat(
        root_fd: &OwnedFd,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        let (full, mut segs) = (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, Vec::new());
        for c in rel.components() {
            match c {
                Component::Normal(s) => segs.push(s),
                Component::CurDir => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EXDEV)),
            }
        }
        let (cm, df, mut cur) = (
            (mode & 0o7777) as libc::c_uint,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None::<OwnedFd>,
        );
        let open_last = |pfd: RawFd, name: &CStr| -> io::Result<std::fs::File> {
            let fd = check_fd(unsafe { libc::openat(pfd, name.as_ptr(), full, cm) })?;
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        };
        let Some((last, parents)) = segs.split_last() else {
            return open_last(root_fd.as_raw_fd(), c".");
        };
        for seg in parents {
            let (cs, pfd) = (
                cstr(seg)?,
                cur.as_ref().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd),
            );
            let nfd = match check_fd(unsafe { libc::openat(pfd, cs.as_ptr(), df) }) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                    let is_link = unsafe {
                        libc::fstatat(pfd, cs.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
                            == 0
                            && (st.assume_init().st_mode & libc::S_IFMT) == libc::S_IFLNK
                    };
                    return Err(if is_link {
                        io::Error::from_raw_os_error(libc::ELOOP)
                    } else {
                        e
                    });
                }
                Err(e) => return Err(e),
            };
            cur = Some(unsafe { OwnedFd::from_raw_fd(nfd) });
        }
        open_last(
            cur.as_ref().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd),
            &cstr(last)?,
        )
    }
    #[cfg(feature = "conformance")]
    #[allow(unsafe_code)]
    pub fn is_effective_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(feature = "conformance")]
    pub fn open_beneath_via_openat_for_test(
        root: &Path,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        open_beneath_via_openat(&open_root(root)?, rel, flags, mode)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
    use super::imp::{Op, classify_io, io_err};
    use crate::{
        CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult,
        WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file,
    };
    use notify::{
        Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    };
    use std::{
        collections::HashMap,
        ffi::OsStr,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
        },
        time::{Duration, Instant},
    };
    use url::Url;
    pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
        match kind {
            EventKind::Create(_) => Some(WatchEventKind::Create),
            EventKind::Modify(_) => Some(WatchEventKind::Modify),
            EventKind::Remove(_) => Some(WatchEventKind::Remove),
            EventKind::Any => Some(WatchEventKind::Any),
            _ => None,
        }
    }
    pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
        use WatchEventKind as K;
        match (prev, next) {
            (_, K::Remove) => K::Remove,
            (_, K::RemoveDir) => K::RemoveDir,
            (_, K::CreateDir) => K::CreateDir,
            (K::Create, K::Create | K::Modify | K::Any) => K::Create,
            (K::Any, o) => o,
            (_, K::Create) => K::Create,
            (_, K::Modify | K::Any) => K::Modify,
        }
    }
    pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
        match kind {
            notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
            notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
            notify::ErrorKind::Io(e) => classify_io(e, Op::Other),
            _ => FsErrorCode::Unknown,
        }
    }
    pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
        let (c, m) = (classify_notify_error(&err.kind), err.to_string());
        fserr(c, url, m).with_cause(err)
    }
    fn emit_one(w: &Watcher, p: &Path, kind: WatchEventKind) {
        let u = if kind.is_dir() {
            Url::from_directory_path(p).or_else(|_| Url::from_file_path(p))
        } else {
            Url::from_file_path(p)
        };
        if let Ok(url) = u {
            w.emit_event(WatchEvent { url, kind });
        }
    }
    enum Msg {
        Ev(notify::Result<Event>),
        Stop,
    }
    pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
        let (map_io, map_n) = (
            |e| io_err(e, watcher.url(), Op::Other),
            |e| notify_error_to_fs_error(e, watcher.url()),
        );
        let meta = std::fs::metadata(&filename).map_err(map_io)?;
        let is_file = meta.is_file();
        if !is_file && !meta.is_dir() {
            return Err(FsError::not_supported(
                Some(watcher.url().clone()),
                "cannot watch non-regular path",
            ));
        }
        let filter = watcher
            .options()
            .filter
            .as_ref()
            .map(CompiledWatchFilter::compile)
            .transpose()?;
        let debounce = Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50));
        let (root, target_file) = if is_file {
            let par = filename
                .parent()
                .ok_or_else(|| FsError::invalid_path(Some(watcher.url().clone()), "no parent"))?;
            (
                std::fs::canonicalize(par).map_err(map_io)?,
                filename.file_name().map(OsStr::to_os_string),
            )
        } else {
            (std::fs::canonicalize(&filename).map_err(map_io)?, None)
        };
        let ((tx, rx), overflow, stop) = (
            mpsc::sync_channel::<Msg>(4096),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (ctx, cov, cst) = (tx.clone(), Arc::clone(&overflow), Arc::clone(&stop));
        let mut nw = RecommendedWatcher::new(
            move |res| {
                if !cst.load(Ordering::Acquire)
                    && matches!(ctx.try_send(Msg::Ev(res)), Err(TrySendError::Full(_)))
                {
                    cov.store(true, Ordering::Release);
                }
            },
            Config::default(),
        )
        .map_err(map_n)?;
        nw.watch(
            &root,
            if is_file {
                RecursiveMode::NonRecursive
            } else {
                RecursiveMode::Recursive
            },
        )
        .map_err(map_n)?;
        let nw_slot = Arc::new(Mutex::new(Some(nw)));
        let (nw_w, weak, st_w) = (
            Arc::clone(&nw_slot),
            Arc::downgrade(&watcher),
            Arc::clone(&stop),
        );
        std::thread::Builder::new()
            .name("cordis-fs-watcher".into())
            .spawn(move || {
                type PendingMap = HashMap<PathBuf, (WatchEventKind, Instant, u64)>;
                let (mut pending, mut next_due, mut seq) =
                    (PendingMap::new(), None::<Instant>, 0u64);
                let handle_ev = |res: notify::Result<Event>,
                                 pending: &mut PendingMap,
                                 next_due: &mut Option<Instant>,
                                 seq: &mut u64|
                 -> bool {
                    let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
                        return false;
                    };
                    let ev = match res {
                        Err(e) => {
                            w.emit_error(notify_error_to_fs_error(e, w.url()));
                            return true;
                        }
                        Ok(ev) => ev,
                    };
                    let Some(base_k) = map_event_kind(&ev.kind) else {
                        return true;
                    };
                    let (pol, now): (Option<&FsPolicy>, Instant) =
                        (w.policy().map(Arc::as_ref), Instant::now());
                    for p in ev.paths {
                        if st_w.load(Ordering::Acquire) {
                            return false;
                        }
                        if is_file {
                            if target_file.as_deref() != p.file_name() {
                                continue;
                            }
                        } else if p
                            .file_name()
                            .and_then(OsStr::to_str)
                            .is_some_and(is_temporary_file)
                        {
                            continue;
                        }
                        let m = std::fs::symlink_metadata(&p).ok();
                        if m.as_ref().is_some_and(|m| {
                            !m.is_file() && !m.is_dir() && !m.file_type().is_symlink()
                        }) {
                            continue;
                        }
                        let is_dir = m.as_ref().is_some_and(|m| {
                            m.is_dir()
                                || (m.file_type().is_symlink()
                                    && std::fs::metadata(&p).is_ok_and(|t| t.is_dir()))
                        });
                        let k = match base_k {
                            WatchEventKind::Create if is_dir => WatchEventKind::CreateDir,
                            WatchEventKind::Remove
                                if matches!(
                                    ev.kind,
                                    EventKind::Remove(notify::event::RemoveKind::Folder)
                                ) =>
                            {
                                WatchEventKind::RemoveDir
                            }
                            WatchEventKind::Modify | WatchEventKind::Any if is_dir => continue,
                            k => k,
                        };
                        if !is_file && let Some(ref f) = filter {
                            let rel = p
                                .strip_prefix(&root)
                                .ok()
                                .and_then(|r| {
                                    r.components()
                                        .map(|c| c.as_os_str().to_str())
                                        .collect::<Option<Vec<_>>>()
                                })
                                .filter(|v| !v.is_empty())
                                .map(|v| v.join("/"));
                            if !rel.is_some_and(|r| f.matches(&r, is_dir || k.is_dir())) {
                                continue;
                            }
                        }
                        if let Some(pol) = pol {
                            let cp = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                            let u = if is_dir || k.is_dir() {
                                Url::from_directory_path(&cp)
                            } else {
                                Url::from_file_path(&cp)
                            };
                            if !u.is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH)) {
                                continue;
                            }
                        }
                        if debounce.is_zero()
                            || (pending.len() >= 16_384 && !pending.contains_key(&p))
                        {
                            emit_one(&w, &p, k);
                        } else {
                            let due = now + debounce;
                            *seq = seq.wrapping_add(1);
                            let s = *seq;
                            pending
                                .entry(p)
                                .and_modify(|(pk, t, ps)| {
                                    *pk = merge_event_kind(*pk, k);
                                    *t = due;
                                    *ps = s;
                                })
                                .or_insert((k, due, s));
                            *next_due = Some(next_due.map_or(due, |d| d.min(due)));
                        }
                    }
                    true
                };
                while !st_w.load(Ordering::Acquire) {
                    if overflow.swap(false, Ordering::AcqRel)
                        && let Some(w) = weak.upgrade().filter(|w| !w.is_closed())
                    {
                        w.emit_event(WatchEvent {
                            url: w.url().clone(),
                            kind: WatchEventKind::Any,
                        });
                    }
                    let timeout = next_due.map_or(Duration::from_millis(50), |t| {
                        t.saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50))
                    });
                    match rx.recv_timeout(timeout) {
                        Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(Msg::Ev(res)) => {
                            if !handle_ev(res, &mut pending, &mut next_due, &mut seq) {
                                break;
                            }
                            let mut stopped = false;
                            for _ in 1..256 {
                                if st_w.load(Ordering::Acquire) {
                                    stopped = true;
                                    break;
                                }
                                match rx.try_recv() {
                                    Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => {
                                        stopped = true;
                                        break;
                                    }
                                    Err(TryRecvError::Empty) => break,
                                    Ok(Msg::Ev(res)) => {
                                        if !handle_ev(res, &mut pending, &mut next_due, &mut seq) {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if stopped {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    if let Some(d) = next_due
                        && Instant::now() >= d
                    {
                        let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
                            break;
                        };
                        let (now, mut ready, mut min_rem) =
                            (Instant::now(), Vec::new(), None::<Instant>);
                        pending.retain(|p, &mut (k, due, s)| {
                            if due <= now {
                                ready.push((s, p.clone(), k));
                                false
                            } else {
                                min_rem = Some(min_rem.map_or(due, |m| m.min(due)));
                                true
                            }
                        });
                        next_due = min_rem;
                        ready.sort_unstable_by_key(|(s, _, _)| *s);
                        for (_, p, k) in ready {
                            if st_w.load(Ordering::Acquire) {
                                break;
                            }
                            emit_one(&w, &p, k);
                        }
                    }
                }
                *nw_w.lock().unwrap_or_else(|e| e.into_inner()) = None;
            })
            .map_err(map_io)?;
        watcher.emit_ready();
        Ok(Box::new(move || {
            stop.store(true, Ordering::Release);
            let _ = tx.try_send(Msg::Stop);
            *nw_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use imp::LocalFs;
#[cfg(feature = "conformance")]
#[doc(hidden)]
pub mod __test_support {
    #[cfg(all(not(target_arch = "wasm32"), unix))]
    pub use super::sys::{is_effective_root, open_beneath_via_openat_for_test};
}
