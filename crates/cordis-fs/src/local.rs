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
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn stat_to_stats(st: &libc::stat) -> Stats {
        let et = match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => EntryType::File,
            libc::S_IFDIR => EntryType::Directory,
            libc::S_IFLNK => EntryType::Symlink,
            _ => EntryType::Other,
        };
        let size = if et == EntryType::File {
            st.st_size.max(0) as u64
        } else {
            0
        };
        let mtime_ms = if st.st_mtime >= 0 {
            (st.st_mtime as i64)
                .saturating_mul(1000)
                .saturating_add((st.st_mtime_nsec as i64) / 1_000_000)
        } else {
            let nanos_before = (-(st.st_mtime as i128))
                .saturating_mul(1_000_000_000)
                .saturating_sub(st.st_mtime_nsec as i128);
            -((nanos_before / 1_000_000) as i64)
        };
        let dev = st.st_dev as u64;
        let ino = st.st_ino as u64;
        let mt_nanos: u128 = if st.st_mtime >= 0 {
            (st.st_mtime as u128) * 1_000_000_000 + (st.st_mtime_nsec as u128)
        } else {
            0
        };
        Stats {
            entry_type: et,
            size,
            mtime_ms,
            mode: Some((st.st_mode as u32) & 0o7777),
            version: (et == EntryType::File)
                .then(|| format!("{dev:x}:{ino:x}:{size:x}:{mt_nanos:x}")),
            dev: Some(dev),
            ino: Some(ino),
        }
    }
    #[cfg(unix)]
    fn map_conf_err(err: io::Error, url: &Url, op: Op) -> FsError {
        if let Some(e) = err.raw_os_error()
            && (e == libc::EXDEV || e == libc::ELOOP)
        {
            return fserr(FsErrorCode::InterceptDenied, url, "confinement blocked").with_cause(err);
        }
        io_err(err, url, op)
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
        fn resolve_policy_url(&self, url: Url) -> BoxFuture<'_, Option<FsResult<Url>>> {
            Box::pin(async move {
                let (p, t) = match to_path(&url) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let u = url.clone();
                Some(spawn_fs(&url, move || resolve_realpath_sync(&p, t, &u, true)).await)
            })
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
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                #[cfg(unix)]
                if let Some(root) = current_local_confinement().primary {
                    let u = url.clone();
                    return spawn_fs(&url, move || {
                        super::sys::set_permissions_beneath(&root, &e, mode, t)
                            .map_err(|err| map_conf_err(err, &u, Op::Mut))
                    })
                    .await;
                }
                let me = |err| io_err(err, &url, Op::Mut);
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
                #[cfg(unix)]
                {
                    let conf = current_local_confinement();
                    if conf.primary.is_some() || conf.secondary.is_some() {
                        let sr = conf.primary.or_else(|| conf.secondary.clone()).unwrap();
                        let dr = conf.secondary.unwrap_or_else(|| sr.clone());
                        let (su, du) = (src.clone(), dest.clone());
                        return spawn_fs(&src, move || {
                            super::sys::rename_beneath(&sr, &s, &dr, &d, ft || tt).map_err(
                                |(err, is_conf, is_dest)| {
                                    let u = if is_dest { &du } else { &su };
                                    if is_conf {
                                        map_conf_err(err, u, Op::DirMut)
                                    } else {
                                        io_err(err, &su, Op::DirMut)
                                    }
                                },
                            )
                        })
                        .await;
                    }
                }
                check_trail_dir(&s, ft || tt, &src, Op::DirMut).await?;
                tokio::fs::rename(&s, &d)
                    .await
                    .map_err(|e| io_err(e, &src, Op::DirMut))
            })
        }
        fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                #[cfg(unix)]
                if let Some(root) = current_local_confinement().primary {
                    let u = url.clone();
                    return spawn_fs(&url, move || {
                        super::sys::remove_beneath(&root, &e, recursive, t)
                            .map_err(|err| map_conf_err(err, &u, Op::DirMut))
                    })
                    .await;
                }
                let me = |err| io_err(err, &url, Op::DirMut);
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
                #[cfg(unix)]
                if let Some(root) = current_local_confinement().primary {
                    let u = url.clone();
                    return spawn_fs(&url, move || {
                        super::sys::stat_beneath(&root, &e, follow, t)
                            .map(|st| stat_to_stats(&st))
                            .map_err(|err| map_conf_err(err, &u, Op::Other))
                    })
                    .await;
                }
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
                #[cfg(unix)]
                if let Some(root) = current_local_confinement().primary {
                    let (e, u) = (to_entry(&p), url.clone());
                    let items = spawn_fs(&url, move || {
                        let raw = super::sys::readdir_beneath(&root, &e)
                            .map_err(|err| map_conf_err(err, &u, Op::Other))?;
                        let mut out = Vec::with_capacity(raw.len());
                        for (name, et) in raw {
                            out.push(Ok(DirEntry {
                                name: decode_os(&name, &u)?,
                                entry_type: et,
                            }));
                        }
                        Ok(out)
                    })
                    .await?;
                    return Ok(Box::pin(stream::iter(items)) as DirEntryStream);
                }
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
                #[cfg(unix)]
                if let Some(root) = current_local_confinement().primary {
                    let u = url.clone();
                    return spawn_fs(&url, move || {
                        super::sys::mkdir_beneath(&root, &e, recursive)
                            .map_err(|err| map_conf_err(err, &u, Op::Other))
                    })
                    .await;
                }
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
                let ((p, t), u, root) = (
                    to_path(&url)?,
                    url.clone(),
                    current_local_confinement().primary,
                );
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
                    #[cfg(unix)]
                    if let Some(ref rp) = root {
                        let st = super::sys::stat_beneath(rp, &to_entry(&cp), fl, t)
                            .map_err(|err| map_conf_err(err, &canonical, Op::Other))?;
                        return Ok(ResolveAndStatResult {
                            url: canonical,
                            stats: stat_to_stats(&st),
                        });
                    }
                    #[cfg(not(unix))]
                    let _ = root;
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
    use crate::EntryType;
    use std::{
        ffi::{CStr, CString, OsStr, OsString},
        io,
        os::unix::{
            ffi::OsStrExt,
            io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
        },
        path::{Component, Path, PathBuf},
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
    fn check_rc(rc: libc::c_int) -> io::Result<()> {
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[allow(unsafe_code)]
    fn clear_errno() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        unsafe {
            *libc::__error() = 0;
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
    pub(super) fn open_beneath_fd(
        root_fd: &OwnedFd,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<OwnedFd> {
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
                return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
        }
        open_beneath_via_openat_fd(root_fd, rel, full, mode)
    }
    pub(super) fn open_beneath(
        root_fd: &OwnedFd,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        open_beneath_fd(root_fd, rel, flags, mode).map(std::fs::File::from)
    }
    #[allow(unsafe_code)]
    fn open_beneath_via_openat_fd(
        root_fd: &OwnedFd,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<OwnedFd> {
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
        let open_last = |pfd: RawFd, name: &CStr| -> io::Result<OwnedFd> {
            let fd = check_fd(unsafe { libc::openat(pfd, name.as_ptr(), full, cm) })?;
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
    fn normal_segments<'a>(root: &Path, path: &'a Path) -> io::Result<Vec<&'a OsStr>> {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| io::Error::from_raw_os_error(libc::EXDEV))?;
        let mut segs = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(s) => segs.push(s),
                Component::CurDir => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EXDEV)),
            }
        }
        Ok(segs)
    }
    fn resolve_parent_and_leaf(root: &Path, path: &Path) -> io::Result<(OwnedFd, CString)> {
        let segs = normal_segments(root, path)?;
        let Some((leaf, parents)) = segs.split_last() else {
            let par = root
                .parent()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EXDEV))?;
            let name = root
                .file_name()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EXDEV))?;
            return Ok((open_root(par)?, cstr(name)?));
        };
        let rfd = open_root(root)?;
        if parents.is_empty() {
            return Ok((rfd, cstr(leaf)?));
        }
        let mut parent_rel = PathBuf::new();
        for seg in parents {
            parent_rel.push(seg);
        }
        let pfd = open_beneath_fd(&rfd, &parent_rel, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        Ok((pfd, cstr(leaf)?))
    }
    #[allow(unsafe_code)]
    fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        check_rc(unsafe { libc::fstat(fd, st.as_mut_ptr()) })?;
        Ok(unsafe { st.assume_init() })
    }
    #[allow(unsafe_code)]
    fn fstatat_nofollow(pfd: RawFd, name: &CStr) -> io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        check_rc(unsafe {
            libc::fstatat(
                pfd,
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        Ok(unsafe { st.assume_init() })
    }
    #[allow(unsafe_code)]
    fn dup_cloexec(fd: &OwnedFd) -> io::Result<OwnedFd> {
        let nfd = check_fd(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        Ok(unsafe { OwnedFd::from_raw_fd(nfd) })
    }
    struct DirGuard(*mut libc::DIR);
    impl DirGuard {
        #[allow(unsafe_code)]
        fn from_fd(fd: OwnedFd) -> io::Result<Self> {
            let raw = fd.into_raw_fd();
            let dir = unsafe { libc::fdopendir(raw) };
            if dir.is_null() {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(raw);
                }
                Err(err)
            } else {
                Ok(Self(dir))
            }
        }
    }
    impl Drop for DirGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    pub(super) fn stat_beneath(
        root: &Path,
        path: &Path,
        follow: bool,
        trailing_dir: bool,
    ) -> io::Result<libc::stat> {
        let segs = normal_segments(root, path)?;
        let st = if segs.is_empty() {
            match open_root(root) {
                Ok(rfd) => fstat_fd(rfd.as_raw_fd())?,
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ENOENT))
                        && root.parent().is_some()
                        && root.file_name().is_some() =>
                {
                    let (pfd, leaf) = resolve_parent_and_leaf(root, path)?;
                    fstatat_nofollow(pfd.as_raw_fd(), &leaf)?
                }
                Err(e) => return Err(e),
            }
        } else {
            let (pfd, leaf) = resolve_parent_and_leaf(root, path)?;
            fstatat_nofollow(pfd.as_raw_fd(), &leaf)?
        };
        let ftype = st.st_mode & libc::S_IFMT;
        if (follow || trailing_dir) && ftype == libc::S_IFLNK {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        if trailing_dir && ftype != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(st)
    }
    #[allow(unsafe_code)]
    pub(super) fn set_permissions_beneath(
        root: &Path,
        path: &Path,
        mode: u32,
        trailing_dir: bool,
    ) -> io::Result<()> {
        let segs = normal_segments(root, path)?;
        let mut flags = libc::O_RDONLY | libc::O_NONBLOCK;
        if trailing_dir {
            flags |= libc::O_DIRECTORY;
        }
        let open_res = if segs.is_empty() {
            match open_root(root) {
                Ok(rfd) => Ok(rfd),
                Err(e)
                    if e.raw_os_error() == Some(libc::ENOTDIR)
                        && root.parent().is_some()
                        && root.file_name().is_some() =>
                {
                    let pfd = open_root(root.parent().unwrap())?;
                    open_beneath_fd(&pfd, Path::new(root.file_name().unwrap()), flags, 0)
                }
                Err(e) => Err(e),
            }
        } else {
            let rfd = open_root(root)?;
            let mut rel = PathBuf::new();
            for s in &segs {
                rel.push(s);
            }
            open_beneath_fd(&rfd, &rel, flags, 0)
        };
        let cm = (mode & 0o7777) as libc::mode_t;
        match open_res {
            Ok(fd) => {
                if trailing_dir {
                    let st = fstat_fd(fd.as_raw_fd())?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                }
                check_rc(unsafe { libc::fchmod(fd.as_raw_fd(), cm) })
            }
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                let (pfd, leaf) = resolve_parent_and_leaf(root, path)?;
                let st = fstatat_nofollow(pfd.as_raw_fd(), &leaf)?;
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                if trailing_dir && ftype != libc::S_IFDIR {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                check_rc(unsafe { libc::fchmodat(pfd.as_raw_fd(), leaf.as_ptr(), cm, 0) })
            }
            Err(e) => Err(e),
        }
    }
    #[allow(unsafe_code)]
    fn open_root_nofollow(root: &Path) -> io::Result<OwnedFd> {
        let c = cstr(root.as_os_str())?;
        let fd = check_fd(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[allow(unsafe_code)]
    fn create_missing_root(root: &Path, ignore_eexist: bool) -> io::Result<OwnedFd> {
        let (pfd, leaf) = resolve_parent_and_leaf(root, root)?;
        let rc = unsafe { libc::mkdirat(pfd.as_raw_fd(), leaf.as_ptr(), 0o777) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if !(ignore_eexist && err.raw_os_error() == Some(libc::EEXIST)) {
                return Err(err);
            }
        }
        let name = root
            .file_name()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EXDEV))?;
        open_beneath_fd(&pfd, Path::new(name), libc::O_RDONLY | libc::O_DIRECTORY, 0)
    }
    #[allow(unsafe_code)]
    pub(super) fn mkdir_beneath(root: &Path, path: &Path, recursive: bool) -> io::Result<()> {
        let segs = normal_segments(root, path)?;
        if segs.is_empty() {
            return match open_root_nofollow(root) {
                Ok(_) if recursive => Ok(()),
                Ok(_) => Err(io::Error::from_raw_os_error(libc::EEXIST)),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    create_missing_root(root, recursive).map(|_| ())
                }
                Err(e) => Err(e),
            };
        }
        if !recursive {
            let (pfd, leaf) = resolve_parent_and_leaf(root, path)?;
            return check_rc(unsafe { libc::mkdirat(pfd.as_raw_fd(), leaf.as_ptr(), 0o777) });
        }
        let mut cur = match open_root_nofollow(root) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => create_missing_root(root, true)?,
            Err(e) => return Err(e),
        };
        for seg in segs {
            let cs = cstr(seg)?;
            let rc = unsafe { libc::mkdirat(cur.as_raw_fd(), cs.as_ptr(), 0o777) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(err);
                }
            }
            cur = open_beneath_fd(&cur, Path::new(seg), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        }
        Ok(())
    }
    #[allow(unsafe_code)]
    fn read_dir_fd(dir_fd: &OwnedFd) -> io::Result<Vec<(CString, OsString, EntryType)>> {
        let dup = dup_cloexec(dir_fd)?;
        let guard = DirGuard::from_fd(dup)?;
        let mut out = Vec::new();
        loop {
            clear_errno();
            let ent = unsafe { libc::readdir(guard.0) };
            if ent.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().is_some_and(|e| e != 0) {
                    return Err(err);
                }
                break;
            }
            let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = cname.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let et = match unsafe { (*ent).d_type } {
                libc::DT_REG => EntryType::File,
                libc::DT_DIR => EntryType::Directory,
                libc::DT_LNK => EntryType::Symlink,
                libc::DT_UNKNOWN => {
                    let st = fstatat_nofollow(dir_fd.as_raw_fd(), cname)?;
                    match st.st_mode & libc::S_IFMT {
                        libc::S_IFREG => EntryType::File,
                        libc::S_IFDIR => EntryType::Directory,
                        libc::S_IFLNK => EntryType::Symlink,
                        _ => EntryType::Other,
                    }
                }
                _ => EntryType::Other,
            };
            out.push((
                cname.to_owned(),
                OsStr::from_bytes(bytes).to_os_string(),
                et,
            ));
        }
        Ok(out)
    }
    #[allow(unsafe_code)]
    fn remove_dir_contents_fd(dir_fd: &OwnedFd) -> io::Result<()> {
        let entries = read_dir_fd(dir_fd)?;
        for (cname, os_name, et) in entries {
            if et == EntryType::Directory {
                let child = open_beneath_fd(
                    dir_fd,
                    Path::new(&os_name),
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                )?;
                remove_dir_contents_fd(&child)?;
                drop(child);
                check_rc(unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR)
                })?;
            } else {
                check_rc(unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) })?;
            }
        }
        Ok(())
    }
    #[allow(unsafe_code)]
    pub(super) fn remove_beneath(
        root: &Path,
        path: &Path,
        recursive: bool,
        trailing_dir: bool,
    ) -> io::Result<()> {
        let (pfd, leaf) = resolve_parent_and_leaf(root, path)?;
        let st = fstatat_nofollow(pfd.as_raw_fd(), &leaf)?;
        let ftype = st.st_mode & libc::S_IFMT;
        if trailing_dir {
            if ftype == libc::S_IFLNK {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            if ftype != libc::S_IFDIR {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
        }
        if ftype != libc::S_IFDIR {
            return check_rc(unsafe { libc::unlinkat(pfd.as_raw_fd(), leaf.as_ptr(), 0) });
        }
        if recursive {
            let leaf_os = OsStr::from_bytes(leaf.as_bytes());
            let dir_fd = open_beneath_fd(
                &pfd,
                Path::new(leaf_os),
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            remove_dir_contents_fd(&dir_fd)?;
        }
        check_rc(unsafe { libc::unlinkat(pfd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) })
    }
    #[allow(unsafe_code)]
    pub(super) fn rename_beneath(
        src_root: &Path,
        src: &Path,
        dst_root: &Path,
        dst: &Path,
        require_dir: bool,
    ) -> Result<(), (io::Error, bool, bool)> {
        let (spfd, sleaf) = resolve_parent_and_leaf(src_root, src).map_err(|e| (e, true, false))?;
        let (dpfd, dleaf) = resolve_parent_and_leaf(dst_root, dst).map_err(|e| (e, true, true))?;
        if require_dir {
            let st = fstatat_nofollow(spfd.as_raw_fd(), &sleaf).map_err(|e| (e, true, false))?;
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err((io::Error::from_raw_os_error(libc::ELOOP), true, false));
            }
            if ftype != libc::S_IFDIR {
                return Err((io::Error::from_raw_os_error(libc::ENOTDIR), true, false));
            }
        }
        check_rc(unsafe {
            libc::renameat(
                spfd.as_raw_fd(),
                sleaf.as_ptr(),
                dpfd.as_raw_fd(),
                dleaf.as_ptr(),
            )
        })
        .map_err(|e| (e, false, false))
    }
    pub(super) fn readdir_beneath(
        root: &Path,
        path: &Path,
    ) -> io::Result<Vec<(OsString, EntryType)>> {
        let segs = normal_segments(root, path)?;
        let rfd = open_root(root)?;
        let dir_fd = if segs.is_empty() {
            rfd
        } else {
            let mut rel = PathBuf::new();
            for s in segs {
                rel.push(s);
            }
            open_beneath_fd(&rfd, &rel, libc::O_RDONLY | libc::O_DIRECTORY, 0)?
        };
        let entries = read_dir_fd(&dir_fd)?;
        Ok(entries
            .into_iter()
            .map(|(_, name, et)| (name, et))
            .collect())
    }
    #[cfg(feature = "conformance")]
    pub fn open_beneath_via_openat_for_test(
        root: &Path,
        rel: &Path,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<std::fs::File> {
        open_beneath_via_openat_fd(&open_root(root)?, rel, flags, mode).map(std::fs::File::from)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
    use super::imp::{Op, classify_io, io_err};
    use crate::{
        CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult,
        WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file,
    };
    use cordis_core::lock::lock;
    use notify::{
        Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    };
    use std::{
        collections::{HashMap, HashSet},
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

    #[derive(Default)]
    struct SymlinkAliases {
        by_target: HashMap<PathBuf, Vec<PathBuf>>,
        by_link: HashMap<PathBuf, PathBuf>,
        watched_targets: HashSet<PathBuf>,
    }

    impl SymlinkAliases {
        fn is_empty(&self) -> bool {
            self.by_target.is_empty()
        }

        fn contains_link(&self, link: &Path) -> bool {
            self.by_link.contains_key(link)
        }

        fn register(
            &mut self,
            root: &Path,
            link: PathBuf,
            target: PathBuf,
            nw: Option<&mut RecommendedWatcher>,
        ) {
            if link.starts_with(&target) {
                return;
            }
            if self.by_link.get(&link).is_some_and(|old| old == &target) {
                return;
            }
            let mut nw = nw;
            if self.by_link.contains_key(&link) {
                self.remove_link(root, &link, nw.as_deref_mut());
            }
            self.by_link.insert(link.clone(), target.clone());
            let links = self.by_target.entry(target.clone()).or_default();
            if !links.iter().any(|existing| existing == &link) {
                links.push(link);
            }
            if !target.starts_with(root)
                && !self.watched_targets.contains(&target)
                && let Some(nw) = nw
                && nw.watch(&target, RecursiveMode::Recursive).is_ok()
            {
                self.watched_targets.insert(target);
            }
        }

        fn remove_link(&mut self, root: &Path, link: &Path, nw: Option<&mut RecommendedWatcher>) {
            let Some(old_target) = self.by_link.remove(link) else {
                return;
            };
            let mut target_empty = false;
            if let Some(links) = self.by_target.get_mut(&old_target) {
                links.retain(|existing| existing != link);
                if links.is_empty() {
                    self.by_target.remove(&old_target);
                    target_empty = true;
                }
            }
            if target_empty
                && !old_target.starts_with(root)
                && self.watched_targets.remove(&old_target)
                && let Some(nw) = nw
            {
                let _ = nw.unwatch(&old_target);
            }
        }

        fn remove_prefix(
            &mut self,
            root: &Path,
            dir: &Path,
            mut nw: Option<&mut RecommendedWatcher>,
        ) {
            if self.by_link.is_empty() {
                return;
            }
            let to_remove: Vec<PathBuf> = self
                .by_link
                .keys()
                .filter(|link| link.starts_with(dir))
                .cloned()
                .collect();
            for link in to_remove {
                self.remove_link(root, &link, nw.as_deref_mut());
            }
        }

        fn scan_root(
            &mut self,
            root: &Path,
            pol: Option<&FsPolicy>,
            mut nw: Option<&mut RecommendedWatcher>,
        ) {
            let mut visited = HashSet::new();
            let mut stack = Vec::new();
            if visited.insert(root.to_path_buf()) {
                stack.push(root.to_path_buf());
            }
            while let Some(dir) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let path = entry.path();
                    if ft.is_dir() {
                        let Ok(canon) = std::fs::canonicalize(&path) else {
                            continue;
                        };
                        if !permits_dir(pol, &canon) {
                            continue;
                        }
                        if visited.insert(canon.clone()) {
                            stack.push(canon);
                        }
                    } else if ft.is_symlink() {
                        let Ok(canon) = std::fs::canonicalize(&path) else {
                            continue;
                        };
                        if !std::fs::metadata(&canon).is_ok_and(|m| m.is_dir()) {
                            continue;
                        }
                        if !permits_dir(pol, &canon) {
                            continue;
                        }
                        self.register(root, path, canon, nw.as_deref_mut());
                    }
                }
            }
        }

        fn fanout(&self, cp: &Path, original: &Path, out: &mut Vec<PathBuf>) {
            if self.by_target.is_empty() {
                return;
            }
            let Some(parent) = cp.parent() else {
                return;
            };
            for anc in parent.ancestors() {
                let Some(links) = self.by_target.get(anc) else {
                    continue;
                };
                let Ok(rel) = cp.strip_prefix(anc) else {
                    continue;
                };
                for link in links {
                    let logical = link.join(rel);
                    if logical != original && !out.iter().any(|p| p == &logical) {
                        out.push(logical);
                    }
                }
            }
        }
    }

    fn permits_dir(pol: Option<&FsPolicy>, canonical_dir: &Path) -> bool {
        pol.is_none_or(|p| {
            Url::from_directory_path(canonical_dir)
                .is_ok_and(|u| p.permits(&u, FsPermissionSet::WATCH))
        })
    }

    fn canonicalize_event_path(p: &Path) -> PathBuf {
        std::fs::canonicalize(p).unwrap_or_else(|_| {
            p.parent()
                .and_then(|par| std::fs::canonicalize(par).ok())
                .zip(p.file_name())
                .map_or_else(|| p.to_path_buf(), |(par, name)| par.join(name))
        })
    }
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
            Config::default().with_follow_symlinks(false),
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
        let mut aliases = SymlinkAliases::default();
        if !is_file {
            aliases.scan_root(&root, watcher.policy().map(Arc::as_ref), Some(&mut nw));
        }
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
                let mut candidates = Vec::new();
                let mut handle_ev = |res: notify::Result<Event>,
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
                        let is_symlink = m.as_ref().is_some_and(|m| m.file_type().is_symlink());
                        let is_dir = m.as_ref().is_some_and(|m| {
                            m.is_dir()
                                || (is_symlink && std::fs::metadata(&p).is_ok_and(|t| t.is_dir()))
                        });
                        let is_remove_folder = matches!(base_k, WatchEventKind::Remove)
                            && matches!(
                                ev.kind,
                                EventKind::Remove(notify::event::RemoveKind::Folder)
                            );
                        let cp =
                            if pol.is_some() || (!is_file && (is_symlink || !aliases.is_empty())) {
                                Some(canonicalize_event_path(&p))
                            } else {
                                None
                            };
                        if let Some(pol) = pol {
                            let cp_ref = cp.as_deref().unwrap_or(&p);
                            let u = if is_dir || is_remove_folder {
                                Url::from_directory_path(cp_ref)
                            } else {
                                Url::from_file_path(cp_ref)
                            };
                            if !u.is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH)) {
                                if !is_file && aliases.contains_link(&p) {
                                    let mut guard = lock(&nw_w);
                                    aliases.remove_link(&root, &p, guard.as_mut());
                                }
                                continue;
                            }
                        }
                        if !is_file {
                            if matches!(base_k, WatchEventKind::Remove) {
                                if is_remove_folder {
                                    if !aliases.is_empty() {
                                        let mut guard = lock(&nw_w);
                                        aliases.remove_prefix(&root, &p, guard.as_mut());
                                    }
                                } else if aliases.contains_link(&p) {
                                    let mut guard = lock(&nw_w);
                                    aliases.remove_link(&root, &p, guard.as_mut());
                                }
                            } else if is_symlink && is_dir {
                                let target =
                                    cp.clone().unwrap_or_else(|| canonicalize_event_path(&p));
                                let needs_nw =
                                    !target.starts_with(&root) || aliases.contains_link(&p);
                                if needs_nw {
                                    let mut guard = lock(&nw_w);
                                    aliases.register(&root, p.clone(), target, guard.as_mut());
                                } else {
                                    aliases.register(&root, p.clone(), target, None);
                                }
                            } else if aliases.contains_link(&p) {
                                let mut guard = lock(&nw_w);
                                aliases.remove_link(&root, &p, guard.as_mut());
                            }
                        }
                        let k = match base_k {
                            WatchEventKind::Create if is_dir => WatchEventKind::CreateDir,
                            WatchEventKind::Remove if is_remove_folder => WatchEventKind::RemoveDir,
                            WatchEventKind::Modify | WatchEventKind::Any if is_dir => continue,
                            k => k,
                        };
                        candidates.clear();
                        if is_file || p.starts_with(&root) {
                            candidates.push(p.clone());
                        }
                        if !is_file && !aliases.is_empty() {
                            let cp_ref = cp.as_deref().unwrap_or(&p);
                            aliases.fanout(cp_ref, &p, &mut candidates);
                        }
                        for cand in candidates.drain(..) {
                            if !is_file && let Some(ref f) = filter {
                                let rel = cand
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
                            if debounce.is_zero()
                                || (pending.len() >= 16_384 && !pending.contains_key(&cand))
                            {
                                emit_one(&w, &cand, k);
                            } else {
                                let due = now + debounce;
                                *seq = seq.wrapping_add(1);
                                let s = *seq;
                                pending
                                    .entry(cand)
                                    .and_modify(|(pk, t, ps)| {
                                        *pk = merge_event_kind(*pk, k);
                                        *t = due;
                                        *ps = s;
                                    })
                                    .or_insert((k, due, s));
                                *next_due = Some(next_due.map_or(due, |d| d.min(due)));
                            }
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
                *lock(&nw_w) = None;
            })
            .map_err(map_io)?;
        watcher.emit_ready();
        Ok(Box::new(move || {
            stop.store(true, Ordering::Release);
            let _ = tx.try_send(Msg::Stop);
            *lock(&nw_slot) = None;
        }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use imp::LocalFs;
#[cfg(feature = "conformance")]
#[doc(hidden)]
pub mod __test_support {
    #[cfg(all(not(target_arch = "wasm32"), unix))]
    pub use super::sys::open_beneath_via_openat_for_test;
}
