//! Pure-Rust local filesystem provider for Cordis.

macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

#[cfg(target_arch = "wasm32")]
items! {
    #[derive(Debug, Default, Clone)] pub struct LocalFs;
    impl LocalFs { pub fn new() -> Self { Self } }
    impl crate::FsProvider for LocalFs {
        fn capabilities(&self) -> crate::Capabilities { Default::default() }
        fn supported_ops(&self) -> crate::SupportedOps { Default::default() }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use std::ffi::{OsStr, OsString};
    use std::fs::{FileType, Metadata};
    use std::io::{self, SeekFrom};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use futures_util::{StreamExt, stream};
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    use url::Url;

    use super::watcher::watch_path;
    use crate::fs::current_local_confinement;
    use crate::{
        AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
        DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability,
        ReadOptions, ReadResult, ReadlinkResult, RealpathResult, ResolveAndStatResult, Stats,
        SupportedOps, TransferOptions, WatchDisposer, Watcher, WriteResult,
    };

    #[cfg(unix)]
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };

    const CHUNK: usize = 256 * 1024;
    const MAX_LINKS: usize = 40;

    items! {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(super) enum Op { Read, Mut, DirMut, Readlink, Other }
        pub(super) fn io_err(err: io::Error, url: &Url, op: Op) -> FsError {
            let (code, msg) = (classify_io(&err, op), err.to_string());
            FsError::new(code, Some(url.clone()), msg).with_cause(err)
        }
        fn ferr(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError { FsError::new(code, Some(url.clone()), msg) }
        fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
            if url.scheme() != "file" { return Err(ferr(FsErrorCode::InvalidPath, url, "expected file URL")); }
            let p = url.to_file_path().map_err(|()| ferr(FsErrorCode::InvalidPath, url, "invalid file URL"))?;
            let raw = p.as_os_str().to_string_lossy();
            let trail = (raw.ends_with('/') || (cfg!(windows) && raw.ends_with('\\'))) && p.parent().is_some();
            Ok((p, trail))
        }
        fn to_entry(p: &Path) -> PathBuf {
            let s = p.as_os_str().to_string_lossy();
            let t = if cfg!(windows) { s.trim_end_matches(['/', '\\']) } else { s.trim_end_matches('/') };
            if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) { p.to_path_buf() } else { PathBuf::from(t) }
        }
        fn assert_file(trail: bool, url: &Url) -> FsResult<()> { if trail { Err(ferr(FsErrorCode::IsADirectory, url, "is a directory")) } else { Ok(()) } }
        async fn check_trail_dir(e: &Path, trail: bool, url: &Url, op: Op) -> FsResult<Option<Metadata>> {
            if !trail { return Ok(None); }
            let m = tokio::fs::metadata(e).await.map_err(|err| io_err(err, url, op))?;
            if !m.is_dir() { return Err(ferr(FsErrorCode::NotADirectory, url, "expected dir")); }
            Ok(Some(m))
        }
        fn decode_os(s: &OsStr, url: &Url) -> FsResult<String> { s.to_str().map(str::to_owned).ok_or_else(|| ferr(FsErrorCode::InvalidPath, url, "non-UTF-8 path")) }
        fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
            let mut u = (if dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }).map_err(|()| ferr(FsErrorCode::InvalidPath, orig, "invalid path"))?;
            if dir && !u.path().ends_with('/') { let np = format!("{}/", u.path()); u.set_path(&np); }
            Ok(u)
        }
        fn entry_type(ft: FileType) -> EntryType {
            if ft.is_file() { EntryType::File } else if ft.is_dir() { EntryType::Directory } else if ft.is_symlink() { EntryType::Symlink } else { EntryType::Other }
        }
        fn mismatch(url: &Url, exp: &str, found: &str) -> FsError { ferr(FsErrorCode::VersionMismatch, url, format!("version mismatch: expected {exp:?}, found {found}")) }
        async fn spawn_fs<T: Send + 'static>(url: &Url, f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
            tokio::task::spawn_blocking(f).await.map_err(|e| ferr(FsErrorCode::Unknown, url, format!("task failed: {e}")))?
        }
        fn link_target(file: &Path, target: &str) -> PathBuf {
            let t = Path::new(target);
            if t.is_absolute() { t.to_path_buf() } else { file.parent().map_or_else(|| t.to_path_buf(), |p| p.join(t)) }
        }
        #[derive(Default, Clone, Copy)]
        struct OpenSpec { read: bool, write: bool, append: bool, create: bool, create_new: bool, truncate: bool, mode: Option<u32>, allow_dir: bool }
        #[derive(Debug, Default, Clone)] pub struct LocalFs;
        impl LocalFs { pub fn new() -> Self { Self } }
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
                    libc::EINVAL if op == Op::Readlink => C::NotALink,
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
                    32 | 33 => return C::Busy, 17 => return C::CrossesDevices,
                    145 => return C::DirectoryNotEmpty, 1921 | 206 => return C::InvalidPath,
                    _ => {}
                }
            }
            match err.kind() {
                K::NotFound => C::NotFound, K::AlreadyExists if op == Op::DirMut => C::DirectoryNotEmpty,
                K::AlreadyExists => C::AlreadyExists, K::NotADirectory => C::NotADirectory,
                K::IsADirectory => C::IsADirectory, K::DirectoryNotEmpty => C::DirectoryNotEmpty,
                K::PermissionDenied if cfg!(windows) && matches!(op, Op::Mut | Op::DirMut) => C::Busy,
                K::PermissionDenied => C::PermissionDenied, K::ResourceBusy => C::Busy,
                K::CrossesDevices => C::CrossesDevices, K::Unsupported => C::NotSupported,
                K::InvalidInput if op == Op::Readlink => C::NotALink, _ => C::Unknown,
            }
        }
        fn to_version(m: &Metadata) -> String {
            let mt = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            #[cfg(unix)] return format!("{:x}:{:x}:{:x}:{:x}", m.dev(), m.ino(), m.len(), mt);
            #[cfg(not(unix))] return format!("{:x}:{:x}", m.len(), mt);
        }
        fn to_stats(m: &Metadata) -> Stats {
            let et = entry_type(m.file_type());
            let mtime_ms = m.modified().ok().map_or(0, |t| match t.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_millis() as i64, Err(e) => -(e.duration().as_millis() as i64),
            });
            #[cfg(unix)] let (mode, dev, ino) = (Some(m.mode() & 0o7777), Some(m.dev()), Some(m.ino()));
            #[cfg(not(unix))] let (mode, dev, ino) = (Some(if m.permissions().readonly() { 0o444 } else { 0o666 }), None, None);
            Stats { entry_type: et, size: if et == EntryType::File { m.len() } else { 0 }, mtime_ms, mode, version: (et == EntryType::File).then(|| to_version(m)), dev, ino }
        }
        fn map_open_err(err: io::Error, url: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
            #[cfg(unix)]
            if let Some(e) = err.raw_os_error() {
                if conf && (e == libc::EXDEV || e == libc::ELOOP) { return ferr(FsErrorCode::InterceptDenied, url, "confinement blocked").with_cause(err); }
                if let Some(exp) = im {
                    let f = match e { libc::ENOENT => Some("no entry"), libc::ENXIO => Some("other type"), libc::EISDIR => Some("a directory"), _ => None };
                    if let Some(f) = f { return mismatch(url, exp, f).with_cause(err); }
                }
                if e == libc::ENXIO { return ferr(FsErrorCode::NotSupported, url, "non-regular file").with_cause(err); }
            }
            if let Some(exp) = im {
                match err.kind() {
                    io::ErrorKind::NotFound => return mismatch(url, exp, "no entry").with_cause(err),
                    io::ErrorKind::IsADirectory => return mismatch(url, exp, "a directory").with_cause(err),
                    _ => {}
                }
            }
            let _ = conf;
            io_err(err, url, op)
        }
        fn open_local(path: &Path, root: Option<&Path>, url: &Url, op: Op, s: OpenSpec, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
            #[cfg(unix)]
            let file = if let Some(rp) = root {
                use super::sys::{open_beneath, open_root};
                let me = |e| map_open_err(e, url, op, im, true);
                let rel = path.strip_prefix(rp).map_err(|_| ferr(FsErrorCode::InterceptDenied, url, "escapes confinement"))?;
                let mut fl = match (s.read, s.write || s.append) { (true, true) => libc::O_RDWR, (false, true) => libc::O_WRONLY, _ => libc::O_RDONLY };
                if s.append { fl |= libc::O_APPEND; }
                if s.create_new { fl |= libc::O_CREAT | libc::O_EXCL; } else if s.create { fl |= libc::O_CREAT; }
                if s.truncate { fl |= libc::O_TRUNC; }
                fl |= libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let (rfd, orel) = match open_root(rp) {
                    Ok(fd) => (fd, rel),
                    Err(e) if rel.as_os_str().is_empty() && matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ENOENT))
                        && (e.raw_os_error() == Some(libc::ENOTDIR) || s.create || s.create_new)
                        && rp.parent().is_some() && rp.file_name().is_some() => (open_root(rp.parent().unwrap()).map_err(me)?, Path::new(rp.file_name().unwrap())),
                    Err(e) => return Err(me(e)),
                };
                open_beneath(&rfd, orel, fl, s.mode.unwrap_or(0o666) & 0o7777).map_err(me)?
            } else {
                let mut o = std::fs::OpenOptions::new();
                o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
                if let Some(m) = s.mode { o.mode(m & 0o7777); }
                o.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
                o.open(path).map_err(|e| map_open_err(e, url, op, im, false))?
            };
            #[cfg(not(unix))]
            let file = {
                let _ = root;
                std::fs::OpenOptions::new().read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate)
                    .open(path).map_err(|e| map_open_err(e, url, op, im, false))?
            };
            let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
            if let Some(exp) = im {
                if !meta.is_file() { return Err(mismatch(url, exp, if meta.is_dir() { "a directory" } else { "other type" })); }
                let ver = to_version(&meta);
                if ver != exp { return Err(mismatch(url, exp, &format!("version {ver:?}"))); }
            } else if meta.is_dir() && !s.allow_dir { return Err(ferr(FsErrorCode::IsADirectory, url, "is a directory")); }
            else if !meta.is_file() && !(s.allow_dir && meta.is_dir()) { return Err(ferr(FsErrorCode::NotSupported, url, "non-regular file")); }
            Ok((file, meta))
        }
        fn resolve_realpath_sync(path: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<Url> {
            let me = |e| io_err(e, url, Op::Other);
            if let Ok(c) = std::fs::canonicalize(path) {
                if trailing && !std::fs::metadata(&c).map_err(me)?.is_dir() { return Err(ferr(FsErrorCode::NotADirectory, url, "expected dir")); }
                return path_to_url(&c, false, url);
            }
            let (mut entry, mut dir, mut suffix, mut links) = (to_entry(path), trailing, Vec::<OsString>::new(), 0usize);
            loop {
                match std::fs::symlink_metadata(&entry) {
                    Ok(m) if m.file_type().is_symlink() => {
                        if links >= MAX_LINKS { return Err(ferr(FsErrorCode::InvalidPath, url, "too many symlinks")); }
                        links += 1;
                        let t = decode_os(std::fs::read_link(&entry).map_err(me)?.as_os_str(), url)?;
                        if suffix.is_empty() && (t.ends_with('/') || (cfg!(windows) && t.ends_with('\\'))) { dir = true; }
                        let mut next = to_entry(&link_target(&entry, &t));
                        suffix.drain(..).rev().for_each(|s| next.push(s));
                        entry = next;
                    }
                    Ok(m) => {
                        if suffix.is_empty() && dir && !m.is_dir() { return Err(ferr(FsErrorCode::NotADirectory, url, "expected dir")); }
                        let mut c = std::fs::canonicalize(&entry).map_err(me)?;
                        for seg in suffix.iter().rev() { c.push(decode_os(seg, url)?); }
                        return path_to_url(&c, !suffix.is_empty() && dir, url);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if !deep_missing && !suffix.is_empty() { return Err(me(e)); }
                        let leaf = entry.file_name().ok_or_else(|| ferr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string();
                        let par = entry.parent().ok_or_else(|| ferr(FsErrorCode::NotFound, url, "no parent"))?.to_path_buf();
                        suffix.push(leaf);
                        entry = par;
                    }
                    Err(e) => return Err(me(e)),
                }
            }
        }
    }

    macro_rules! local_ops {
        ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty { $($body:tt)* })*) => {
            $(fn $name(&self $(, $arg: $ty)*) -> BoxFuture<'_, FsResult<$ret>> { Box::pin(async move { $($body)* }) })*
        };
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

        local_ops! {
            fn read(&self, url: Url, opts: ReadOptions) -> ReadResult {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let (start, end, root, u, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), current_local_confinement().primary, url.clone(), opts.if_match);
                let (sf, meta) = spawn_fs(&url, move || open_local(&p, root.as_deref(), &u, Op::Read, OpenSpec { read: true, ..Default::default() }, im.as_deref())).await?;
                let (ver, rem) = (Some(to_version(&meta)), end.map(|e| e.saturating_sub(start)));
                if start >= meta.len() || rem == Some(0) { return Ok(ReadResult { stream: crate::empty_stream(), version: ver }); }
                let mut f = tokio::fs::File::from_std(sf);
                if start > 0 { f.seek(SeekFrom::Start(start)).await.map_err(|e| io_err(e, &url, Op::Read))?; }
                let st = stream::unfold((f, rem, url, false), |(mut f, mut rem, u, done)| async move {
                    if done || rem == Some(0) { return None; }
                    let mut buf = vec![0u8; rem.map_or(CHUNK, |r| r.min(CHUNK as u64) as usize)];
                    match f.read(&mut buf).await {
                        Ok(0) => None,
                        Ok(n) => { buf.truncate(n); if let Some(ref mut r) = rem { *r = r.saturating_sub(n as u64); } Some((Ok(buf), (f, rem, u, false))) }
                        Err(e) => Some((Err(io_err(e, &u, Op::Read)), (f, rem, u, true))),
                    }
                });
                Ok(ReadResult { stream: Box::pin(st), version: ver })
            }
            fn write(&self, url: Url, body: ByteStream, opts: TransferOptions) -> WriteResult {
                let mut body = body;
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let (root, op_p, op_u, im) = (current_local_confinement().primary, p.clone(), url.clone(), opts.if_match.clone());
                let spec = OpenSpec {
                    write: !opts.append, append: opts.append, create: im.is_none() && !opts.exclusive,
                    create_new: im.is_none() && opts.exclusive, truncate: im.is_none() && !opts.append && !opts.exclusive,
                    mode: im.is_none().then_some(opts.mode).flatten(), ..Default::default()
                };
                let sf = spawn_fs(&url, move || open_local(&op_p, root.as_deref(), &op_u, Op::Mut, spec, im.as_deref()).map(|(f, _)| f)).await?;
                let mut f = tokio::fs::File::from_std(sf);
                let created: Option<(u64, u64)> = if opts.exclusive {
                    #[cfg(unix)] { f.metadata().await.ok().map(|m| (m.dev(), m.ino())) }
                    #[cfg(not(unix))] { Some((0, 0)) }
                } else { None };
                let me = |e| io_err(e, &url, Op::Mut);
                let res: FsResult<()> = async {
                    #[cfg(unix)] if let Some(m) = opts.mode { f.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).await.map_err(me)?; }
                    if opts.if_match.is_some() && !opts.append { f.set_len(0).await.map_err(me)?; }
                    while let Some(c) = body.next().await { f.write_all(&c?).await.map_err(me)?; }
                    f.flush().await.map_err(me)
                }.await;
                drop(f);
                if let Err(err) = res {
                    if let Some((dev, ino)) = created {
                        #[cfg(unix)] if tokio::fs::symlink_metadata(&p).await.is_ok_and(|m| m.dev() == dev && m.ino() == ino) { let _ = tokio::fs::remove_file(&p).await; }
                        #[cfg(not(unix))] { let _ = (dev, ino); let _ = tokio::fs::remove_file(&p).await; }
                    }
                    return Err(err);
                }
                Ok(WriteResult::default())
            }
            fn access(&self, url: Url, mode: AccessMode) -> () {
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                check_trail_dir(&e, t, &url, Op::Other).await?;
                #[cfg(unix)] {
                    let c = std::ffi::CString::new(e.as_os_str().as_bytes()).map_err(|_| ferr(FsErrorCode::InvalidPath, &url, "NUL"))?;
                    let u = url.clone();
                    spawn_fs(&url, move || super::sys::check_access(&c, mode).map_err(|e| io_err(e, &u, Op::Other))).await
                }
                #[cfg(not(unix))] {
                    let m = tokio::fs::metadata(&e).await.map_err(|e| io_err(e, &url, Op::Other))?;
                    if matches!(mode, AccessMode::Write) && m.permissions().readonly() { return Err(ferr(FsErrorCode::PermissionDenied, &url, "denied")); }
                    Ok(())
                }
            }
            fn set_permissions(&self, url: Url, mode: u32) -> () {
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                check_trail_dir(&e, t, &url, Op::Mut).await?;
                let me = |e| io_err(e, &url, Op::Mut);
                #[cfg(unix)] { tokio::fs::set_permissions(&e, std::fs::Permissions::from_mode(mode & 0o7777)).await.map_err(me) }
                #[cfg(not(unix))] {
                    let mut pm = tokio::fs::metadata(&e).await.map_err(me)?.permissions();
                    pm.set_readonly((mode & 0o222) == 0);
                    tokio::fs::set_permissions(&e, pm).await.map_err(me)
                }
            }
            fn set_times(&self, url: Url, atime_ms: Option<i64>, mtime_ms: Option<i64>) -> () {
                let (p, t) = to_path(&url)?;
                let (e, root, u) = (to_entry(&p), current_local_confinement().primary, url.clone());
                let conv = |ms: i64| (if ms >= 0 { UNIX_EPOCH.checked_add(Duration::from_millis(ms as u64)) } else { UNIX_EPOCH.checked_sub(Duration::from_millis(ms.unsigned_abs())) })
                    .ok_or_else(|| ferr(FsErrorCode::Unknown, &url, "timestamp out of range"));
                let (at, mt) = (atime_ms.map(conv).transpose()?, mtime_ms.map(conv).transpose()?);
                spawn_fs(&url, move || {
                    let (rd, wr) = (OpenSpec { read: true, allow_dir: true, ..Default::default() }, OpenSpec { write: true, allow_dir: true, ..Default::default() });
                    let (a, b) = if cfg!(unix) { (rd, wr) } else { (wr, rd) };
                    let (f, m) = match open_local(&e, root.as_deref(), &u, Op::Mut, a, None) {
                        Ok(pair) => pair,
                        Err(err) if !cfg!(unix) || err.code == FsErrorCode::PermissionDenied => open_local(&e, root.as_deref(), &u, Op::Mut, b, None)?,
                        Err(err) => return Err(err),
                    };
                    if t && !m.is_dir() { return Err(ferr(FsErrorCode::NotADirectory, &u, "expected dir")); }
                    let mut ft = std::fs::FileTimes::new();
                    if let Some(a) = at { ft = ft.set_accessed(a); }
                    if let Some(m) = mt { ft = ft.set_modified(m); }
                    f.set_times(ft).map_err(|e| io_err(e, &u, Op::Mut))
                }).await
            }
            fn set_len(&self, url: Url, size: u64) -> () {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let (root, u) = (current_local_confinement().primary, url.clone());
                spawn_fs(&url, move || open_local(&p, root.as_deref(), &u, Op::Mut, OpenSpec { write: true, ..Default::default() }, None)?.0.set_len(size).map_err(|e| io_err(e, &u, Op::Mut))).await
            }
            fn rename(&self, src: Url, dest: Url) -> () {
                let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
                let (s, d) = (to_entry(&fp), to_entry(&tp));
                check_trail_dir(&s, ft || tt, &src, Op::DirMut).await?;
                tokio::fs::rename(&s, &d).await.map_err(|e| io_err(e, &src, Op::DirMut))
            }
            fn remove(&self, url: Url, recursive: bool) -> () {
                let (p, t) = to_path(&url)?;
                let (e, me) = (to_entry(&p), |err| io_err(err, &url, Op::DirMut));
                let meta = tokio::fs::symlink_metadata(&e).await.map_err(me)?;
                check_trail_dir(&e, t, &url, Op::DirMut).await?;
                (if !meta.is_dir() { tokio::fs::remove_file(&e).await } else if recursive { tokio::fs::remove_dir_all(&e).await } else { tokio::fs::remove_dir(&e).await }).map_err(me)
            }
            fn stat(&self, url: Url, follow: bool) -> Stats {
                let (p, t) = to_path(&url)?;
                let e = to_entry(&p);
                if let Some(m) = check_trail_dir(&e, t, &url, Op::Other).await? { return Ok(to_stats(&m)); }
                let m = if follow { tokio::fs::metadata(&e).await } else { tokio::fs::symlink_metadata(&e).await }.map_err(|e| io_err(e, &url, Op::Other))?;
                Ok(to_stats(&m))
            }
            fn readdir(&self, url: Url) -> DirEntryStream {
                let (p, _) = to_path(&url)?;
                let rd = tokio::fs::read_dir(&p).await.map_err(|e| io_err(e, &url, Op::Other))?;
                let st = stream::unfold((rd, url, false), |(mut rd, u, done)| async move {
                    if done { return None; }
                    match rd.next_entry().await {
                        Ok(None) => None,
                        Ok(Some(ent)) => {
                            let item = async { Ok(DirEntry { name: decode_os(&ent.file_name(), &u)?, entry_type: entry_type(ent.file_type().await.map_err(|e| io_err(e, &u, Op::Other))?) }) }.await;
                            let err = item.is_err();
                            Some((item, (rd, u, err)))
                        }
                        Err(e) => Some((Err(io_err(e, &u, Op::Other)), (rd, u, true))),
                    }
                });
                Ok(Box::pin(st) as DirEntryStream)
            }
            fn mkdir(&self, url: Url, recursive: bool) -> () {
                let (p, _) = to_path(&url)?;
                let e = to_entry(&p);
                (if recursive { tokio::fs::create_dir_all(&e).await } else { tokio::fs::create_dir(&e).await }).map_err(|e| io_err(e, &url, Op::Other))
            }
            fn copy(&self, src: Url, dest: Url, exclusive: bool, _atomic: bool) -> () {
                let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
                assert_file(ft, &src)?; assert_file(tt, &dest)?;
                let (conf, su, du) = (current_local_confinement(), src.clone(), dest.clone());
                spawn_fs(&src, move || {
                    let (mut sf, sm) = open_local(&fp, conf.copy_src.as_deref(), &su, Op::Mut, OpenSpec { read: true, ..Default::default() }, None)?;
                    #[cfg(unix)] let mode = Some(sm.mode() & 0o7777);
                    #[cfg(not(unix))] let mode = None;
                    let (mut df, _) = open_local(&tp, conf.primary.as_deref(), &du, Op::Mut, OpenSpec { write: true, create: !exclusive, create_new: exclusive, truncate: !exclusive, mode, ..Default::default() }, None)?;
                    #[cfg(target_os = "linux")] let cloned = super::sys::try_ficlone(&sf, &df).is_ok();
                    #[cfg(not(target_os = "linux"))] let cloned = false;
                    if !cloned && let Err(e) = io::copy(&mut sf, &mut df) {
                        drop(df); if exclusive { let _ = std::fs::remove_file(&tp); }
                        return Err(io_err(e, &du, Op::Mut));
                    }
                    #[cfg(unix)] if let Some(m) = mode { let _ = df.set_permissions(std::fs::Permissions::from_mode(m)); }
                    Ok(())
                }).await
            }
            fn symlink(&self, target: String, url: Url) -> () {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                let u = url.clone();
                spawn_fs(&url, move || {
                    #[cfg(unix)] { std::os::unix::fs::symlink(&target, &p).map_err(|e| io_err(e, &u, Op::Other)) }
                    #[cfg(windows)] {
                        let is_dir = target.ends_with(['/', '\\']) || std::fs::metadata(link_target(&p, &target)).is_ok_and(|m| m.is_dir());
                        (if is_dir { std::os::windows::fs::symlink_dir(&target, &p) } else { std::os::windows::fs::symlink_file(&target, &p) }).map_err(|e| io_err(e, &u, Op::Other))
                    }
                }).await
            }
            fn readlink(&self, url: Url) -> ReadlinkResult {
                let (p, t) = to_path(&url)?;
                assert_file(t, &url)?;
                Ok(ReadlinkResult { target: decode_os(tokio::fs::read_link(&p).await.map_err(|e| io_err(e, &url, Op::Readlink))?.as_os_str(), &url)? })
            }
            fn realpath(&self, url: Url) -> RealpathResult {
                let (p, t) = to_path(&url)?;
                let u = url.clone();
                Ok(RealpathResult { url: spawn_fs(&url, move || resolve_realpath_sync(&p, t, &u, false)).await? })
            }
            fn resolve_and_stat(&self, url: Url, follow: bool) -> ResolveAndStatResult {
                let (p, t) = to_path(&url)?;
                let u = url.clone();
                spawn_fs(&url, move || {
                    let fl = follow || t;
                    let canonical = if fl { resolve_realpath_sync(&p, t, &u, false)? } else {
                        let e = to_entry(&p);
                        if let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
                            let pu = resolve_realpath_sync(par, false, &u, true)?;
                            let (mut c, _) = to_path(&pu)?;
                            c.push(decode_os(leaf, &u)?);
                            path_to_url(&c, false, &u)?
                        } else { resolve_realpath_sync(&p, false, &u, false)? }
                    };
                    let (cp, _) = to_path(&canonical)?;
                    let meta = if fl { std::fs::metadata(&cp) } else { std::fs::symlink_metadata(&cp) }.map_err(|err| io_err(err, &canonical, Op::Other))?;
                    if t && !meta.is_dir() { return Err(ferr(FsErrorCode::NotADirectory, &canonical, "expected dir")); }
                    Ok(ResolveAndStatResult { url: canonical, stats: to_stats(&meta) })
                }).await
            }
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
    }
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
mod sys {
    use std::ffi::{CStr, CString, OsStr};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::{Component, Path};

    items! {
        fn cstr(s: &OsStr) -> io::Result<CString> { CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL")) }
        fn check_fd(fd: libc::c_int) -> io::Result<RawFd> { if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) } }
        #[cfg(target_os = "linux")] #[allow(unsafe_code)]
        pub(super) fn try_ficlone(src: &std::fs::File, dst: &std::fs::File) -> io::Result<()> {
            if unsafe { libc::ioctl(dst.as_raw_fd(), 0x4004_9409 as _, src.as_raw_fd()) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
        }
        #[allow(unsafe_code)]
        pub(super) fn check_access(c_path: &CStr, mode: crate::AccessMode) -> io::Result<()> {
            let m = match mode { crate::AccessMode::Exists => libc::F_OK, crate::AccessMode::Read => libc::R_OK, crate::AccessMode::Write => libc::W_OK, crate::AccessMode::Execute => libc::X_OK };
            if unsafe { libc::access(c_path.as_ptr(), m) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
        }
        #[allow(unsafe_code)]
        pub(super) fn open_root(root: &Path) -> io::Result<OwnedFd> {
            let c = cstr(root.as_os_str())?;
            let fd = check_fd(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
        #[cfg(target_os = "linux")] #[repr(C)]
        struct OpenHow { flags: u64, mode: u64, resolve: u64 }
        #[allow(unsafe_code)]
        pub(super) fn open_beneath(root_fd: &OwnedFd, rel: &Path, flags: libc::c_int, mode: u32) -> io::Result<std::fs::File> {
            let full = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            #[cfg(target_os = "linux")]
            {
                let c = cstr(if rel.as_os_str().is_empty() { OsStr::new(".") } else { rel.as_os_str() })?;
                let how = OpenHow {
                    flags: u64::from(full as libc::c_uint),
                    mode: if (full & (libc::O_CREAT | libc::O_TMPFILE)) != 0 { u64::from(mode & 0o7777) } else { 0 },
                    resolve: 0x08, // RESOLVE_BENEATH
                };
                let fd = unsafe { libc::syscall(libc::SYS_openat2, root_fd.as_raw_fd(), c.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
                if fd >= 0 { return Ok(unsafe { std::fs::File::from_raw_fd(fd as RawFd) }); }
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOSYS) { return Err(err); }
            }
            let mut segs = Vec::new();
            for c in rel.components() {
                match c { Component::Normal(s) => segs.push(s), Component::CurDir => {}, _ => return Err(io::Error::from_raw_os_error(libc::EXDEV)) }
            }
            let (cm, df) = ((mode & 0o7777) as libc::c_uint, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut cur: Option<OwnedFd> = None;
            let open_last = |pfd: RawFd, name: &CStr| -> io::Result<std::fs::File> {
                let fd = check_fd(unsafe { libc::openat(pfd, name.as_ptr(), full, cm) })?;
                Ok(unsafe { std::fs::File::from_raw_fd(fd) })
            };
            let Some((last, parents)) = segs.split_last() else { return open_last(root_fd.as_raw_fd(), c"."); };
            for seg in parents {
                let cs = cstr(seg)?;
                let pfd = cur.as_ref().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
                let nfd = check_fd(unsafe { libc::openat(pfd, cs.as_ptr(), df) })?;
                cur = Some(unsafe { OwnedFd::from_raw_fd(nfd) });
            }
            open_last(cur.as_ref().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd), &cstr(last)?)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use notify::{
        Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    };
    use url::Url;

    use super::imp::{Op, classify_io, io_err};
    use crate::{
        CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult,
        WatchDisposer, WatchEvent, WatchEventKind, Watcher, is_temporary_file,
    };

    items! {
        pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
            match kind { EventKind::Create(_) => Some(WatchEventKind::Create), EventKind::Modify(_) => Some(WatchEventKind::Modify), EventKind::Remove(_) => Some(WatchEventKind::Remove), EventKind::Any => Some(WatchEventKind::Any), _ => None }
        }
        pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
            use WatchEventKind as K;
            match (prev, next) { (_, K::Remove) => K::Remove, (_, K::RemoveDir) => K::RemoveDir, (_, K::CreateDir) => K::CreateDir, (K::Create, K::Create | K::Modify | K::Any) => K::Create, (K::Any, o) => o, (_, K::Create) => K::Create, (_, K::Modify | K::Any) => K::Modify }
        }
        pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
            match kind { notify::ErrorKind::PathNotFound => FsErrorCode::NotFound, notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy, notify::ErrorKind::Io(e) => classify_io(e, Op::Other), _ => FsErrorCode::Unknown }
        }
        pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
            let (code, msg) = (classify_notify_error(&err.kind), err.to_string());
            FsError::new(code, Some(url.clone()), msg).with_cause(err)
        }
        fn emit_one(w: &Watcher, p: &Path, kind: WatchEventKind) {
            let u = if kind.is_dir() { Url::from_directory_path(p).or_else(|_| Url::from_file_path(p)) } else { Url::from_file_path(p) };
            if let Ok(url) = u { w.emit_event(WatchEvent { url, kind }); }
        }
        enum Msg { Ev(notify::Result<Event>), Stop }
        pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
            let map_io = |e| io_err(e, watcher.url(), Op::Other);
            let map_n = |e| notify_error_to_fs_error(e, watcher.url());
            let meta = std::fs::metadata(&filename).map_err(map_io)?;
            let is_file = meta.is_file();
            if !is_file && !meta.is_dir() { return Err(FsError::not_supported(Some(watcher.url().clone()), "cannot watch non-regular path")); }
            let filter = watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?;
            let debounce = Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50));
            let (root, target_file) = if is_file {
                let par = filename.parent().ok_or_else(|| FsError::invalid_path(Some(watcher.url().clone()), "no parent"))?;
                (std::fs::canonicalize(par).map_err(map_io)?, filename.file_name().map(OsStr::to_os_string))
            } else { (std::fs::canonicalize(&filename).map_err(map_io)?, None) };
            let (tx, rx) = mpsc::sync_channel::<Msg>(4096);
            let (overflow, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
            let (ctx, cov, cst) = (tx.clone(), Arc::clone(&overflow), Arc::clone(&stop));
            let mut nw = RecommendedWatcher::new(move |res| {
                if !cst.load(Ordering::Acquire) && matches!(ctx.try_send(Msg::Ev(res)), Err(TrySendError::Full(_))) { cov.store(true, Ordering::Release); }
            }, Config::default()).map_err(map_n)?;
            nw.watch(&root, if is_file { RecursiveMode::NonRecursive } else { RecursiveMode::Recursive }).map_err(map_n)?;
            let nw_slot = Arc::new(Mutex::new(Some(nw)));
            let (nw_w, weak, st_w) = (Arc::clone(&nw_slot), Arc::downgrade(&watcher), Arc::clone(&stop));
            std::thread::Builder::new().name("cordis-fs-watcher".into()).spawn(move || {
                let mut pending: HashMap<PathBuf, (WatchEventKind, Instant)> = HashMap::new();
                while !st_w.load(Ordering::Acquire) {
                    if overflow.swap(false, Ordering::AcqRel) && let Some(w) = weak.upgrade() {
                        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
                    }
                    let timeout = pending.values().map(|(_, t)| *t).min()
                        .map_or(Duration::from_millis(50), |t| t.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
                    match rx.recv_timeout(timeout) {
                        Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(Msg::Ev(Err(e))) => if let Some(w) = weak.upgrade() { w.emit_error(notify_error_to_fs_error(e, w.url())); },
                        Ok(Msg::Ev(Ok(ev))) => {
                            let Some(base_k) = map_event_kind(&ev.kind) else { continue; };
                            let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else { break; };
                            let pol: Option<&FsPolicy> = w.policy().map(Arc::as_ref);
                            for p in ev.paths {
                                if is_file { if target_file.as_deref() != p.file_name() { continue; } }
                                else if p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file) { continue; }
                                let m = std::fs::symlink_metadata(&p).ok();
                                if m.as_ref().is_some_and(|m| !m.is_file() && !m.is_dir() && !m.file_type().is_symlink()) { continue; }
                                let is_dir = m.as_ref().is_some_and(|m| m.is_dir() || (m.file_type().is_symlink() && std::fs::metadata(&p).is_ok_and(|t| t.is_dir())));
                                let k = match base_k {
                                    WatchEventKind::Create if is_dir => WatchEventKind::CreateDir,
                                    WatchEventKind::Remove if matches!(ev.kind, EventKind::Remove(notify::event::RemoveKind::Folder)) => WatchEventKind::RemoveDir,
                                    WatchEventKind::Modify | WatchEventKind::Any if is_dir => continue,
                                    k => k,
                                };
                                if !is_file && let Some(ref f) = filter {
                                    let rel = p.strip_prefix(&root).ok()
                                        .and_then(|r| r.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>())
                                        .filter(|v| !v.is_empty()).map(|v| v.join("/"));
                                    if !rel.is_some_and(|r| f.matches(&r, is_dir || k.is_dir())) { continue; }
                                }
                                let cp = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                                if !pol.is_none_or(|pol| (if is_dir || k.is_dir() { Url::from_directory_path(&cp) } else { Url::from_file_path(&cp) }).is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH))) {
                                    continue;
                                }
                                if debounce.is_zero() || (pending.len() >= 16_384 && !pending.contains_key(&p)) { emit_one(&w, &p, k); }
                                else {
                                    let due = Instant::now() + debounce;
                                    pending.entry(p).and_modify(|(pk, t)| { *pk = merge_event_kind(*pk, k); *t = due; }).or_insert((k, due));
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    if !pending.is_empty() && let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) {
                        let now = Instant::now();
                        let ready: Vec<_> = pending.iter().filter(|(_, (_, t))| *t <= now).map(|(p, _)| p.clone()).collect();
                        for p in ready { if let Some((k, _)) = pending.remove(&p) { emit_one(&w, &p, k); } }
                    }
                }
                *nw_w.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }).map_err(map_io)?;
            watcher.emit_ready();
            Ok(Box::new(move || { stop.store(true, Ordering::Release); let _ = tx.try_send(Msg::Stop); *nw_slot.lock().unwrap_or_else(|e| e.into_inner()) = None; }))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use imp::LocalFs;
