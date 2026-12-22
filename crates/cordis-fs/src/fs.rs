//! Virtual filesystem routing service, mount table, staged write pipeline, and copy orchestration.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock, Weak};

use cordis_core::lock::{lock, read, write};
use cordis_core::{Scoped, Service, sleep_ms};
use futures_util::{StreamExt, stream};
use url::Url;

use crate::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, ReadOptions, RemoveOptions,
    ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText, WriteOptions,
    WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::{FsIntercept, FsPermissionSet, FsPolicy};
use crate::path::{
    PathInput, assert_location, is_hierarchical, is_scheme_only as is_scheme_prefix, resolve_path,
};
use crate::provider::{
    BoxFuture, ByteStream, FsProvider, RangeCapability, ReadResult, SupportedOps, bytes_stream,
    collect_stream, empty_stream,
};
use crate::ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
use crate::slice::{SliceRange, resolve_slices, slice_stream};
use crate::version::match_version;
use crate::walk::{GlobOptions, WalkOptions, WalkStream, start_glob, start_walk};
use crate::watcher::{WatchOptions, Watcher};
use crate::write::{resolve_write_target, temporary_url};

const COPY_CONCURRENCY: usize = 8;
const MAX_COPY_DEPTH: usize = 64;
const MAX_POLICY_SYMLINKS: usize = 40;
const MKDTEMP_ATTEMPTS: usize = 16;
const RENAME_RETRIES: usize = 10;

macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! { static LOCAL_CONFINEMENT: LocalConfinement; }

items! {
    fn fserr<T>(c: FsErrorCode, u: &Url, m: impl Into<String>) -> FsResult<T> { Err(FsError::new(c, Some(u.clone()), m)) }
    fn unsup<T>(u: &Url, m: impl Into<String>) -> FsResult<T> { Err(FsError::not_supported(Some(u.clone()), m)) }

    #[derive(Clone, Debug, Default)]
    pub(crate) struct LocalConfinement { pub(crate) primary: Option<PathBuf>, pub(crate) copy_src: Option<PathBuf> }
    fn s_conf(primary: Option<PathBuf>) -> LocalConfinement { LocalConfinement { primary, copy_src: None } }

    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    pub(crate) fn current_local_confinement() -> LocalConfinement { LOCAL_CONFINEMENT.try_with(Clone::clone).unwrap_or_default() }

    pub(crate) fn is_root_path(url: &Url) -> bool {
        let (p, b) = (url.path(), url.path().as_bytes());
        p.is_empty() || p == "/" || (url.scheme() == "file" && b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && (b.len() == 3 || (b.len() == 4 && b[3] == b'/')))
    }
    pub(crate) fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
        if !is_hierarchical(url) || is_root_path(url) { return None; }
        let (path, tr) = (url.path(), url.path().ends_with('/'));
        let trimmed = path.strip_suffix('/').unwrap_or(path);
        let slash = trimmed.rfind('/')?;
        let leaf = &trimmed[slash + 1..];
        if leaf.is_empty() { return None; }
        let mut parent = url.clone();
        parent.set_path(&trimmed[..=slash]);
        Some((parent, leaf.to_owned(), tr))
    }
    pub(crate) fn append_encoded_segments(base: &Url, segs: &[String], trailing: bool) -> Url {
        let mut out = base.clone();
        let mut p = out.path().trim_end_matches('/').to_owned();
        for s in segs { p.push('/'); p.push_str(s); }
        if trailing && !p.ends_with('/') { p.push('/'); }
        if p.is_empty() { p.push('/'); }
        out.set_path(&p);
        out
    }
    fn normalize_prefix(prefix: &str) -> FsResult<String> {
        if prefix.is_empty() { return Ok(String::new()); }
        if is_scheme_prefix(prefix) { return Ok(prefix.to_ascii_lowercase()); }
        let url = Url::parse(prefix).map_err(|e| FsError::invalid_path(None, format!("invalid mount prefix {prefix:?}")).with_cause(e))?;
        assert_location(&url)?;
        let h = url.as_str();
        Ok(if h.ends_with('/') { h.to_owned() } else { format!("{h}/") })
    }

    #[derive(Clone)]
    pub(crate) struct Mount { pub(crate) id: u64, pub(crate) prefix: String, pub(crate) provider: Arc<dyn FsProvider> }
    impl Mount {
        pub(crate) fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
            if chk(self.provider.supported_ops()) { Ok(()) }
            else { unsup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)) }
        }
    }

    #[derive(Default)]
    struct MountTable(Vec<Mount>);
    impl MountTable {
        fn insert(&mut self, m: Mount) -> Result<(), String> {
            if let Some(o) = self.0.iter().find(|x| x.prefix.is_empty() || m.prefix.is_empty() || x.prefix.starts_with(&m.prefix) || m.prefix.starts_with(&x.prefix)) {
                return Err(o.prefix.clone());
            }
            self.0.push(m);
            Ok(())
        }
        fn remove(&mut self, prefix: &str) { self.0.retain(|m| m.prefix != prefix); }
        fn match_url(&self, url: &Url) -> Option<Mount> {
            let s = url.as_str();
            self.0.iter().find(|m| {
                let p = m.prefix.as_str();
                p.is_empty() || p.strip_suffix(':').is_some_and(|sc| url.scheme() == sc) || s.starts_with(p) || p.strip_suffix('/').is_some_and(|b| s == b)
            }).cloned()
        }
    }

    pub struct MountGuard { fs: Option<Fs>, prefix: String }
    impl MountGuard {
        pub fn detach(mut self) { self.fs = None; }
        pub fn unmount(mut self) { if let Some(fs) = self.fs.take() { fs.unmount_prefix(&self.prefix); } }
    }
    impl Drop for MountGuard { fn drop(&mut self) { if let Some(fs) = self.fs.take() { fs.unmount_prefix(&self.prefix); } } }

    struct FsState { next_mount_id: u64, next_watcher_id: u64, mounts: MountTable, watchers: HashMap<u64, (Weak<Watcher>, Option<u64>)> }
    struct FsInner { base_url: Option<Url>, state: RwLock<FsState> }

    #[derive(Clone)]
    pub struct Fs { inner: Arc<FsInner>, base_url: Option<Url>, policy: Option<Arc<FsPolicy>> }
    impl Default for Fs { fn default() -> Self { Self::new() } }
    impl Service for Fs {
        const NAME: &'static str = "std:fs";
        type Metadata = FsIntercept;
        fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata { v.iter().fold(FsIntercept::default(), |a, l| a.intersect(l)) }
    }

    fn norm_base(mut url: Url) -> FsResult<Url> {
        if !is_hierarchical(&url) { return fserr(FsErrorCode::InvalidPath, &url, format!("invalid base URL {url}")); }
        url.set_query(None); url.set_fragment(None);
        if !url.path().ends_with('/') { let p = format!("{}/", url.path()); url.set_path(&p); }
        assert_location(&url)?;
        Ok(url)
    }
    fn has_ver_stat(p: &dyn FsProvider) -> bool { p.capabilities().conditional.stat && p.supported_ops().stat }
    pub(crate) fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
        match String::from_utf8(bytes) {
            Ok(mut t) => { if t.starts_with('\u{FEFF}') { t.drain(..3); } t }
            Err(e) => { let t = String::from_utf8_lossy(e.as_bytes()); t.strip_prefix('\u{FEFF}').unwrap_or(&t).to_owned() }
        }
    }
    fn contains(base: &Url, url: &Url) -> bool {
        if !is_hierarchical(base) || !is_hierarchical(url) { return base.as_str() == url.as_str(); }
        fn key(u: &Url) -> &str { let s = u.as_str(); s.split('#').next().unwrap_or(s).split('?').next().unwrap_or(s).trim_end_matches('/') }
        let (p, k) = (key(base), key(url));
        k == p || (k.len() > p.len() && k.starts_with(p) && k.as_bytes()[p.len()] == b'/')
    }
}

items! {
    async fn with_conf<F: Future>(c: LocalConfinement, fut: F) -> F::Output {
        #[cfg(not(target_arch = "wasm32"))]
        if c.primary.is_some() || c.copy_src.is_some() { return LOCAL_CONFINEMENT.scope(c, fut).await; }
        #[cfg(target_arch = "wasm32")] let _ = (c.primary, c.copy_src);
        fut.await
    }
    fn conf_root(policy: Option<&FsPolicy>, url: &Url, req: FsPermissionSet) -> Option<PathBuf> {
        #[cfg(not(target_arch = "wasm32"))] { policy?.confinement_root(url, req)?.to_file_path().ok() }
        #[cfg(target_arch = "wasm32")] { let _ = (policy, url, req); None }
    }
    pub(crate) async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url) -> FsResult<Url> {
        let ops = p.supported_ops();
        if !ops.realpath { return Ok(url.clone()); }
        let tr = is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/');
        let (mut cur, mut suf, mut hops) = (url.clone(), Vec::new(), 0usize);
        loop {
            match p.realpath(cur.clone()).await {
                Ok(r) => {
                    if suf.is_empty() {
                        let mut c = r.url;
                        if tr && is_hierarchical(&c) && !c.path().ends_with('/') { let np = format!("{}/", c.path()); c.set_path(&np); }
                        return Ok(c);
                    }
                    suf.reverse();
                    return Ok(append_encoded_segments(&r.url, &suf, tr));
                }
                Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                    if ops.readlink && let Ok(link) = p.readlink(cur.clone()).await {
                        if hops >= MAX_POLICY_SYMLINKS { return fserr(FsErrorCode::InvalidPath, url, "too many symlinks"); }
                        hops += 1;
                        let Some((par, _, _)) = split_parent_leaf(&cur) else { return Err(e); };
                        let mut next = resolve_path(link.target, Some(&par))?;
                        if !suf.is_empty() { suf.reverse(); next = append_encoded_segments(&next, &suf, tr); suf.clear(); }
                        cur = next;
                        continue;
                    }
                    let Some((par, leaf, _)) = split_parent_leaf(&cur) else {
                        if suf.is_empty() { return Ok(cur); }
                        suf.reverse();
                        return Ok(append_encoded_segments(&cur, &suf, tr));
                    };
                    suf.push(leaf);
                    cur = par;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Fs {
    items! {
        fn new_with_base(base_url: Option<Url>) -> Self {
            let st = FsState { next_mount_id: 1, next_watcher_id: 1, mounts: MountTable::default(), watchers: HashMap::new() };
            Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
        }
        pub fn new() -> Self { Self::new_with_base(None) }
        pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> { Ok(Self::new_with_base(Some(norm_base(resolve_path(base, None)?)?))) }
        pub fn base_url(&self) -> Option<&Url> { self.base_url.as_ref().or(self.inner.base_url.as_ref()) }
        pub fn policy(&self) -> Option<&FsPolicy> { self.policy.as_deref() }
        pub fn from_scoped(s: &Scoped<Fs>) -> FsResult<Fs> { s.inner().with_intercept(s.resolve_intercept()) }
        fn unmount_prefix(&self, prefix: &str) { write(&self.inner.state).mounts.remove(prefix); self.reroute_watchers(); }
        pub(crate) fn match_mount(&self, url: &Url) -> Option<Mount> { read(&self.inner.state).mounts.match_url(url) }
        pub(crate) fn route(&self, url: &Url) -> FsResult<Mount> {
            self.match_mount(url).ok_or_else(|| FsError::new(FsErrorCode::NoProvider, Some(url.clone()), format!("no provider for {url}")))
        }
        pub(crate) fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
            if self.policy.as_ref().is_none_or(|p| p.permits(url, req)) { Ok(()) }
            else { Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {url}"))) }
        }
        pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> { self.resolve_from(p, self.base_url()) }
        pub fn resolve_from(&self, p: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> { let u = resolve_path(p, base)?; assert_location(&u)?; Ok(u) }
        pub fn entry(&self, p: impl Into<PathInput>) -> FsResult<EntryRef> { Ok(EntryRef { fs: self.clone(), url: self.resolve(p)? }) }
        pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> { Ok(FileRef::new(self.clone(), self.resolve(p)?, None)) }
        pub fn dir(&self, p: impl Into<PathInput>) -> FsResult<DirRef> { DirRef::new(self.clone(), self.resolve(p)?) }
        pub fn walk(&self, p: impl Into<PathInput>, o: WalkOptions) -> FsResult<WalkStream> { self.walk_dir(self.dir(p)?.url, o) }
        pub fn glob(&self, p: impl Into<PathInput>, o: GlobOptions) -> FsResult<WalkStream> { self.glob_dir(self.dir(p)?.url, o) }
        pub(crate) fn walk_dir(&self, r: Url, o: WalkOptions) -> FsResult<WalkStream> { start_walk(self, r, o) }
        pub(crate) fn glob_dir(&self, r: Url, o: GlobOptions) -> FsResult<WalkStream> { start_glob(self, r, o) }
        pub async fn scope<F: FnOnce(Fs) -> Fut, Fut: Future<Output = T>, T>(&self, f: F) -> T { f(self.clone()).await }
        pub async fn read_bytes(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<Vec<u8>> { self.file(p)?.bytes(im).await }
        pub async fn read_text(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<String> { self.file(p)?.text(im).await }
        pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> { self.file(p)?.write(d, o).await }
        pub async fn write_text(&self, p: impl Into<PathInput>, t: impl Into<String>, o: WriteOptions) -> FsResult<WriteResult> { self.file(p)?.write(t.into(), o).await }
        pub async fn append_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> { self.file(p)?.append(d, o).await }
        pub async fn read_text_with_version(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<VersionedText> { self.read_text_with_version_url(&self.resolve(p)?, &[], im).await }
        pub fn supports_versioned_stat(&self, p: impl Into<PathInput>) -> FsResult<bool> { Ok(has_ver_stat(self.route(&self.resolve(p)?)?.provider.as_ref())) }
        pub(crate) async fn read_text_with_version_url(&self, u: &Url, sl: &[SliceRange], im: Option<String>) -> FsResult<VersionedText> {
            let r = self.open_read(u, sl, im)?.await?;
            Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
        }
        pub(crate) fn read_stream(&self, u: &Url, sl: &[SliceRange], im: Option<String>) -> FsResult<ByteStream> {
            let open = self.open_read(u, sl, im)?;
            Ok(Box::pin(stream::once(open).flat_map(|r| match r { Ok(rd) => rd.stream, Err(e) => Box::pin(stream::once(async move { Err(e) })) })))
        }
        pub async fn access(&self, p: impl Into<PathInput>, mode: AccessMode) -> FsResult<()> {
            let req = if matches!(mode, AccessMode::Write) { FsPermissionSet::WRITE } else { FsPermissionSet::READ };
            let (m, c) = self.prep(&self.resolve(p)?, req, |o| o.access, "access", true).await?;
            m.provider.access(c, mode).await
        }
        pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true).await?;
            m.provider.set_permissions(c, mode).await
        }
        pub async fn set_times(&self, p: impl Into<PathInput>, a: Option<i64>, m_ms: Option<i64>) -> FsResult<()> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::WRITE, |o| o.set_times, "set_times", true).await?;
            with_conf(s_conf(conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE)), m.provider.set_times(c, a, m_ms)).await
        }
        pub async fn set_len(&self, p: impl Into<PathInput>, size: u64) -> FsResult<()> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::WRITE, |o| o.set_len, "set_len", true).await?;
            with_conf(s_conf(conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE)), m.provider.set_len(c, size)).await
        }
        pub async fn mkdir(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true).await?;
            m.provider.mkdir(c, opts.recursive).await
        }
        pub async fn readlink(&self, p: impl Into<PathInput>) -> FsResult<String> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::READ, |o| o.readlink, "readlink", false).await?;
            Ok(m.provider.readlink(c).await?.target)
        }
        pub async fn symlink(&self, target: impl Into<String>, p: impl Into<PathInput>) -> FsResult<()> {
            let (t, u) = (target.into(), self.resolve(p)?);
            let (m, c) = self.prep(&u, FsPermissionSet::WRITE, |o| o.symlink, "symlink", false).await?;
            self.validate_symlink(&m, &c, &t, "symlink").await?;
            m.provider.symlink(t, c).await
        }
        pub async fn remove(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
            let (m, c) = self.prep(&self.resolve(p)?, FsPermissionSet::WRITE, |o| o.remove, "remove", false).await?;
            match m.provider.remove(c, opts.recursive).await {
                Ok(()) => Ok(()),
                Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
        pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
            let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
            self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
            self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
            let m = self.route(&from)?;
            if self.route(&to)?.id != m.id { return fserr(FsErrorCode::CrossesDevices, &from, "cross-mount rename"); }
            m.require_op(|o| o.rename, "rename", &from)?;
            let cf = self.resolve_policy_url(&m, &from, FsPermissionSet::WRITE, "rename", false).await?;
            let ct = self.resolve_policy_url(&m, &to, FsPermissionSet::WRITE, "rename", false).await?;
            m.provider.rename(cf, ct).await
        }
        pub async fn stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
            let u = self.resolve(p)?;
            let fl = opts.follow || (is_hierarchical(&u) && !is_root_path(&u) && u.path().ends_with('/'));
            let (m, c) = self.prep(&u, FsPermissionSet::READ, |o| o.stat, "stat", fl).await?;
            m.provider.stat(c, opts.follow).await
        }
        pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
            match self.stat(p, StatOptions::default()).await {
                Ok(_) => Ok(true),
                Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
                Err(e) => Err(e),
            }
        }
        pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<DirEntryRef>> { self.dir(p)?.list().await }
        pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
            let u = self.resolve(p)?;
            self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
            let m = self.route(&u)?;
            if !m.provider.supported_ops().realpath { return Ok(u); }
            let c = self.resolve_policy_url(&m, &u, FsPermissionSet::READ, "realpath", true).await?;
            let r = m.provider.realpath(c).await?.url;
            self.check_policy(&r, FsPermissionSet::READ, "realpath")?;
            Ok(r)
        }
        pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
            let base_url = match intercept.base_url() { Some(u) => Some(norm_base(u.clone())?), None => self.base_url.clone() };
            let merged = match &self.policy { Some(e) => e.intercept().intersect(&intercept), None => intercept };
            let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
            Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
        }
        pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
            if self.policy.is_some() { return Err(FsError::intercept_denied(None, format!("mount denied for {prefix}"))); }
            let key = normalize_prefix(prefix)?;
            {
                let mut st = write(&self.inner.state);
                let id = st.next_mount_id;
                if let Err(other) = st.mounts.insert(Mount { id, prefix: key.clone(), provider }) {
                    return Err(FsError::new(FsErrorCode::AlreadyExists, None, format!("mount {key} overlaps {other}")));
                }
                st.next_mount_id += 1;
            }
            self.reroute_watchers();
            Ok(MountGuard { fs: Some(self.clone()), prefix: key })
        }
        pub(crate) async fn resolve_policy_url(&self, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
            if self.policy.is_none() || !m.provider.supported_ops().realpath { return Ok(url.clone()); }
            let p = m.provider.as_ref();
            let c = if !follow_leaf && let Some((par, leaf, tr)) = split_parent_leaf(url) {
                append_encoded_segments(&canonicalize_for_policy(p, &par).await?, &[leaf], tr)
            } else { canonicalize_for_policy(p, url).await? };
            self.check_policy(&c, req, op)?;
            Ok(c)
        }
        async fn prep(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, name: &str, fl: bool) -> FsResult<(Mount, Url)> {
            self.check_policy(url, req, name)?;
            let m = self.route(url)?;
            m.require_op(chk, name, url)?;
            let c = self.resolve_policy_url(&m, url, req, name, fl).await?;
            Ok((m, c))
        }
        async fn validate_symlink(&self, m: &Mount, link_url: &Url, target: &str, op: &str) -> FsResult<()> {
            let Some(ref pol) = self.policy else { return Ok(()); };
            let par = split_parent_leaf(link_url).map_or_else(|| link_url.clone(), |(p, _, _)| p);
            let deny = |u: Url| FsError::intercept_denied(Some(u), format!("policy denied {op}() target {target:?}"));
            let res = resolve_path(target, Some(&par)).map_err(|_| deny(link_url.clone()))?;
            let c = if m.provider.supported_ops().realpath { canonicalize_for_policy(m.provider.as_ref(), &res).await? } else { res };
            if pol.permits(&c, FsPermissionSet::READ) || pol.permits(&c, FsPermissionSet::WRITE) { Ok(()) } else { Err(deny(c)) }
        }
        pub(crate) async fn list_dir(&self, url: &Url) -> FsResult<Vec<DirEntryRef>> {
            let (m, c) = self.prep(url, FsPermissionSet::READ, |o| o.readdir, "readdir", true).await?;
            let (mut st, mut out) = (m.provider.readdir(c).await?, Vec::new());
            while let Some(item) = st.next().await {
                let e = item?;
                let loc = resolve_path(vec![e.name], Some(url))?;
                out.push(match e.entry_type {
                    EntryType::File => DirEntryRef::File(FileRef::new(self.clone(), loc, None)),
                    EntryType::Directory => DirEntryRef::Directory(DirRef::new(self.clone(), loc)?),
                    entry_type => DirEntryRef::Other { entry: EntryRef { fs: self.clone(), url: loc }, entry_type },
                });
            }
            Ok(out)
        }
        pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
            let base = self.resolve(prefix)?;
            if !is_hierarchical(&base) { return fserr(FsErrorCode::InvalidPath, &base, "non-hierarchical prefix"); }
            let bp = if base.path().is_empty() { "/" } else { base.path() };
            let mut buf = String::with_capacity(bp.len() + 13);
            for i in 0..MKDTEMP_ATTEMPTS {
                buf.clear();
                let _ = write!(&mut buf, "{bp}{:012x}", crate::write::random_u48());
                let mut cand = base.clone();
                cand.set_path(&buf);
                match self.mkdir(cand.clone(), MkdirOptions { recursive: false }).await {
                    Ok(()) => return Ok(cand),
                    Err(e) if e.code == FsErrorCode::AlreadyExists && i + 1 < MKDTEMP_ATTEMPTS => {}
                    Err(e) => return Err(e),
                }
            }
            unreachable!()
        }
        pub async fn resolve_and_stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
            let u = self.resolve(p)?;
            let fl = opts.follow || (is_hierarchical(&u) && !is_root_path(&u) && u.path().ends_with('/'));
            let (m, c) = self.prep(&u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl).await?;
            let res = m.provider.resolve_and_stat(c, fl).await.map_err(|err| {
                if let (Some(pol), Some(eu)) = (&self.policy, &err.url) && !pol.permits(eu, FsPermissionSet::READ) {
                    FsError::intercept_denied(Some(u.clone()), "policy denied resolve_and_stat()")
                } else { err }
            })?;
            self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat")?;
            Ok(res)
        }
        fn open_read(&self, url: &Url, slices: &[SliceRange], if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
            self.check_policy(url, FsPermissionSet::READ, "read")?;
            let mount = self.route(url)?;
            mount.require_op(|o| o.read, "read", url)?;
            let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
            let ver_stat = has_ver_stat(mount.provider.as_ref());
            let native = if_match.is_some() && caps.conditional.read;
            if if_match.is_some() && !native && !ver_stat { return unsup(url, "conditional read not supported"); }
            let (url, slices, policy) = (url.clone(), slices.to_vec(), self.policy.clone());
            Ok(async move {
                let p = mount.provider.as_ref();
                let url = if let Some(ref pol) = policy && ops.realpath {
                    let c = canonicalize_for_policy(p, &url).await?;
                    if !pol.permits(&c, FsPermissionSet::READ) { return Err(FsError::intercept_denied(Some(c), "policy denied read()")); }
                    c
                } else { url };
                let root = conf_root(policy.as_deref(), &url, FsPermissionSet::READ);
                let check_stat = || async {
                    let s = p.stat(url.clone(), true).await?;
                    if let Some(ref exp) = if_match { match_version(&url, Some(&s), exp, &mount.prefix)?; }
                    Ok::<Stats, FsError>(s)
                };
                let do_read = |mut opts: ReadOptions, rest: Vec<SliceRange>| {
                    let (u, im, r) = (url.clone(), if_match.clone(), root.clone());
                    async move {
                        if native { opts.if_match = im; }
                        let res = with_conf(s_conf(r), p.read(u, opts)).await?;
                        Ok::<ReadResult, FsError>(ReadResult { stream: rest.into_iter().fold(res.stream, slice_stream), version: res.version })
                    }
                };
                let pre = if_match.is_some() && !native;
                if caps.range.is_none() || slices.is_empty() {
                    if pre { check_stat().await?; }
                    return do_read(ReadOptions::default(), slices).await;
                }
                let (first, rest) = (slices[0], slices[1..].to_vec());
                let can_first = caps.range == Some(RangeCapability::Signed) || (first.start.unwrap_or(0) >= 0 && first.end.unwrap_or(0) >= 0);
                if can_first && rest.is_empty() {
                    if pre { check_stat().await?; }
                    return do_read(first.into_read_options(), Vec::new()).await;
                }
                let fsz = |s: &Stats| (s.entry_type == EntryType::File).then_some(s.size);
                let sz = if if_match.is_some() { if ver_stat { fsz(&check_stat().await?) } else { None } }
                    else if ops.stat { check_stat().await.ok().and_then(|s| fsz(&s)) } else { None };
                if let Some(sz) = sz { do_read(resolve_slices(&slices, sz).into_read_options(), Vec::new()).await }
                else if can_first { do_read(first.into_read_options(), rest).await }
                else { do_read(ReadOptions::default(), slices).await }
            })
        }
        pub(crate) async fn write_source(&self, url: &Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
            self.check_policy(url, FsPermissionSet::WRITE, "write")?;
            if opts.exclusive && opts.if_match.is_some() { return fserr(FsErrorCode::InvalidPath, url, "cannot combine exclusive and ifMatch"); }
            if opts.atomic && opts.append { return fserr(FsErrorCode::InvalidPath, url, "cannot combine atomic and append"); }
            let m = self.route(url)?;
            m.require_op(|o| o.write, "write", url)?;
            let (bytes, stream_cell) = match source {
                WriteSource::Bytes(b) => (Some(Arc::new(b)), None),
                WriteSource::Stream(s) => (None, Some(Arc::new(Mutex::new(Some(s))))),
            };
            self.write_pipeline(m, url, &opts, move |dm, dest, topts| {
                let (bytes, cell) = (bytes.clone(), stream_cell.clone());
                Box::pin(async move {
                    dm.require_op(|o| o.write, "write", &dest)?;
                    let body = match (&bytes, &cell) {
                        (Some(b), _) => bytes_stream(b.as_ref().clone()),
                        (_, Some(c)) => lock(c).take().unwrap_or_else(empty_stream),
                        _ => empty_stream(),
                    };
                    dm.provider.write(dest, body, topts).await
                })
            }).await
        }
        async fn write_pipeline<F: Fn(Mount, Url, TransferOptions) -> BoxFuture<'static, FsResult<WriteResult>> + Send + Sync>(
            &self, mount: Mount, url: &Url, opts: &WriteOptions, transfer: F,
        ) -> FsResult<WriteResult> {
            let p = mount.provider.as_ref();
            let (caps, ops) = (p.capabilities(), p.supported_ops());
            if opts.append && !caps.append { return unsup(url, "append not supported"); }
            if opts.exclusive && !caps.exclusive { return unsup(url, "exclusive write not supported"); }
            let staged = opts.atomic && !caps.atomic;
            if staged && (opts.exclusive || !caps.exclusive || !ops.rename || !ops.remove) { return unsup(url, "atomic write not supported"); }
            let native = opts.if_match.is_some() && !staged && caps.conditional.write;
            if opts.if_match.is_some() && !native && !has_ver_stat(p) { return unsup(url, "conditional write not supported"); }
            let check_ver = |dest: Url, follow: bool| {
                let (prov, pref, exp) = (Arc::clone(&mount.provider), mount.prefix.clone(), opts.if_match.clone());
                async move {
                    let Some(exp) = exp else { return Ok(()); };
                    let st = match prov.stat(dest.clone(), follow).await {
                        Ok(s) => Some(s),
                        Err(e) if e.code == FsErrorCode::NotFound => None,
                        Err(e) => return Err(e),
                    };
                    match_version(&dest, st.as_ref(), &exp, &pref)
                }
            };
            let mut fwd = TransferOptions {
                exclusive: opts.exclusive, atomic: opts.atomic && !staged, mode: opts.mode,
                if_match: native.then(|| opts.if_match.clone()).flatten(), append: opts.append,
            };
            let canon = self.resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", true).await?;
            if !staged && !(opts.exclusive && ops.realpath) {
                if opts.if_match.is_some() && !native {
                    check_ver(canon.clone(), true).await?;
                    if is_hierarchical(&canon) && canon.path().ends_with('/') { return fserr(FsErrorCode::IsADirectory, url, "expected file"); }
                }
                return with_conf(s_conf(conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE)), transfer(mount.clone(), canon, fwd)).await;
            }
            let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
            let (dest, stats) = match resolve_write_target(&canon, &mount.prefix, p, &owns, staged).await {
                Ok(v) => v,
                Err(err) => {
                    if let Some(ref exp) = opts.if_match && err.code == FsErrorCode::NotFound { match_version(url, None, exp, &mount.prefix)?; }
                    return Err(err);
                }
            };
            self.check_policy(&dest, FsPermissionSet::WRITE, "write")?;
            if let Some(ref exp) = opts.if_match { match_version(&dest, stats.as_ref(), exp, &mount.prefix)?; }
            if (is_hierarchical(&dest) && dest.path().ends_with('/')) || stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory) {
                return fserr(FsErrorCode::IsADirectory, url, "expected file");
            }
            if opts.exclusive && stats.is_some() { return fserr(FsErrorCode::AlreadyExists, &dest, "file exists"); }
            let dest_root = conf_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE);
            if !staged { return with_conf(s_conf(dest_root), transfer(mount.clone(), dest, fwd)).await; }
            if let Some(ref s) = stats {
                if s.entry_type != EntryType::File { return unsup(url, format!("cannot replace {:?}", s.entry_type)); }
                if ops.access { p.access(dest.clone(), AccessMode::Write).await?; }
            }
            fwd.exclusive = true;
            fwd.mode = opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
            let mut temp = None;
            for attempt in 0..MKDTEMP_ATTEMPTS {
                let cand = temporary_url(&dest, None)?;
                if !owns(&cand) { return unsup(url, "cannot stage in mount"); }
                let tconf = s_conf(conf_root(self.policy.as_deref(), &cand, FsPermissionSet::WRITE).or_else(|| dest_root.clone()));
                match with_conf(tconf, transfer(mount.clone(), cand.clone(), fwd.clone())).await {
                    Ok(_) => { temp = Some(cand); break; }
                    Err(e) if e.code == FsErrorCode::AlreadyExists && attempt + 1 < MKDTEMP_ATTEMPTS => {}
                    Err(e) => { let _ = p.remove(cand, false).await; return Err(e); }
                }
            }
            let temp = temp.unwrap();
            let commit: FsResult<WriteResult> = async {
                for r in 0.. {
                    if opts.if_match.is_some() { check_ver(dest.clone(), false).await?; }
                    match p.rename(temp.clone(), dest.clone()).await {
                        Ok(()) => return Ok(WriteResult::default()),
                        Err(e) if r < RENAME_RETRIES && e.code == FsErrorCode::Busy => sleep_ms(20 * (r as u64 + 1)).await,
                        Err(e) => return Err(e),
                    }
                }
                unreachable!()
            }.await;
            if commit.is_err() { let _ = p.remove(temp, false).await; }
            commit
        }
        pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>, opts: CopyOptions) -> FsResult<()> {
            let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
            self.check_policy(&from, FsPermissionSet::READ, "copy")?;
            self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
            if contains(&from, &to) { return fserr(FsErrorCode::InvalidPath, &to, "cannot copy into self"); }
            let st = self.stat(from.clone(), StatOptions { follow: opts.dereference }).await?;
            self.copy_rec(from, to, (st.entry_type, Some(st)), opts, 0, HashSet::new()).await
        }
        fn copy_rec<'a>(&'a self, from: Url, to: Url, (ty, st): (EntryType, Option<Stats>), opts: CopyOptions, depth: usize, anc: HashSet<Url>) -> BoxFuture<'a, FsResult<()>> {
            Box::pin(async move {
                if opts.atomic && ty != EntryType::File { return unsup(&from, "atomic copy requires file"); }
                match ty {
                    EntryType::Other => unsup(&from, "cannot copy special file"),
                    EntryType::Symlink => {
                        let dm = self.route(&to)?;
                        dm.require_op(|o| o.symlink, "symlink", &to)?;
                        let target = self.readlink(from.clone()).await?;
                        let cto = self.resolve_policy_url(&dm, &to, FsPermissionSet::WRITE, "copy", false).await?;
                        self.validate_symlink(&dm, &cto, &target, "copy").await?;
                        if let Ok(s) = self.stat(to.clone(), StatOptions { follow: false }).await {
                            if s.entry_type == EntryType::Directory { return fserr(FsErrorCode::IsADirectory, &to, "cannot overwrite dir"); }
                            if opts.exclusive { return fserr(FsErrorCode::AlreadyExists, &to, "target exists"); }
                            self.remove(to.clone(), RemoveOptions::default()).await?;
                        }
                        dm.provider.symlink(target, cto).await
                    }
                    EntryType::Directory => {
                        if !opts.recursive { return fserr(FsErrorCode::IsADirectory, &from, "dir requires recursive"); }
                        let mut dirs = vec![(from, to, depth, anc)];
                        while let Some((df, dt, d, mut danc)) = dirs.pop() {
                            if d > MAX_COPY_DEPTH { return fserr(FsErrorCode::InvalidPath, &df, "max copy depth exceeded"); }
                            if opts.dereference && !danc.insert(norm_base(self.realpath(df.clone()).await?)?) {
                                return fserr(FsErrorCode::InvalidPath, &df, "symlink loop detected");
                            }
                            let entries = self.list_dir(&df).await?;
                            match self.stat(dt.clone(), StatOptions { follow: true }).await {
                                Err(e) if e.code == FsErrorCode::NotFound => self.mkdir(dt.clone(), MkdirOptions::default()).await?,
                                Ok(s) if s.entry_type != EntryType::Directory => return fserr(FsErrorCode::NotADirectory, &dt, "target is not dir"),
                                Ok(_) => {}
                                Err(e) => return Err(e),
                            }
                            let mut leaves = Vec::new();
                            for e in entries {
                                let (cu, ct, dc) = (e.url().clone(), e.entry_type(), resolve_path(vec![e.name()], Some(&dt))?);
                                let (nt, ns) = if ct == EntryType::Symlink && opts.dereference {
                                    let s = self.stat(cu.clone(), StatOptions::default()).await?;
                                    (s.entry_type, Some(s))
                                } else { (ct, None) };
                                if nt == EntryType::Directory { dirs.push((cu, dc, d + 1, danc.clone())); } else { leaves.push((cu, dc, nt, ns)); }
                            }
                            let mut jobs = stream::iter(leaves).map(|(cu, dc, nt, ns)| self.copy_rec(cu, dc, (nt, ns), opts, d + 1, HashSet::new())).buffer_unordered(COPY_CONCURRENCY);
                            while let Some(r) = jobs.next().await { r?; }
                        }
                        Ok(())
                    }
                    EntryType::File => {
                        let sm = self.route(&from)?;
                        let from = self.resolve_policy_url(&sm, &from, FsPermissionSet::READ, "copy", opts.dereference).await?;
                        let dm = self.route(&to)?;
                        if dm.id != sm.id || !sm.provider.supported_ops().copy {
                            sm.require_op(|o| o.read, "read", &from)?;
                            dm.require_op(|o| o.write, "write", &to)?;
                        }
                        let mode = st.as_ref().and_then(|s| s.mode);
                        let wopts = WriteOptions { exclusive: opts.exclusive, atomic: opts.atomic, mode, if_match: None, append: false };
                        let (policy, sroot) = (self.policy.clone(), conf_root(self.policy.as_deref(), &from, FsPermissionSet::READ));
                        self.write_pipeline(dm, &to, &wopts, move |m, dest, mut tr| {
                            let (sm, from, policy, sroot) = (sm.clone(), from.clone(), policy.clone(), sroot.clone());
                            Box::pin(async move {
                                let droot = conf_root(policy.as_deref(), &dest, FsPermissionSet::WRITE);
                                if m.id == sm.id && m.provider.supported_ops().copy {
                                    with_conf(LocalConfinement { primary: droot, copy_src: sroot }, m.provider.copy(from, dest, tr.exclusive, tr.atomic)).await?;
                                    return Ok(WriteResult::default());
                                }
                                m.require_op(|o| o.write, "write", &dest)?;
                                tr.mode = mode.or(tr.mode);
                                let mut rd = with_conf(s_conf(sroot), sm.provider.read(from, ReadOptions::default())).await?.stream;
                                let body: ByteStream = match rd.next().await {
                                    None => empty_stream(),
                                    Some(Err(e)) => return Err(e),
                                    Some(Ok(first)) => Box::pin(stream::once(async move { Ok(first) }).chain(rd)),
                                };
                                with_conf(s_conf(droot), m.provider.write(dest, body, tr)).await
                            })
                        }).await?;
                        Ok(())
                    }
                }
            })
        }
        fn reroute_watchers(&self) {
            let (mut disp, mut conn) = (Vec::new(), Vec::new());
            {
                let mut st = write(&self.inner.state);
                let FsState { mounts, watchers, .. } = &mut *st;
                watchers.retain(|_, (weak, mid)| {
                    let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else { return false; };
                    let matched = mounts.match_url(w.url());
                    let nid = matched.as_ref().map(|m| m.id);
                    if nid == *mid { return true; }
                    if let Some(old) = w.set_disposer(None) { disp.push(old); }
                    *mid = nid;
                    if let Some(m) = matched { conn.push((w, m)); }
                    true
                });
            }
            disp.into_iter().for_each(|d| d());
            for (w, m) in conn {
                if w.is_closed() { continue; }
                if let Err(e) = m.require_op(|o| o.watch, "watch", w.url()) { w.emit_error(e); continue; }
                match m.provider.watch(Arc::clone(&w)) {
                    Ok(d) => { if let Some(old) = w.set_disposer(Some(d)) { old(); } }
                    Err(e) => w.emit_error(e),
                }
            }
        }
        pub fn watch(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
            let mut url = self.resolve(p)?;
            self.check_policy(&url, FsPermissionSet::WATCH, "watch")?;
            let mount = self.route(&url)?;
            mount.require_op(|o| o.watch, "watch", &url)?;
            if self.policy.is_some() {
                let ops = mount.provider.supported_ops();
                if ops.realpath || ops.symlink {
                    let r = mount.provider.resolve_watch_url(&url).ok_or_else(|| FsError::intercept_denied(Some(url.clone()), "provider missing resolve_watch_url()"))??;
                    self.check_policy(&r, FsPermissionSet::WATCH, "watch")?;
                    url = r;
                }
            }
            let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
            let d = mount.provider.watch(Arc::clone(&w))?;
            if let Some(old) = w.set_disposer(Some(d)) { old(); return Ok(w); }
            let id = {
                let mut st = write(&self.inner.state);
                let id = st.next_watcher_id;
                st.next_watcher_id = id.wrapping_add(1);
                st.watchers.insert(id, (Arc::downgrade(&w), Some(mount.id)));
                id
            };
            let wi = Arc::downgrade(&self.inner);
            if let Some(u) = w.set_unregister(Some(Box::new(move || { if let Some(i) = wi.upgrade() { write(&i.state).watchers.remove(&id); } }))) { u(); }
            Ok(w)
        }
    }
}
