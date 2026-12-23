//! Virtual filesystem routing service, mount table, and staged write pipeline.

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! { static LOCAL_CONFINEMENT: LocalConfinement; }

use crate::{
    entry::{
        EntryType, MkdirOptions, ReadOptions, ReaddirEntry, RemoveOptions, ResolveAndStatResult,
        StatOptions, Stats, TransferOptions, VersionedText, WriteOptions, WriteResult,
    },
    error::{FsError, FsErrorCode, FsResult, fserr},
    intercept::{FsIntercept, FsPermissionSet, FsPolicy},
    path::{
        PathInput, append_encoded_segments, assert_location, clamp_range, ensure_trailing_slash,
        is_hierarchical, is_trailing_dir, normalize_prefix, resolve_path, split_parent_leaf,
    },
    provider::{
        ByteStream, FsProvider, RangeCapability, ReadResult, SupportedOps, bytes_stream,
        collect_stream, empty_stream,
    },
    ref_::{FileRef, WriteSource},
    version::match_version,
    watcher::{WatchOptions, Watcher},
    write::{resolve_write_target, stat_opt, temporary_url},
};
use cordis_core::{
    Scoped, Service,
    lock::{read, write},
    sleep_ms,
};
use futures_util::{StreamExt, stream};
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    sync::{Arc, RwLock, Weak},
};
use url::Url;
const TEMP_ATTEMPTS: usize = 16;
const RENAME_RETRIES: usize = 10;
fn unsup<T>(u: &Url, m: impl Into<String>) -> FsResult<T> {
    Err(FsError::not_supported(Some(u.clone()), m))
}
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalConfinement {
    pub(crate) primary: Option<PathBuf>,
    pub(crate) secondary: Option<PathBuf>,
}
fn s_conf(primary: Option<PathBuf>) -> LocalConfinement {
    LocalConfinement {
        primary,
        secondary: None,
    }
}
fn d_conf(primary: Option<PathBuf>, secondary: Option<PathBuf>) -> LocalConfinement {
    LocalConfinement { primary, secondary }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn current_local_confinement() -> LocalConfinement {
    LOCAL_CONFINEMENT.try_with(Clone::clone).unwrap_or_default()
}
#[derive(Clone)]
pub(crate) struct Mount {
    pub(crate) id: u64,
    pub(crate) prefix: String,
    pub(crate) provider: Arc<dyn FsProvider>,
}
impl Mount {
    pub(crate) fn require_op(
        &self,
        chk: fn(SupportedOps) -> bool,
        name: &str,
        url: &Url,
    ) -> FsResult<()> {
        if chk(self.provider.supported_ops()) {
            Ok(())
        } else {
            unsup(
                url,
                format!(
                    "the provider mounted at {} does not support {name}()",
                    self.prefix
                ),
            )
        }
    }
}
#[derive(Default)]
struct MountTable(Vec<Mount>);
impl MountTable {
    fn insert(&mut self, m: Mount) -> Result<(), String> {
        if let Some(o) = self.0.iter().find(|x| {
            x.prefix.is_empty()
                || m.prefix.is_empty()
                || x.prefix.starts_with(&m.prefix)
                || m.prefix.starts_with(&x.prefix)
        }) {
            return Err(o.prefix.clone());
        }
        self.0.push(m);
        Ok(())
    }
    fn remove(&mut self, prefix: &str) {
        self.0.retain(|m| m.prefix != prefix);
    }
    fn match_url(&self, url: &Url) -> Option<Mount> {
        let s = url.as_str();
        self.0
            .iter()
            .find(|m| {
                let p = m.prefix.as_str();
                p.is_empty()
                    || p.strip_suffix(':').is_some_and(|sc| url.scheme() == sc)
                    || s.starts_with(p)
                    || p.strip_suffix('/').is_some_and(|b| s == b)
            })
            .cloned()
    }
}
pub struct MountGuard {
    fs: Option<Fs>,
    prefix: String,
}
impl MountGuard {
    pub fn detach(mut self) {
        self.fs = None;
    }
}
impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Some(fs) = self.fs.take() {
            fs.unmount_prefix(&self.prefix);
        }
    }
}
struct FsState {
    next_mount_id: u64,
    next_watcher_id: u64,
    mounts: MountTable,
    watchers: HashMap<u64, (Weak<Watcher>, Option<u64>)>,
}
struct FsInner {
    base_url: Option<Url>,
    state: RwLock<FsState>,
}
#[derive(Clone)]
pub struct Fs {
    inner: Arc<FsInner>,
    base_url: Option<Url>,
    policy: Option<Arc<FsPolicy>>,
}
impl Default for Fs {
    fn default() -> Self {
        Self::new()
    }
}
impl Service for Fs {
    const NAME: &'static str = "std:fs";
    type Metadata = FsIntercept;
    fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata {
        v.iter().fold(FsIntercept::default(), |a, l| a.intersect(l))
    }
}
fn norm_base(mut url: Url) -> FsResult<Url> {
    if !is_hierarchical(&url) {
        return Err(fserr(
            FsErrorCode::InvalidPath,
            &url,
            format!("invalid base URL {url}"),
        ));
    }
    url.set_query(None);
    url.set_fragment(None);
    ensure_trailing_slash(&mut url);
    assert_location(&url)?;
    Ok(url)
}
fn has_ver_stat(p: &dyn FsProvider) -> bool {
    p.capabilities().conditional.stat && p.supported_ops().stat
}
pub(crate) fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(mut t) => {
            if t.starts_with('\u{FEFF}') {
                t.drain(..3);
            }
            t
        }
        Err(e) => {
            let t = String::from_utf8_lossy(e.as_bytes());
            t.strip_prefix('\u{FEFF}').unwrap_or(&t).to_owned()
        }
    }
}
async fn with_conf<F: Future>(c: LocalConfinement, fut: F) -> F::Output {
    #[cfg(not(target_arch = "wasm32"))]
    if c.primary.is_some() || c.secondary.is_some() {
        return LOCAL_CONFINEMENT.scope(c, fut).await;
    }
    #[cfg(target_arch = "wasm32")]
    let _ = (c.primary, c.secondary);
    fut.await
}
fn conf_root(policy: Option<&FsPolicy>, url: &Url, req: FsPermissionSet) -> Option<PathBuf> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        policy?.confinement_root(url, req)?.to_file_path().ok()
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (policy, url, req);
        None
    }
}
pub(crate) async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url) -> FsResult<Url> {
    if !p.supported_ops().realpath {
        return Ok(url.clone());
    }
    if let Some(res) = p.resolve_policy_url(url.clone()).await {
        return res;
    }
    let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
    loop {
        match p.realpath(cur.clone()).await {
            Ok(r) => {
                if suf.is_empty() {
                    let mut c = r.url;
                    if tr && is_hierarchical(&c) {
                        ensure_trailing_slash(&mut c);
                    }
                    return Ok(c);
                }
                suf.reverse();
                return Ok(append_encoded_segments(&r.url, &suf, tr));
            }
            Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                let Some((par, leaf, _)) = split_parent_leaf(&cur) else {
                    if suf.is_empty() {
                        return Ok(cur);
                    }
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
async fn check_ver(
    prov: &dyn FsProvider,
    pref: &str,
    dest: &Url,
    exp: Option<&str>,
    follow: bool,
) -> FsResult<()> {
    let Some(exp) = exp else {
        return Ok(());
    };
    match_version(
        dest,
        stat_opt(dest, prov, follow).await?.as_ref(),
        exp,
        pref,
    )
}

impl Fs {
    fn new_with_base(base_url: Option<Url>) -> Self {
        let st = FsState {
            next_mount_id: 1,
            next_watcher_id: 1,
            mounts: MountTable::default(),
            watchers: HashMap::new(),
        };
        Self {
            inner: Arc::new(FsInner {
                base_url,
                state: RwLock::new(st),
            }),
            base_url: None,
            policy: None,
        }
    }
    pub fn new() -> Self {
        Self::new_with_base(None)
    }
    pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
        Ok(Self::new_with_base(Some(norm_base(resolve_path(
            base, None,
        )?)?)))
    }
    pub fn base_url(&self) -> Option<&Url> {
        self.base_url.as_ref().or(self.inner.base_url.as_ref())
    }
    pub fn policy(&self) -> Option<&FsPolicy> {
        self.policy.as_deref()
    }
    pub fn from_scoped(s: &Scoped<Fs>) -> FsResult<Fs> {
        s.inner().with_intercept(s.resolve_intercept())
    }
    fn unmount_prefix(&self, prefix: &str) {
        write(&self.inner.state).mounts.remove(prefix);
        self.reroute_watchers();
    }
    pub(crate) fn match_mount(&self, url: &Url) -> Option<Mount> {
        read(&self.inner.state).mounts.match_url(url)
    }
    pub(crate) fn route(&self, url: &Url) -> FsResult<Mount> {
        self.match_mount(url).ok_or_else(|| {
            fserr(
                FsErrorCode::NoProvider,
                url,
                format!("no provider for {url}"),
            )
        })
    }
    pub(crate) fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
        if self.policy.as_ref().is_none_or(|p| p.permits(url, req)) {
            Ok(())
        } else {
            Err(FsError::intercept_denied(
                Some(url.clone()),
                format!("policy denied {op}() for {url}"),
            ))
        }
    }
    pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> {
        self.resolve_from(p, self.base_url())
    }
    pub fn resolve_from(&self, p: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
        let u = resolve_path(p, base)?;
        assert_location(&u)?;
        Ok(u)
    }
    pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> {
        Ok(FileRef::new(self.clone(), self.resolve(p)?))
    }
    pub async fn scope<F: FnOnce(Fs) -> Fut, Fut: Future<Output = T>, T>(&self, f: F) -> T {
        f(self.clone()).await
    }
    pub async fn read_bytes(
        &self,
        p: impl Into<PathInput>,
        im: Option<String>,
    ) -> FsResult<Vec<u8>> {
        self.file(p)?.bytes(im).await
    }
    pub async fn read_text(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<String> {
        self.file(p)?.text(im).await
    }
    pub async fn write_file(
        &self,
        p: impl Into<PathInput>,
        d: impl Into<WriteSource>,
        o: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(p)?.write(d, o).await
    }
    pub async fn append_file(
        &self,
        p: impl Into<PathInput>,
        d: impl Into<WriteSource>,
        o: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(p)?.append(d, o).await
    }
    pub(crate) async fn read_text_with_version_url(
        &self,
        u: &Url,
        range: Option<(Option<i64>, Option<i64>)>,
        im: Option<String>,
    ) -> FsResult<VersionedText> {
        let r = self.open_read(u, range, im)?.await?;
        Ok(VersionedText {
            text: decode_utf8_strip_bom(collect_stream(r.stream).await?),
            version: r.version,
        })
    }
    pub(crate) fn read_stream(
        &self,
        u: &Url,
        range: Option<(Option<i64>, Option<i64>)>,
        im: Option<String>,
    ) -> FsResult<ByteStream> {
        let open = self.open_read(u, range, im)?;
        Ok(Box::pin(stream::once(open).flat_map(|r| match r {
            Ok(rd) => rd.stream,
            Err(e) => Box::pin(stream::once(async move { Err(e) })),
        })))
    }
    pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
        let (m, c) = self
            .prep(
                &self.resolve(p)?,
                FsPermissionSet::WRITE,
                |o| o.set_permissions,
                "set_permissions",
                true,
            )
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE);
        with_conf(s_conf(root), m.provider.set_permissions(c, mode)).await
    }
    pub async fn mkdir(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
        let (m, c) = self
            .prep(
                &self.resolve(p)?,
                FsPermissionSet::WRITE,
                |o| o.mkdir,
                "mkdir",
                true,
            )
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE);
        with_conf(s_conf(root), m.provider.mkdir(c, opts.recursive)).await
    }
    pub async fn remove(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
        let (m, c) = self
            .prep(
                &self.resolve(p)?,
                FsPermissionSet::WRITE,
                |o| o.remove,
                "remove",
                false,
            )
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE);
        match with_conf(s_conf(root), m.provider.remove(c, opts.recursive)).await {
            Ok(()) => Ok(()),
            Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    pub async fn rename(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
    ) -> FsResult<()> {
        let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
        self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
        let m = self.route(&from)?;
        if self.route(&to)?.id != m.id {
            return Err(fserr(
                FsErrorCode::CrossesDevices,
                &from,
                "cross-mount rename",
            ));
        }
        m.require_op(|o| o.rename, "rename", &from)?;
        let cf = self
            .resolve_policy_url(&m, &from, FsPermissionSet::WRITE, "rename", false)
            .await?;
        let ct = self
            .resolve_policy_url(&m, &to, FsPermissionSet::WRITE, "rename", false)
            .await?;
        let sr = conf_root(self.policy.as_deref(), &cf, FsPermissionSet::WRITE);
        let dr = conf_root(self.policy.as_deref(), &ct, FsPermissionSet::WRITE);
        with_conf(d_conf(sr, dr), m.provider.rename(cf, ct)).await
    }
    pub async fn stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
        let u = self.resolve(p)?;
        let (m, c) = self
            .prep(
                &u,
                FsPermissionSet::READ,
                |o| o.stat,
                "stat",
                opts.follow || is_trailing_dir(&u),
            )
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::READ);
        with_conf(s_conf(root), m.provider.stat(c, opts.follow)).await
    }
    pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
        match self.stat(p, StatOptions::default()).await {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> {
        let mut url = self.resolve(p)?;
        if !is_hierarchical(&url) {
            return Err(fserr(
                FsErrorCode::InvalidPath,
                &url,
                format!("non-hierarchical {url}"),
            ));
        }
        ensure_trailing_slash(&mut url);
        let (m, c) = self
            .prep(&url, FsPermissionSet::READ, |o| o.readdir, "readdir", true)
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::READ);
        let (mut st, mut out) = (
            with_conf(s_conf(root), m.provider.readdir(c)).await?,
            Vec::new(),
        );
        while let Some(item) = st.next().await {
            let e = item?;
            out.push(ReaddirEntry {
                name: e.name,
                entry_type: e.entry_type,
            });
        }
        Ok(out)
    }
    pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
        let u = self.resolve(p)?;
        self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
        let m = self.route(&u)?;
        if !m.provider.supported_ops().realpath {
            return Ok(u);
        }
        let c = self
            .resolve_policy_url(&m, &u, FsPermissionSet::READ, "realpath", true)
            .await?;
        let r = m.provider.realpath(c).await?.url;
        self.check_policy(&r, FsPermissionSet::READ, "realpath")?;
        Ok(r)
    }
    pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
        let base_url = match intercept.base_url() {
            Some(u) => Some(norm_base(u.clone())?),
            None => self.base_url.clone(),
        };
        let merged = match &self.policy {
            Some(e) => e.intercept().intersect(&intercept),
            None => intercept,
        };
        let policy = (!merged.is_unrestricted())
            .then(|| FsPolicy::compile(merged).map(Arc::new))
            .transpose()?;
        Ok(Self {
            inner: Arc::clone(&self.inner),
            base_url,
            policy,
        })
    }
    pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
        if self.policy.is_some() {
            return Err(FsError::intercept_denied(
                None,
                format!("mount denied for {prefix}"),
            ));
        }
        let key = normalize_prefix(prefix, false, "mount")?;
        {
            let mut st = write(&self.inner.state);
            let id = st.next_mount_id;
            if let Err(other) = st.mounts.insert(Mount {
                id,
                prefix: key.clone(),
                provider,
            }) {
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    None,
                    format!("mount {key} overlaps {other}"),
                ));
            }
            st.next_mount_id += 1;
        }
        self.reroute_watchers();
        Ok(MountGuard {
            fs: Some(self.clone()),
            prefix: key,
        })
    }
    pub(crate) async fn resolve_policy_url(
        &self,
        m: &Mount,
        url: &Url,
        req: FsPermissionSet,
        op: &str,
        follow_leaf: bool,
    ) -> FsResult<Url> {
        if self.policy.is_none() || !m.provider.supported_ops().realpath {
            return Ok(url.clone());
        }
        let p = m.provider.as_ref();
        let c = if !follow_leaf && let Some((par, leaf, tr)) = split_parent_leaf(url) {
            append_encoded_segments(&canonicalize_for_policy(p, &par).await?, &[leaf], tr)
        } else {
            canonicalize_for_policy(p, url).await?
        };
        self.check_policy(&c, req, op)?;
        Ok(c)
    }
    async fn prep(
        &self,
        url: &Url,
        req: FsPermissionSet,
        chk: fn(SupportedOps) -> bool,
        name: &str,
        fl: bool,
    ) -> FsResult<(Mount, Url)> {
        self.check_policy(url, req, name)?;
        let m = self.route(url)?;
        m.require_op(chk, name, url)?;
        Ok((
            m.clone(),
            self.resolve_policy_url(&m, url, req, name, fl).await?,
        ))
    }
    pub async fn resolve_and_stat(
        &self,
        p: impl Into<PathInput>,
        opts: StatOptions,
    ) -> FsResult<ResolveAndStatResult> {
        let u = self.resolve(p)?;
        let fl = opts.follow || is_trailing_dir(&u);
        let (m, c) = self
            .prep(
                &u,
                FsPermissionSet::READ,
                |o| o.stat,
                "resolve_and_stat",
                fl,
            )
            .await?;
        let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::READ);
        let res = with_conf(s_conf(root), m.provider.resolve_and_stat(c, fl))
            .await
            .map_err(|err| {
                if let (Some(pol), Some(eu)) = (&self.policy, &err.url)
                    && !pol.permits(eu, FsPermissionSet::READ)
                {
                    FsError::intercept_denied(Some(u.clone()), "policy denied resolve_and_stat()")
                } else {
                    err
                }
            })?;
        self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat")?;
        Ok(res)
    }
    fn open_read(
        &self,
        url: &Url,
        range: Option<(Option<i64>, Option<i64>)>,
        if_match: Option<String>,
    ) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
        self.check_policy(url, FsPermissionSet::READ, "read")?;
        let mount = self.route(url)?;
        mount.require_op(|o| o.read, "read", url)?;
        let (ops, caps) = (
            mount.provider.supported_ops(),
            mount.provider.capabilities(),
        );
        let (ver_stat, native) = (
            has_ver_stat(mount.provider.as_ref()),
            if_match.is_some() && caps.conditional.read,
        );
        if if_match.is_some() && !native && !ver_stat {
            return unsup(url, "conditional read not supported");
        }
        let (url, policy) = (url.clone(), self.policy.clone());
        Ok(async move {
            let p = mount.provider.as_ref();
            let url = if let Some(ref pol) = policy
                && ops.realpath
            {
                let c = canonicalize_for_policy(p, &url).await?;
                if !pol.permits(&c, FsPermissionSet::READ) {
                    return Err(FsError::intercept_denied(Some(c), "policy denied read()"));
                }
                c
            } else {
                url
            };
            let root = conf_root(policy.as_deref(), &url, FsPermissionSet::READ);
            let mut st = None;
            if if_match.is_some() && !native {
                let s = with_conf(s_conf(root.clone()), p.stat(url.clone(), true)).await?;
                if let Some(ref exp) = if_match {
                    match_version(&url, Some(&s), exp, &mount.prefix)?;
                }
                st = Some(s);
            }
            let (mut start, mut end) = range.unwrap_or((None, None));
            if caps.range != Some(RangeCapability::Signed)
                && (start.unwrap_or(0) < 0 || end.unwrap_or(0) < 0)
            {
                let s = match st {
                    Some(s) => Some(s),
                    None if ops.stat => with_conf(s_conf(root.clone()), p.stat(url.clone(), true))
                        .await
                        .ok(),
                    None => None,
                };
                if let Some(sz) = s
                    .filter(|s| s.entry_type == EntryType::File)
                    .map(|s| s.size)
                {
                    let (a, b) = clamp_range(start, end, sz);
                    start = Some(a.min(i64::MAX as u64) as i64);
                    end = Some(b.min(i64::MAX as u64) as i64);
                }
            }
            with_conf(
                s_conf(root),
                p.read(
                    url,
                    ReadOptions {
                        start,
                        end,
                        if_match: if native { if_match } else { None },
                    },
                ),
            )
            .await
        })
    }
    pub(crate) async fn write_source(
        &self,
        url: &Url,
        source: WriteSource,
        opts: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.check_policy(url, FsPermissionSet::WRITE, "write")?;
        if opts.exclusive && opts.if_match.is_some() {
            return Err(fserr(
                FsErrorCode::InvalidPath,
                url,
                "cannot combine exclusive and ifMatch",
            ));
        }
        if opts.atomic && opts.append {
            return Err(fserr(
                FsErrorCode::InvalidPath,
                url,
                "cannot combine atomic and append",
            ));
        }
        let mount = self.route(url)?;
        mount.require_op(|o| o.write, "write", url)?;
        let p = mount.provider.as_ref();
        let (caps, ops) = (p.capabilities(), p.supported_ops());
        if opts.append && !caps.append {
            return unsup(url, "append not supported");
        }
        if opts.exclusive && !caps.exclusive {
            return unsup(url, "exclusive write not supported");
        }
        let staged = opts.atomic && !caps.atomic;
        if staged && (opts.exclusive || !caps.exclusive || !ops.rename || !ops.remove) {
            return unsup(url, "atomic write not supported");
        }
        let native = opts.if_match.is_some() && !staged && caps.conditional.write;
        if opts.if_match.is_some() && !native && !has_ver_stat(p) {
            return unsup(url, "conditional write not supported");
        }
        let (bytes, mut stream_opt) = match source {
            WriteSource::Bytes(b) => (Some(b), None),
            WriteSource::Stream(s) => (None, Some(s)),
        };
        let mut take_body = || match &bytes {
            Some(b) => bytes_stream(b.clone()),
            None => stream_opt.take().unwrap_or_else(empty_stream),
        };
        let mut fwd = TransferOptions {
            exclusive: opts.exclusive,
            atomic: opts.atomic && !staged,
            mode: opts.mode,
            if_match: native.then(|| opts.if_match.clone()).flatten(),
            append: opts.append,
            sync: opts.sync,
        };
        let canon = self
            .resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", true)
            .await?;
        if !staged && !(opts.exclusive && ops.realpath) {
            if opts.if_match.is_some() && !native {
                check_ver(p, &mount.prefix, &canon, opts.if_match.as_deref(), true).await?;
                if is_hierarchical(&canon) && canon.path().ends_with('/') {
                    return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
                }
            }
            return with_conf(
                s_conf(conf_root(
                    self.policy.as_deref(),
                    &canon,
                    FsPermissionSet::WRITE,
                )),
                p.write(canon, take_body(), fwd),
            )
            .await;
        }
        let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
        let (dest, stats) =
            match resolve_write_target(&canon, &mount.prefix, p, &owns, staged).await {
                Ok(v) => v,
                Err(err) => {
                    if let Some(ref exp) = opts.if_match
                        && err.code == FsErrorCode::NotFound
                    {
                        match_version(url, None, exp, &mount.prefix)?;
                    }
                    return Err(err);
                }
            };
        self.check_policy(&dest, FsPermissionSet::WRITE, "write")?;
        if let Some(ref exp) = opts.if_match {
            match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
        }
        if (is_hierarchical(&dest) && dest.path().ends_with('/'))
            || stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory)
        {
            return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
        }
        if opts.exclusive && stats.is_some() {
            return Err(fserr(FsErrorCode::AlreadyExists, &dest, "file exists"));
        }
        let dest_root = conf_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE);
        if !staged {
            return with_conf(s_conf(dest_root), p.write(dest, take_body(), fwd)).await;
        }
        if let Some(ref s) = stats {
            if s.entry_type != EntryType::File {
                return unsup(url, format!("cannot replace {:?}", s.entry_type));
            }
            if s.mode.is_some_and(|m| (m & 0o222) == 0) {
                return Err(fserr(
                    FsErrorCode::PermissionDenied,
                    &dest,
                    "permission denied",
                ));
            }
        }
        fwd.exclusive = true;
        fwd.mode = opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
        let mut temp = None;
        let mut temp_root = None;
        for attempt in 0..TEMP_ATTEMPTS {
            let cand = temporary_url(&dest, None)?;
            if !owns(&cand) {
                return unsup(url, "cannot stage in mount");
            }
            let tr = conf_root(self.policy.as_deref(), &cand, FsPermissionSet::WRITE)
                .or_else(|| dest_root.clone());
            match with_conf(
                s_conf(tr.clone()),
                p.write(cand.clone(), take_body(), fwd.clone()),
            )
            .await
            {
                Ok(_) => {
                    temp = Some(cand);
                    temp_root = tr;
                    break;
                }
                Err(e) if e.code == FsErrorCode::AlreadyExists && attempt + 1 < TEMP_ATTEMPTS => {}
                Err(e) => {
                    let _ = with_conf(s_conf(tr), p.remove(cand, false)).await;
                    return Err(e);
                }
            }
        }
        let temp = temp.unwrap();
        let commit: FsResult<WriteResult> = async {
            for r in 0.. {
                if opts.if_match.is_some() {
                    with_conf(
                        s_conf(dest_root.clone()),
                        check_ver(p, &mount.prefix, &dest, opts.if_match.as_deref(), false),
                    )
                    .await?;
                }
                match with_conf(
                    d_conf(temp_root.clone(), dest_root.clone()),
                    p.rename(temp.clone(), dest.clone()),
                )
                .await
                {
                    Ok(()) => return Ok(WriteResult::default()),
                    Err(e) if r < RENAME_RETRIES && e.code == FsErrorCode::Busy => {
                        sleep_ms(20 * (r as u64 + 1)).await
                    }
                    Err(e) => return Err(e),
                }
            }
            unreachable!()
        }
        .await;
        if commit.is_err() {
            let _ = with_conf(s_conf(temp_root), p.remove(temp, false)).await;
        }
        commit
    }
    fn reroute_watchers(&self) {
        let (mut disp, mut conn) = (Vec::new(), Vec::new());
        {
            let mut st = write(&self.inner.state);
            let FsState {
                mounts, watchers, ..
            } = &mut *st;
            watchers.retain(|_, (weak, mid)| {
                let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
                    return false;
                };
                let matched = mounts.match_url(w.url());
                let nid = matched.as_ref().map(|m| m.id);
                if nid == *mid {
                    return true;
                }
                if let Some(old) = w.set_disposer(None) {
                    disp.push(old);
                }
                *mid = nid;
                if let Some(m) = matched {
                    conn.push((w, m));
                }
                true
            });
        }
        disp.into_iter().for_each(|d| d());
        for (w, m) in conn {
            if w.is_closed() {
                continue;
            }
            if let Err(e) = m.require_op(|o| o.watch, "watch", w.url()) {
                w.emit_error(e);
                continue;
            }
            match m.provider.watch(Arc::clone(&w)) {
                Ok(d) => {
                    if let Some(old) = w.set_disposer(Some(d)) {
                        old();
                    }
                }
                Err(e) => w.emit_error(e),
            }
        }
    }
    fn prep_watch(&self, p: impl Into<PathInput>) -> FsResult<(Url, Mount)> {
        let url = self.resolve(p)?;
        self.check_policy(&url, FsPermissionSet::WATCH, "watch")?;
        let mount = self.route(&url)?;
        mount.require_op(|o| o.watch, "watch", &url)?;
        Ok((url, mount))
    }
    fn start_watcher(
        &self,
        mount: &Mount,
        mut url: Url,
        opts: WatchOptions,
    ) -> FsResult<Arc<Watcher>> {
        if self.policy.is_some() && mount.provider.supported_ops().realpath {
            let r = mount.provider.resolve_watch_url(&url).ok_or_else(|| {
                FsError::intercept_denied(Some(url.clone()), "provider missing resolve_watch_url()")
            })??;
            self.check_policy(&r, FsPermissionSet::WATCH, "watch")?;
            url = r;
        }
        let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
        let d = mount.provider.watch(Arc::clone(&w))?;
        if let Some(old) = w.set_disposer(Some(d)) {
            old();
            return Ok(w);
        }
        let id = {
            let mut st = write(&self.inner.state);
            let id = st.next_watcher_id;
            st.next_watcher_id = id.wrapping_add(1);
            st.watchers.insert(id, (Arc::downgrade(&w), Some(mount.id)));
            id
        };
        let wi = Arc::downgrade(&self.inner);
        if let Some(u) = w.set_unregister(Some(Box::new(move || {
            if let Some(i) = wi.upgrade() {
                write(&i.state).watchers.remove(&id);
            }
        }))) {
            u();
        }
        Ok(w)
    }
    pub fn watch(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
        let (url, mount) = self.prep_watch(p)?;
        self.start_watcher(&mount, url, opts)
    }
    pub async fn watch_async(
        &self,
        p: impl Into<PathInput>,
        opts: WatchOptions,
    ) -> FsResult<Arc<Watcher>> {
        let (url, mount) = self.prep_watch(p)?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (fs, url_err) = (self.clone(), url.clone());
            tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts))
                .await
                .map_err(|e| {
                    fserr(
                        FsErrorCode::Unknown,
                        &url_err,
                        format!("watch setup task failed: {e}"),
                    )
                })?
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.start_watcher(&mount, url, opts)
        }
    }
}
