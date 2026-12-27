mod copy;
mod file_ref;
mod walk;

pub use file_ref::{FileRef, OpenedFile, WriteSource};
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub(crate) use walk::{SyncWalkBackend, WalkDriver};

use crate::{
  BoxFuture, ByteStream, CopyOptions, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, FsProvider, FsResult, MkdirOptions, OpContext, OpenOptions,
  PathInput, RangeCapability, ReadOptions, ReadResult, ReaddirEntry, RemoveOptions, ResolveAndOpenResult, ResolveAndStatResult, StatFs, StatOptions, Stats, SupportedOps, WatchOptions, Watcher,
  WriteOptions, WriteResult, bytes_stream,
  entry::{clamp_range, match_version, validate_atomic_target, validate_open_opts, validate_write_opts},
  error::{denied, ensure, fserr, inv_path, not_sup},
  intercept::UrlPrefixTrie,
  path::{
    append_encoded_segments, assert_location, ensure_trailing_slash, is_hierarchical, is_trailing_dir, next_temp_name, normalize_prefix, percent_decode_segment, push_encoded_path, resolve_path,
    split_parent_leaf,
  },
};
use cordis_core::{
  Scoped, Service,
  lock::{read, write},
};
use futures_util::{StreamExt, stream};
use std::{
  collections::HashMap,
  future::Future,
  path::Path,
  sync::{Arc, RwLock, Weak},
};
use url::Url;

pub(crate) const ATOMIC_TEMP_ATTEMPTS: usize = 16;
pub(crate) const ATOMIC_RENAME_RETRIES: usize = 10;
pub(crate) const fn busy_retry_backoff_ms(attempt: usize) -> u64 {
  20 * (attempt as u64 + 1)
}

fn is_dir_url(u: &Url) -> bool {
  is_hierarchical(u) && u.path().ends_with('/')
}
pub(super) fn strip_trailing_slash(url: &Url) -> Url {
  if is_trailing_dir(url) {
    let mut u = url.clone();
    u.set_path(url.path().trim_end_matches('/'));
    u
  } else {
    url.clone()
  }
}
pub(super) fn decoded_leaf(url: &Url, trim_slash: bool) -> String {
  let path = if trim_slash { url.path().trim_end_matches('/') } else { url.path() };
  let raw = path.rsplit('/').next().unwrap_or(if trim_slash { "" } else { path });
  percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
}
fn fast_parent_prefix(url: &Url) -> Option<&str> {
  (is_hierarchical(url) && url.query().is_none() && url.fragment().is_none()).then(|| url.as_str().rfind('/').map(|pos| &url.as_str()[..=pos])).flatten()
}
fn join_sibling_url(url: &Url, fast_par: Option<&str>, name: &str) -> FsResult<Url> {
  if let Some(par) = fast_par {
    let mut s = String::with_capacity(par.len() + name.len());
    s.push_str(par);
    s.push_str(name);
    if let Ok(u) = Url::parse(&s) {
      return Ok(u);
    }
  }
  url.join(name).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e))
}
fn sibling_probe_url(url: &Url) -> FsResult<Url> {
  let name = if url.path().ends_with("/.cordis-000000000000.tmp") { ".cordis-000000000001.tmp" } else { ".cordis-000000000000.tmp" };
  join_sibling_url(url, fast_parent_prefix(url), name)
}
fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
  let leaf = decoded_leaf(url, false);
  let fast_par = fast_parent_prefix(url);
  loop {
    let name = next_temp_name(&leaf);
    let cand = join_sibling_url(url, fast_par, &name)?;
    if occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
      return Ok(cand);
    }
  }
}
pub(super) fn join_child_url(dir: &Url, name: &str) -> FsResult<Url> {
  let b = name.as_bytes();
  if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
    return Err(inv_path(dir, format!("invalid segment: {name:?}")));
  }
  let is_file = dir.scheme() == "file";
  let win_pipe = b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'|';
  if is_file && win_pipe {
    return resolve_path([name], Some(dir));
  }
  let clean = b.iter().all(|&c| c > 0x20 && !matches!(c, b'%' | b'?' | b'#' | b'\\') && c < 0x80);
  if clean {
    let mut out = dir.clone();
    let ok = if let Ok(mut segs) = out.path_segments_mut() {
      segs.pop_if_empty();
      segs.push(name);
      true
    } else {
      false
    };
    if ok {
      return Ok(out);
    }
  }
  let base_path = dir.path().trim_end_matches('/');
  let mut p = String::with_capacity(base_path.len() + 1 + name.len());
  p.push_str(base_path);
  p.push('/');
  push_encoded_path(&mut p, name);
  let mut out = dir.clone();
  out.set_path(&p);
  Ok(out)
}
async fn retry_async<T, E, Fut, W, WFut>(attempts: usize, mut f: impl FnMut() -> Fut, mut on_retry: W) -> Result<T, E>
where
  Fut: Future<Output = Result<T, (E, bool)>>,
  W: FnMut(usize) -> WFut,
  WFut: Future<Output = ()>,
{
  for a in 0..attempts {
    match f().await {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < attempts => on_retry(a).await,
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
async fn retry_temp_alloc_async<T, E, Fut: Future<Output = Result<T, (E, bool)>>>(f: impl FnMut() -> Fut) -> Result<T, E> {
  retry_async(ATOMIC_TEMP_ATTEMPTS, f, |_| std::future::ready(())).await
}
async fn retry_on_busy_async<T, E, Fut: Future<Output = Result<T, (E, bool)>>>(f: impl FnMut() -> Fut) -> Result<T, E> {
  retry_async(ATOMIC_RENAME_RETRIES + 1, f, |r| cordis_core::sleep_ms(busy_retry_backoff_ms(r))).await
}

pub(super) struct MountInner {
  pub(super) id: u64,
  pub(super) prefix: Box<str>,
  pub(super) provider: Arc<dyn FsProvider>,
}
#[derive(Clone)]
pub(super) struct Mount(Arc<MountInner>);
impl std::ops::Deref for Mount {
  type Target = MountInner;
  #[inline]
  fn deref(&self) -> &MountInner {
    &self.0
  }
}
impl Mount {
  fn new(id: u64, prefix: &str, provider: Arc<dyn FsProvider>) -> Self {
    Self(Arc::new(MountInner { id, prefix: Box::from(prefix), provider }))
  }
  fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    ensure(chk(self.provider.supported_ops()), || not_sup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)))
  }
}
#[derive(Default)]
struct MountTable(UrlPrefixTrie<Mount>);
impl MountTable {
  fn match_url_ref(&self, url: &Url) -> Option<&Mount> {
    let (sc, mut best) = (url.scheme(), None);
    self.0.walk_prefixes(sc, url.as_str(), |m| {
      best = Some(m);
      false
    });
    best.or_else(|| self.0.get_scheme(sc)).or(self.0.catch_all.as_ref())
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
      write(&fs.inner.state).mounts.0.remove(&self.prefix);
      fs.reroute_watchers();
    }
  }
}

async fn stat_opt(url: &Url, prov: &dyn FsProvider, follow: bool, ctx: &OpContext) -> FsResult<Option<Stats>> {
  if !prov.supported_ops().stat {
    return Ok(None);
  }
  match prov.stat(url.clone(), follow, ctx).await {
    Ok(s) => Ok(Some(s)),
    Err(e) if e.code == FsErrorCode::NotFound => Ok(None),
    Err(e) => Err(e),
  }
}
async fn resolve_write_target(
  url: &Url, prefix: &str, prov: &dyn FsProvider, owns: &(impl Fn(&Url) -> bool + ?Sized), staged: bool, exclusive: bool, ctx: &OpContext,
) -> FsResult<(Url, Option<Stats>)> {
  let chk = |d: &Url| ensure(!staged || is_hierarchical(d), || not_sup(url, format!("cannot stage beside {d}")));
  if is_dir_url(url) {
    return Ok((url.clone(), None));
  }
  let stats = stat_opt(url, prov, false, ctx).await?;
  let parents = is_hierarchical(url) && !prefix.is_empty() && url.as_str().len() > prefix.len() && url.as_str()[prefix.len()..].contains('/');
  if !prov.supported_ops().realpath || (exclusive && stats.is_some()) || (!parents && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink)) {
    chk(url)?;
    return Ok((url.clone(), stats));
  }
  let mut dest = prov.realpath(url.clone(), ctx).await?.url;
  if !owns(&dest)
    && !prefix.is_empty()
    && !prefix.ends_with(':')
    && let Ok(pu) = Url::parse(prefix)
    && pu.path() != "/"
  {
    let base = prov.realpath(pu.clone(), ctx).await?.url;
    let b = base.as_str().trim_end_matches('/');
    if dest.as_str() == b {
      dest = pu;
    } else if let Some(r) = dest.as_str().strip_prefix(b).and_then(|s| s.strip_prefix('/'))
      && let Ok(u) = Url::parse(&format!("{prefix}{r}"))
    {
      dest = u;
    }
  }
  ensure(owns(&dest), || fserr(FsErrorCode::CrossesDevices, url, format!("cross-mount write {url} -> {dest}")))?;
  if is_dir_url(&dest) {
    return Ok((dest, None));
  }
  chk(&dest)?;
  Ok((dest.clone(), stat_opt(&dest, prov, false, ctx).await?))
}

fn op_ctx(root: Option<Arc<Path>>) -> OpContext {
  OpContext::from_arcs(root, None)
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
  ensure(is_hierarchical(&url), || inv_path(&url, format!("invalid base URL {url}")))?;
  url.set_query(None);
  url.set_fragment(None);
  ensure_trailing_slash(&mut url);
  assert_location(&url).map(|()| url)
}
fn has_ver_stat(p: &dyn FsProvider) -> bool {
  p.capabilities().conditional.stat && p.supported_ops().stat
}
fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
  match String::from_utf8(bytes) {
    Ok(mut t) => {
      if t.starts_with('\u{FEFF}') {
        t.drain(..3);
      }
      t
    }
    Err(e) => String::from_utf8_lossy(e.as_bytes()).trim_start_matches('\u{FEFF}').to_owned(),
  }
}
fn conf_root(policy: Option<&FsPolicy>, url: &Url, report_url: &Url, req: FsPermissionSet, op: &str) -> FsResult<Option<Arc<Path>>> {
  let Some(pol) = policy else { return Ok(None) };
  let deny = || denied(report_url, format!("policy denied {op}() for {report_url}"));
  #[cfg(not(target_arch = "wasm32"))]
  {
    pol.check_and_confinement_path(url, req).map_err(|()| deny())
  }
  #[cfg(target_arch = "wasm32")]
  {
    ensure(pol.permits(url, req), deny)?;
    Ok(None)
  }
}
fn append_resolved_suffix(mut base: Url, mut suf: Vec<String>, tr: bool) -> Url {
  if suf.is_empty() {
    if tr && is_hierarchical(&base) {
      ensure_trailing_slash(&mut base);
    }
    base
  } else {
    suf.reverse();
    append_encoded_segments(&base, &suf, tr)
  }
}
pub(super) async fn resolve_parent_popping<F, Fut>(url: &Url, can_pop: impl Fn(&FsError) -> bool, mut resolve: F) -> FsResult<Url>
where
  F: FnMut(Url) -> Fut,
  Fut: Future<Output = FsResult<Url>>,
{
  let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
  loop {
    match resolve(cur.clone()).await {
      Ok(base) => return Ok(append_resolved_suffix(base, suf, tr)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) && can_pop(&e) => {
        let Some((par, leaf, _)) = split_parent_leaf(&cur) else { return Ok(append_resolved_suffix(cur, suf, tr)) };
        suf.push(leaf);
        cur = par;
      }
      Err(e) => return Err(e),
    }
  }
}
async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url, pol: &FsPolicy, req: FsPermissionSet, ctx: &OpContext) -> FsResult<Url> {
  if !p.supported_ops().realpath {
    return Ok(url.clone());
  }
  if let Some(res) = p.resolve_policy_url(url.clone(), ctx).await {
    return res;
  }
  resolve_parent_popping(url, |e| e.url.as_deref().is_none_or(|eu| pol.permits(eu, req)), |u| async move { p.realpath(u, ctx).await.map(|r| r.url) }).await
}
fn redact_err_any(policy: Option<&FsPolicy>, mut err: FsError, allowed: &[(&Url, FsPermissionSet)], op: &str) -> FsError {
  let Some(pol) = policy else { return err };
  let primary = allowed[0].0;
  if let Some(ref eu) = err.url
    && !allowed.iter().any(|&(_, req)| pol.permits(eu, req))
  {
    return denied(primary, format!("policy denied {op}()"));
  }
  if err.code == FsErrorCode::InterceptDenied {
    err.url = Some(Box::new(err.url.as_deref().and_then(|eu| allowed.iter().find(|&&(u, _)| u == eu).map(|&(u, _)| u)).unwrap_or(primary).clone()));
  }
  err
}
async fn resolve_policy_url_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
  let Some(pol) = policy.filter(|_| m.provider.supported_ops().realpath) else { return Ok(url.clone()) };
  let (p, map_err) = (m.provider.as_ref(), |e: FsError| redact_err_any(Some(pol), e, &[(url, req)], op));
  let c = if !follow_leaf
    && let Some((par, leaf, tr)) = split_parent_leaf(url)
    && pol.permits(&par, req)
  {
    let ctx = op_ctx(conf_root(Some(pol), &par, url, req, op)?);
    append_encoded_segments(&canonicalize_for_policy(p, &par, pol, req, &ctx).await.map_err(map_err)?, &[leaf], tr)
  } else {
    let ctx = op_ctx(conf_root(Some(pol), url, url, req, op)?);
    canonicalize_for_policy(p, url, pol, req, &ctx).await.map_err(map_err)?
  };
  ensure(pol.permits(&c, req), || denied(url, format!("policy denied {op}() for {url}")))?;
  Ok(c)
}
async fn resolve_target_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, fl: bool) -> FsResult<(Url, OpContext)> {
  if m.provider.capabilities().local_confinement
    && let Some(root) = conf_root(policy, url, url, req, op)?
  {
    return Ok((url.clone(), OpContext::from_arcs(Some(root), None)));
  }
  let c = resolve_policy_url_with(policy, m, url, req, op, fl).await?;
  Ok((c.clone(), op_ctx(conf_root(policy, &c, url, req, op)?)))
}
async fn check_ver(prov: &dyn FsProvider, pref: &str, dest: &Url, exp: Option<&str>, follow: bool, ctx: &OpContext) -> FsResult<()> {
  match exp {
    Some(exp) => match_version(dest, stat_opt(dest, prov, follow, ctx).await?.as_ref(), exp, pref),
    None => Ok(()),
  }
}

macro_rules! fwd_fs_ops {
  ($(pub async fn $name:ident(&$this:ident, $p:ident: impl Into<PathInput> $(, $arg:ident: $ty:ty)*) -> FsResult<$ret:ty> => $body:expr;)*) => {
    $(pub async fn $name(&$this, $p: impl Into<PathInput> $(, $arg: $ty)*) -> FsResult<$ret> { $body })*
  };
}

impl Fs {
  fn from_base(base_url: Option<Url>) -> Self {
    let st = FsState { next_mount_id: 1, next_watcher_id: 1, mounts: MountTable::default(), watchers: HashMap::new() };
    Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
  }
  pub fn new() -> Self {
    Self::from_base(None)
  }
  pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
    Ok(Self::from_base(Some(norm_base(resolve_path(base, None)?)?)))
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
  fn match_mount(&self, url: &Url) -> Option<Mount> {
    read(&self.inner.state).mounts.match_url_ref(url).cloned()
  }
  pub(super) fn has_submounts(&self, url: &Url) -> bool {
    read(&self.inner.state).mounts.0.has_descendant(url)
  }
  fn route(&self, url: &Url) -> FsResult<Mount> {
    self.match_mount(url).ok_or_else(|| fserr(FsErrorCode::NoProvider, url, format!("no provider for {url}")))
  }
  fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
    ensure(self.policy.as_ref().is_none_or(|p| p.permits(url, req)), || denied(url, format!("policy denied {op}() for {url}")))
  }
  fn route_op(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str) -> FsResult<Mount> {
    self.check_policy(url, req, op)?;
    let mount = self.route(url)?;
    mount.require_op(chk, op, url)?;
    Ok(mount)
  }
  fn route_pair(&self, from: &Url, sp: FsPermissionSet, to: &Url, dp: FsPermissionSet, op: &str) -> FsResult<(Mount, Mount)> {
    self.check_policy(from, sp, op)?;
    self.check_policy(to, dp, op)?;
    Ok((self.route(from)?, self.route(to)?))
  }
  fn redact_err(&self, err: FsError, req: &Url, perm: FsPermissionSet, op: &str) -> FsError {
    redact_err_any(self.policy.as_deref(), err, &[(req, perm)], op)
  }
  pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = resolve_path(p, self.base_url())?;
    assert_location(&u).map(|()| u)
  }
  pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef::new(self.clone(), self.resolve(p)?))
  }
  pub async fn open(&self, p: impl Into<PathInput>, opts: OpenOptions) -> FsResult<OpenedFile> {
    let url = self.resolve(p)?;
    let req = if opts.read { FsPermissionSet::READ } else { FsPermissionSet::NONE } | if opts.wants_write() { FsPermissionSet::WRITE } else { FsPermissionSet::NONE };
    ensure(!req.is_empty(), || inv_path(&url, "open requires at least one of read, write, or append"))?;
    let (m, c, ctx) = self.prep_confined(&url, req, |o| o.open, "open", !opts.create_new).await?;
    validate_open_opts(&opts, &url)?;
    let (can_read, can_write, append) = (opts.read, opts.write || opts.append, opts.append);
    let handle = m.provider.open(c, opts, &ctx).await.map_err(|e| self.redact_err(e, &url, req, "open"))?;
    Ok(OpenedFile::new(url, handle, can_read, can_write, append))
  }
  pub async fn scope<F: FnOnce(Fs) -> Fut, Fut: Future<Output = T>, T>(&self, f: F) -> T {
    f(self.clone()).await
  }
  fwd_fs_ops! {
    pub async fn read_bytes(&self, p: impl Into<PathInput>) -> FsResult<Vec<u8>> => self.run_op(p, FsPermissionSet::READ, |o| o.read, "read", true, |p, c, ctx| p.read_bytes(c, ctx)).await;
    pub async fn read_text(&self, p: impl Into<PathInput>) -> FsResult<String> => Ok(decode_utf8_strip_bom(self.read_bytes(p).await?));
    pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>) -> FsResult<WriteResult> => self.write_file_with(p, d, WriteOptions::default()).await;
    pub async fn write_file_with(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> => self.write_source(self.resolve(p)?, d.into(), o).await;
    pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> => self.run_op(p, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true, |p, c, ctx| p.set_permissions(c, mode, ctx)).await;
    pub async fn truncate(&self, p: impl Into<PathInput>, len: u64) -> FsResult<()> => self.run_op(p, FsPermissionSet::WRITE, |o| o.truncate, "truncate", true, |p, c, ctx| p.truncate(c, len, ctx)).await;
    pub async fn set_times(&self, p: impl Into<PathInput>, times: FileTimes) -> FsResult<()> => self.run_op(p, FsPermissionSet::WRITE, |o| o.set_times, "set_times", true, |p, c, ctx| p.set_times(c, times, ctx)).await;
    pub async fn mkdir(&self, p: impl Into<PathInput>) -> FsResult<()> => self.mkdir_with(p, MkdirOptions::default()).await;
    pub async fn mkdir_all(&self, p: impl Into<PathInput>) -> FsResult<()> => self.mkdir_with(p, MkdirOptions { recursive: true }).await;
    pub async fn mkdir_with(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> => self.run_op(p, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true, |p, c, ctx| p.mkdir(c, opts.recursive, ctx)).await;
    pub async fn remove(&self, p: impl Into<PathInput>) -> FsResult<()> => self.remove_with(p, RemoveOptions::default()).await;
    pub async fn remove_all(&self, p: impl Into<PathInput>) -> FsResult<()> => self.remove_with(p, RemoveOptions { recursive: true, force: false }).await;
    pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> => self.run_op(p, FsPermissionSet::READ, |o| o.read_link, "read_link", false, |p, c, ctx| p.read_link(c, ctx)).await;
    pub async fn stat(&self, p: impl Into<PathInput>) -> FsResult<Stats> => self.stat_with(p, StatOptions::default()).await;
    pub async fn lstat(&self, p: impl Into<PathInput>) -> FsResult<Stats> => self.stat_with(p, StatOptions { follow: false }).await;
    pub async fn statfs(&self, p: impl Into<PathInput>) -> FsResult<StatFs> => self.run_op(p, FsPermissionSet::READ, |o| o.statfs, "statfs", true, |p, c, ctx| p.statfs(c, ctx)).await;
    pub async fn resolve_and_stat(&self, p: impl Into<PathInput>) -> FsResult<ResolveAndStatResult> => self.resolve_and_stat_with(p, StatOptions::default()).await;
    pub async fn readdir_stream(&self, p: impl Into<PathInput>) -> FsResult<DirEntryStream> => self.readdir_stream_resolved(self.resolve_dir(p)?).await;
    pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> => Ok(self.readdir_all_resolved(self.resolve_dir(p)?).await?.into_iter().map(|e| ReaddirEntry { name: e.name, entry_type: e.entry_type }).collect());
  }
  fn resolve_dir(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let mut dir_url = self.resolve(p)?;
    ensure(is_hierarchical(&dir_url), || inv_path(&dir_url, format!("non-hierarchical {dir_url}")))?;
    ensure_trailing_slash(&mut dir_url);
    Ok(dir_url)
  }
  fn read_stream(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<ByteStream> {
    let open = self.open_read(u, range, im)?;
    Ok(Box::pin(stream::once(open).flat_map(|r| match r {
      Ok(rd) => rd.stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    })))
  }
  async fn prep_confined(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, name: &str, fl: bool) -> FsResult<(Mount, Url, OpContext)> {
    let Some(pol) = self.policy.as_deref() else {
      let m = self.route(url)?;
      m.require_op(chk, name, url)?;
      return Ok((m, url.clone(), OpContext::unconfined()));
    };
    let fast_root = conf_root(Some(pol), url, url, req, name)?;
    let m = self.route(url)?;
    m.require_op(chk, name, url)?;
    if m.provider.capabilities().local_confinement
      && let Some(root) = fast_root
    {
      return Ok((m, url.clone(), op_ctx(Some(root))));
    }
    let c = resolve_policy_url_with(Some(pol), &m, url, req, name, fl).await?;
    Ok((m, c.clone(), op_ctx(conf_root(Some(pol), &c, url, req, name)?)))
  }
  async fn run_op_resolved<T>(
    &self, u: Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str, fl: bool, f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, &'a OpContext) -> BoxFuture<'a, FsResult<T>>,
  ) -> FsResult<T> {
    if self.policy.is_none() {
      let m = self.route(&u)?;
      m.require_op(chk, op, &u)?;
      return f(m.provider.as_ref(), u, &OpContext::unconfined()).await;
    }
    let (m, c, ctx) = self.prep_confined(&u, req, chk, op, fl).await?;
    f(m.provider.as_ref(), c, &ctx).await.map_err(|e| self.redact_err(e, &u, req, op))
  }
  async fn run_op<T>(
    &self, p: impl Into<PathInput>, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str, fl: bool,
    f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, &'a OpContext) -> BoxFuture<'a, FsResult<T>>,
  ) -> FsResult<T> {
    let u = self.resolve(p)?;
    self.run_op_resolved(u, req, chk, op, fl, f).await
  }
  pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
    let pu = self.resolve(prefix)?;
    ensure(is_hierarchical(&pu), || inv_path(&pu, format!("non-hierarchical {pu}")))?;
    let (parent, leaf) = if pu.path().ends_with('/') {
      (pu, String::new())
    } else {
      let (par, leaf, _) = split_parent_leaf(&pu).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}")))?;
      (par, leaf)
    };
    let (m, mut rp, _) = self.prep_confined(&parent, FsPermissionSet::WRITE, |o| o.mkdir, "mkdtemp", true).await?;
    ensure_trailing_slash(&mut rp);
    retry_temp_alloc_async(|| {
      let (parent, rp, leaf, m) = (&parent, &rp, &leaf, &m);
      async move {
        let tmp = next_temp_name("");
        let seg = format!("{leaf}{}", &tmp[8..20]);
        let cand_req = append_encoded_segments(parent, std::slice::from_ref(&seg), true);
        self.check_policy(&cand_req, FsPermissionSet::WRITE, "mkdtemp").map_err(|e| (e, false))?;
        let cand = append_encoded_segments(rp, std::slice::from_ref(&seg), true);
        let ctx = op_ctx(conf_root(self.policy.as_deref(), &cand, &cand_req, FsPermissionSet::WRITE, "mkdtemp").map_err(|e| (e, false))?);
        m.provider.mkdir(cand.clone(), false, &ctx).await.map(|()| cand).map_err(|e| {
          let retry = e.code == FsErrorCode::AlreadyExists;
          (self.redact_err(e, &cand_req, FsPermissionSet::WRITE, "mkdtemp"), retry)
        })
      }
    })
    .await
  }
  pub async fn remove_with(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    match self.run_op(p, FsPermissionSet::WRITE, |o| o.remove, "remove", false, |p, c, ctx| p.remove(c, opts.recursive, ctx)).await {
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      other => other,
    }
  }
  async fn run_same_mount_pair(
    &self, sm: &Mount, (from, sp): (&Url, FsPermissionSet), (to, dp): (&Url, FsPermissionSet), chk: fn(SupportedOps) -> bool, op: &str,
    f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, Url, &'a OpContext) -> BoxFuture<'a, FsResult<()>>,
  ) -> FsResult<()> {
    sm.require_op(chk, op, from)?;
    let (cf, ct, ctx) = self.prep_pair((sm, from, sp), (sm, to, dp), op, (false, false)).await?;
    f(sm.provider.as_ref(), cf, ct, &ctx).await.map_err(|e| redact_err_any(self.policy.as_deref(), e, &[(from, sp), (to, dp)], op))
  }
  async fn check_containment(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount, op: &str) -> FsResult<()> {
    ensure(!Self::is_same_or_descendant(from, to), || inv_path(to, format!("cannot {op} {from} into {to}")))?;
    if sm.provider.supported_ops().realpath || dm.provider.supported_ops().realpath {
      let (sc, dc) = (self.resolve_for_containment(from).await, self.resolve_for_containment(to).await);
      ensure(!Self::is_same_or_descendant(&sc, &dc), || inv_path(to, format!("cannot {op} {from} into {to}")))?;
    }
    Ok(())
  }
  pub async fn hard_link(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let src_perms = FsPermissionSet::READ | FsPermissionSet::WRITE;
    let (sm, dm) = self.route_pair(&from, src_perms, &to, FsPermissionSet::WRITE, "hard_link")?;
    ensure(sm.id == dm.id, || fserr(FsErrorCode::CrossesDevices, &from, format!("cross-mount hard_link {from} -> {to}")))?;
    self.run_same_mount_pair(&sm, (&from, src_perms), (&to, FsPermissionSet::WRITE), |o| o.hard_link, "hard_link", |p, cf, ct, ctx| p.hard_link(cf, ct, ctx)).await
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let (target, u) = (target.into(), self.resolve(link)?);
    ensure(!target.is_empty(), || inv_path(&u, "empty symlink target"))?;
    let m = self.route_op(&u, FsPermissionSet::WRITE, |o| o.symlink, "symlink")?;
    let c = resolve_policy_url_with(self.policy.as_deref(), &m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let ctx = op_ctx(conf_root(self.policy.as_deref(), &c, &u, FsPermissionSet::WRITE, "symlink")?);
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      self.check_policy(&resolve_path(target.as_str(), Some(&parent))?, FsPermissionSet::READ, "symlink")?;
    }
    m.provider.symlink(target, c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let (sm, dm) = self.route_pair(&from, FsPermissionSet::WRITE, &to, FsPermissionSet::WRITE, "rename")?;
    if sm.id != dm.id {
      self.check_policy(&from, FsPermissionSet::READ, "rename")?;
      let src_type = if sm.provider.supported_ops().stat { Some(self.lstat(&strip_trailing_slash(&from)).await?.entry_type) } else { None };
      let is_dir = src_type == Some(EntryType::Directory);
      ensure(!((is_trailing_dir(&from) || is_trailing_dir(&to)) && src_type.is_some_and(|et| et != EntryType::Directory)), || {
        fserr(FsErrorCode::NotADirectory, if is_trailing_dir(&from) { &from } else { &to }, "expected dir")
      })?;
      let mut existing_empty_dir = false;
      if is_dir {
        self.check_containment(&from, &to, &sm, &dm, "rename").await?;
        if dm.provider.supported_ops().stat {
          match self.lstat_dest(&dm, &strip_trailing_slash(&to), "rename").await {
            Ok(st) if st.entry_type == EntryType::Directory => {
              let mut entries = self.readdir_stream(&to).await?;
              ensure(entries.next().await.transpose()?.is_none(), || fserr(FsErrorCode::DirectoryNotEmpty, &to, "directory not empty"))?;
              existing_empty_dir = true;
            }
            Ok(_) => return Err(fserr(FsErrorCode::NotADirectory, &to, "not a directory")),
            Err(e) if e.code == FsErrorCode::NotFound => {}
            Err(e) => return Err(e),
          }
        }
      }
      let target_absent = !is_dir && self.target_is_absent(&dm, &to, "rename").await;
      let copy_opts = if existing_empty_dir { CopyOptions { recursive: true, ..CopyOptions::default() } } else { CopyOptions::default() };
      let (copy_res, created_dir) = self.copy_tree_tracked(from.clone(), to.clone(), copy_opts).await;
      let res = match copy_res {
        Ok(_) => self.remove_with(&from, RemoveOptions { recursive: is_dir, force: false }).await,
        Err(err) => Err(err),
      };
      if res.is_err() {
        if created_dir || target_absent {
          let _ = self.remove_with(&to, RemoveOptions { recursive: is_dir, force: true }).await;
        } else if existing_empty_dir {
          self.clear_dir_children(&to).await;
        }
      }
      return res;
    }
    self.run_same_mount_pair(&sm, (&from, FsPermissionSet::WRITE), (&to, FsPermissionSet::WRITE), |o| o.rename, "rename", |p, cf, ct, ctx| p.rename(cf, ct, ctx)).await
  }
  pub async fn stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    self.run_op_resolved(u, FsPermissionSet::READ, |o| o.stat, "stat", fl, |p, c, ctx| p.stat(c, opts.follow, ctx)).await
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p).await {
      Ok(_) => Ok(true),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
      Err(e) => Err(e),
    }
  }
  pub(super) async fn readdir_stream_resolved(&self, dir_url: Url) -> FsResult<DirEntryStream> {
    self.run_op_resolved(dir_url, FsPermissionSet::READ, |o| o.readdir, "readdir", true, |p, c, ctx| p.readdir(c, ctx)).await
  }
  pub(super) async fn readdir_all_resolved(&self, dir_url: Url) -> FsResult<Vec<crate::DirEntry>> {
    self.run_op_resolved(dir_url, FsPermissionSet::READ, |o| o.readdir, "readdir", true, |p, c, ctx| p.readdir_all(c, ctx)).await
  }
  pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = self.resolve(p)?;
    self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
    let m = self.route(&u)?;
    if !m.provider.supported_ops().realpath {
      return Ok(u);
    }
    let (c, ctx) = resolve_target_with(self.policy.as_deref(), &m, &u, FsPermissionSet::READ, "realpath", true).await?;
    let r = m.provider.realpath(c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
    self.check_policy(&r, FsPermissionSet::READ, "realpath").map(|()| r)
  }
  pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
    let base_url = intercept.base_url().map(|u| norm_base(u.clone())).transpose()?.or_else(|| self.base_url.clone());
    let merged = self.policy.as_ref().map_or(intercept.clone(), |e| e.intercept().intersect(&intercept));
    let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
    Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
  }
  pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
    ensure(self.policy.is_none(), || FsError::intercept_denied(None, format!("mount denied for {prefix}")))?;
    let key = normalize_prefix(prefix, false, "mount")?;
    {
      let mut st = write(&self.inner.state);
      let id = st.next_mount_id;
      st.mounts
        .0
        .insert_unique(&key, Mount::new(id, &key, provider))
        .map_err(|e| FsError::new(FsErrorCode::AlreadyExists, None, format!("mount {key} overlaps {}", e.map_or(key.as_str(), |o| &o.prefix))))?;
      st.next_mount_id += 1;
    }
    self.reroute_watchers();
    Ok(MountGuard { fs: Some(self.clone()), prefix: key })
  }
  pub async fn resolve_and_stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let res = self.run_op_resolved(u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl, |p, c, ctx| p.resolve_and_stat(c, fl, ctx)).await?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat").map(|()| res)
  }
  async fn run_resolve_batch<T>(
    &self, urls: &[Url], opts: StatOptions, op: &str, need_read: bool, url_of: impl Fn(&T) -> &Url,
    run: impl for<'a> Fn(&'a dyn FsProvider, &'a [Url], &'a OpContext) -> BoxFuture<'a, Vec<FsResult<T>>>,
  ) -> FsResult<Vec<FsResult<T>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    let mut runs: Vec<(Mount, Option<Arc<Path>>, usize, usize)> = Vec::new();
    {
      let st = read(&self.inner.state);
      for (idx, u) in urls.iter().enumerate() {
        assert_location(u)?;
        let root = conf_root(self.policy.as_deref(), u, u, FsPermissionSet::READ, op)?;
        let m = st.mounts.match_url_ref(u).ok_or_else(|| fserr(FsErrorCode::NoProvider, u, format!("no provider for {u}")))?;
        m.require_op(|o| o.stat, op, u)?;
        if need_read {
          m.require_op(|o| o.read, op, u)?;
        }
        if let Some(last) = runs.last_mut()
          && last.0.id == m.id
          && last.1 == root
        {
          last.3 = idx + 1;
        } else {
          runs.push((m.clone(), root, idx, idx + 1));
        }
      }
    }
    let check = |item: Option<FsResult<T>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(url_of(&r), FsPermissionSet::READ, op).map(|()| r),
      Some(Err(e)) => Err(self.redact_err(e, u, FsPermissionSet::READ, op)),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let mut out = Vec::with_capacity(urls.len());
    for (m, root, start, end) in runs {
      let slice = &urls[start..end];
      if self.policy.is_some() && m.provider.supported_ops().realpath && (root.is_none() || !m.provider.capabilities().local_confinement) {
        let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
        for u in slice {
          pre.push(resolve_policy_url_with(self.policy.as_deref(), &m, u, FsPermissionSet::READ, op, opts.follow || is_trailing_dir(u)).await.map(|c| dispatch.push(c)));
        }
        let mut batch = if dispatch.is_empty() { Vec::new() } else { run(m.provider.as_ref(), &dispatch, &op_ctx(root)).await }.into_iter();
        out.extend(slice.iter().zip(pre).map(|(u, p)| p.and_then(|()| check(batch.next(), u))));
      } else {
        let mut batch = run(m.provider.as_ref(), slice, &op_ctx(root)).await.into_iter();
        out.extend(slice.iter().map(|u| check(batch.next(), u)));
      }
    }
    Ok(out)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    self.run_resolve_batch(urls, opts, "resolve_and_stat_batch", false, |r: &ResolveAndStatResult| &r.url, |p, s, ctx| p.resolve_and_stat_batch(s, opts, ctx)).await
  }
  pub async fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize) -> FsResult<Vec<FsResult<ResolveAndOpenResult>>> {
    self.run_resolve_batch(urls, opts, "resolve_and_open_batch", inline_limit > 0, |r: &ResolveAndOpenResult| &r.url, |p, s, ctx| p.resolve_and_open_batch(s, opts, inline_limit, ctx)).await
  }
  fn open_read(&self, url: &Url, range: Option<(Option<i64>, Option<i64>)>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    let mount = self.route_op(url, FsPermissionSet::READ, |o| o.read, "read")?;
    let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
    let native = if_match.is_some() && caps.conditional.read;
    ensure(if_match.is_none() || native || has_ver_stat(mount.provider.as_ref()), || not_sup(url, "conditional read not supported"))?;
    let (req_url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let p = mount.provider.as_ref();
      let (url, ctx) = resolve_target_with(policy.as_deref(), &mount, &req_url, FsPermissionSet::READ, "read", true).await?;
      let st = if let Some(ref exp) = if_match
        && !native
      {
        let s = p.stat(url.clone(), true, &ctx).await.map_err(|e| redact_err_any(policy.as_deref(), e, &[(&req_url, FsPermissionSet::READ)], "read"))?;
        match_version(&url, Some(&s), exp, &mount.prefix)?;
        Some(s)
      } else {
        None
      };
      let (mut start, mut end) = range.unwrap_or((None, None));
      if caps.range != Some(RangeCapability::Signed) && (start.unwrap_or(0) < 0 || end.unwrap_or(0) < 0) {
        let s = match st {
          Some(s) => Some(s),
          None if ops.stat => p.stat(url.clone(), true, &ctx).await.ok(),
          None => None,
        };
        if let Some(sz) = s.filter(|s| s.entry_type == EntryType::File).map(|s| s.size) {
          let (a, b) = clamp_range(start, end, sz);
          (start, end) = (Some(a.min(i64::MAX as u64) as i64), Some(b.min(i64::MAX as u64) as i64));
        }
      }
      p.read(url, ReadOptions { start, end, if_match: if native { if_match } else { None } }, &ctx)
        .await
        .map_err(|e| redact_err_any(policy.as_deref(), e, &[(&req_url, FsPermissionSet::READ)], "read"))
    })
  }
  async fn write_source(&self, url: Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
    let fast_root = conf_root(self.policy.as_deref(), &url, &url, FsPermissionSet::WRITE, "write")?;
    validate_write_opts(&opts, &url)?;
    let mount = self.route(&url)?;
    mount.require_op(|o| o.write, "write", &url)?;
    let (p, caps, ops) = (mount.provider.as_ref(), mount.provider.capabilities(), mount.provider.supported_ops());
    ensure(!opts.append || caps.append, || not_sup(&url, "append not supported"))?;
    ensure(!opts.exclusive || caps.exclusive, || not_sup(&url, "exclusive write not supported"))?;
    let staged = opts.atomic && !caps.atomic;
    ensure(!staged || (!opts.exclusive && caps.exclusive && ops.rename && ops.remove), || not_sup(&url, "atomic write not supported"))?;
    let native = opts.if_match.is_some() && !staged && caps.conditional.write;
    ensure(opts.if_match.is_none() || native || has_ver_stat(p), || not_sup(&url, "conditional write not supported"))?;
    let if_match = opts.if_match;
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: if native { if_match.clone() } else { None }, ..opts };
    let dispatch_write = |dest: Url, src: WriteSource, opts: WriteOptions, ctx: &OpContext| match src {
      WriteSource::Bytes(b) => p.write_bytes(dest, b, opts, ctx),
      WriteSource::Stream(s) => p.write(dest, s, opts, ctx),
    };
    if self.policy.is_none() && !staged && (p.is_confined() || !(opts.exclusive && ops.realpath)) && (if_match.is_none() || native) {
      return dispatch_write(url, source, fwd, &OpContext::unconfined()).await;
    }
    let url = &url;
    let redact = |e| self.redact_err(e, url, FsPermissionSet::WRITE, "write");
    let conf = |target: &Url| conf_root(self.policy.as_deref(), target, url, FsPermissionSet::WRITE, "write");
    if !staged && caps.local_confinement && self.policy.is_some() {
      let root = if opts.atomic {
        ensure(!is_dir_url(url), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
        conf(&sibling_probe_url(url)?)?
      } else {
        fast_root
      };
      if let Some(root) = root {
        return dispatch_write(url.clone(), source, fwd, &op_ctx(Some(root))).await.map_err(redact);
      }
    }
    let canon = resolve_policy_url_with(self.policy.as_deref(), &mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf(&canon)?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, if_match.as_deref(), true, &canon_ctx).await.map_err(redact)?;
        ensure(!is_dir_url(&canon), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
      }
      return dispatch_write(canon, source, fwd, &canon_ctx).await.map_err(redact);
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx)
      .await
      .map_err(|err| if err.code == FsErrorCode::NotFound && if_match.is_some() { fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")) } else { redact(err) })?;
    let dest_root = conf(&dest)?;
    if let Some(ref exp) = if_match {
      match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
    }
    ensure(!is_dir_url(&dest) && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Directory), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
    ensure(!(opts.exclusive && stats.is_some()), || fserr(FsErrorCode::AlreadyExists, &dest, "file exists"))?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return dispatch_write(dest, source, fwd, &dest_ctx).await.map_err(redact);
    }
    validate_atomic_target(stats.as_ref(), url, &dest, opts.exclusive)?;
    (fwd.exclusive, fwd.mode) = (true, opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)));
    let mut src_opt = Some(source);
    let (temp, temp_root) = retry_temp_alloc_async(|| {
      let next_src = match src_opt.take() {
        Some(WriteSource::Bytes(b)) => {
          let s = bytes_stream(b.clone());
          src_opt = Some(WriteSource::Bytes(b));
          Some((s, true))
        }
        Some(WriteSource::Stream(s)) => Some((s, false)),
        None => None,
      };
      let (dest, fwd, owns, redact, conf) = (&dest, &fwd, &owns, &redact, &conf);
      async move {
        let cand = temporary_url(dest, None).map_err(|e| (e, false))?;
        ensure(owns(&cand), || not_sup(url, "cannot stage in mount")).map_err(|e| (e, false))?;
        let tr = conf(&cand).map_err(|e| (e, false))?;
        let tr_ctx = op_ctx(tr.clone());
        let Some((stream, can_retry)) = next_src else { return Err((fserr(FsErrorCode::AlreadyExists, url, "failed to allocate temporary file"), false)) };
        match p.write(cand.clone(), stream, fwd.clone(), &tr_ctx).await {
          Ok(_) => Ok((cand, tr)),
          Err(e) if e.code == FsErrorCode::AlreadyExists && can_retry => Err((redact(e), true)),
          Err(e) => {
            if e.code != FsErrorCode::AlreadyExists {
              let _ = p.remove(cand, false, &tr_ctx).await;
            }
            Err((redact(e), false))
          }
        }
      }
    })
    .await?;
    let rename_ctx = OpContext::from_arcs(temp_root.clone(), dest_root);
    let commit = retry_on_busy_async(|| {
      let (mount, dest, temp, if_match, dest_ctx, rename_ctx) = (&mount, &dest, &temp, &if_match, &dest_ctx, &rename_ctx);
      async move {
        check_ver(p, &mount.prefix, dest, if_match.as_deref(), false, dest_ctx).await.map_err(|e| (e, false))?;
        p.rename(temp.clone(), dest.clone(), rename_ctx).await.map(|()| WriteResult::default()).map_err(|e| {
          let busy = e.code == FsErrorCode::Busy;
          (e, busy)
        })
      }
    })
    .await;
    if commit.is_err() {
      let _ = p.remove(temp, false, &op_ctx(temp_root)).await;
    }
    commit.map_err(redact)
  }
  fn resolve_watch_for_mount(mount: &Mount, url: &Url, policy: Option<&FsPolicy>) -> FsResult<Url> {
    if let Some(pol) = policy {
      ensure(pol.permits(url, FsPermissionSet::WATCH), || denied(url, format!("policy denied watch() for {url}")))?;
    }
    mount.require_op(|o| o.watch, "watch", url)?;
    if (policy.is_some() || mount.provider.is_confined()) && mount.provider.supported_ops().realpath {
      let r = mount
        .provider
        .resolve_watch_url_with_policy(url, policy)
        .ok_or_else(|| denied(url, "provider missing resolve_watch_url()"))?
        .map_err(|e| redact_err_any(policy, e, &[(url, FsPermissionSet::WATCH)], "watch"))?;
      if let Some(pol) = policy {
        ensure(pol.permits(&r, FsPermissionSet::WATCH), || denied(url, format!("policy denied watch() for {url}")))?;
      }
      return Ok(r);
    }
    Ok(url.clone())
  }
  fn reroute_watchers(&self) {
    let (mut disp, mut conn) = (Vec::new(), Vec::new());
    {
      let FsState { mounts, watchers, .. } = &mut *write(&self.inner.state);
      watchers.retain(|_, (weak, mid)| {
        let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else { return false };
        let matched = mounts.match_url_ref(w.url()).cloned();
        if matched.as_ref().map(|m| m.id) != *mid {
          disp.extend(w.set_disposer(None));
          *mid = matched.as_ref().map(|m| m.id);
          if let Some(m) = matched {
            conn.push((w, m));
          }
        }
        true
      });
    }
    disp.into_iter().for_each(|d| d());
    for (w, m) in conn.into_iter().filter(|(w, _)| !w.is_closed()) {
      let pol = w.policy().map(AsRef::as_ref);
      let redact = |e| redact_err_any(pol, e, &[(w.url(), FsPermissionSet::WATCH)], "watch");
      let res = Self::resolve_watch_for_mount(&m, w.url(), pol).and_then(|resolved| {
        ensure(resolved == *w.url(), || redact(denied(w.url(), "watch target URL changed on remount")))?;
        m.provider.watch(Arc::clone(&w)).map_err(redact)
      });
      match res {
        Ok(d) => w.set_disposer(Some(d)).into_iter().for_each(|old| old()),
        Err(e) => w.emit_error(e),
      }
    }
  }
  fn prep_watch(&self, p: impl Into<PathInput>) -> FsResult<(Url, Mount)> {
    let url = self.resolve(p)?;
    let mount = self.route_op(&url, FsPermissionSet::WATCH, |o| o.watch, "watch")?;
    Ok((url, mount))
  }
  fn start_watcher(&self, mount: &Mount, url: Url, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let req_url = url.clone();
    let url = Self::resolve_watch_for_mount(mount, &url, self.policy.as_deref())?;
    let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
    let d = mount.provider.watch(Arc::clone(&w)).map_err(|e| self.redact_err(e, &req_url, FsPermissionSet::WATCH, "watch"))?;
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
    w.set_unregister(Some(Box::new(move || wi.upgrade().into_iter().for_each(|i| _ = write(&i.state).watchers.remove(&id))))).into_iter().for_each(|u| u());
    Ok(w)
  }
  pub fn watch(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_with(p, WatchOptions::default())
  }
  pub fn watch_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, url, opts)
  }
  pub async fn watch_async_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    return {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts)).await.map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    };
    #[cfg(any(target_arch = "wasm32", not(feature = "local")))]
    self.start_watcher(&mount, url, opts)
  }
}
