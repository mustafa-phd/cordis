//! Virtual filesystem routing service, mount table, and staged write pipeline.

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! { static LOCAL_CONFINEMENT: LocalConfinement; }

use crate::{
  entry::{EntryType, MkdirOptions, ReadOptions, ReaddirEntry, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, VersionedText, WriteOptions, WriteResult},
  error::{FsError, FsErrorCode, FsResult, fserr},
  intercept::{FsIntercept, FsPermissionSet, FsPolicy},
  path::{PathInput, append_encoded_segments, assert_location, clamp_range, ensure_trailing_slash, is_hierarchical, is_trailing_dir, normalize_prefix, resolve_path, split_parent_leaf},
  provider::{BoxFuture, ByteStream, FsProvider, RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream},
  ref_::{FileRef, WriteSource},
  version::match_version,
  watcher::{WatchOptions, Watcher},
  write::{resolve_write_target, stat_opt, temporary_url},
};
use cordis_core::{
  Scoped, Service,
  lock::{lock, read, write},
  sleep_ms,
};
use futures_util::{Stream, StreamExt, stream};
use std::{
  collections::{BTreeMap, HashMap},
  future::Future,
  ops::Bound,
  path::PathBuf,
  pin::Pin,
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
  task::{Context, Poll},
};
use url::Url;
const TEMP_ATTEMPTS: usize = 16;
const RENAME_RETRIES: usize = 10;
struct StreamSlot {
  stream: Option<ByteStream>,
  polled: bool,
}
struct ReclaimableStream(Arc<Mutex<StreamSlot>>);
impl Stream for ReclaimableStream {
  type Item = FsResult<Vec<u8>>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let mut guard = lock(&self.0);
    guard.polled = true;
    match guard.stream.as_mut() {
      Some(s) => {
        let res = s.as_mut().poll_next(cx);
        if matches!(res, Poll::Ready(None)) {
          guard.stream = None;
        }
        res
      }
      None => Poll::Ready(None),
    }
  }
}
enum WriteBody {
  Bytes(Vec<u8>),
  Stream(Arc<Mutex<StreamSlot>>),
}
impl WriteBody {
  fn take(&self) -> ByteStream {
    match self {
      Self::Bytes(b) => bytes_stream(b.clone()),
      Self::Stream(slot) => Box::pin(ReclaimableStream(Arc::clone(slot))),
    }
  }
  fn can_retry(&self) -> bool {
    match self {
      Self::Bytes(_) => true,
      Self::Stream(slot) => !lock(slot).polled,
    }
  }
}
fn unsup<T>(u: &Url, m: impl Into<String>) -> FsResult<T> {
  Err(FsError::not_supported(Some(u.clone()), m))
}
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalConfinement {
  pub(crate) primary: Option<PathBuf>,
  pub(crate) secondary: Option<PathBuf>,
}
fn s_conf(primary: Option<PathBuf>) -> LocalConfinement {
  LocalConfinement { primary, secondary: None }
}
fn d_conf(primary: Option<PathBuf>, secondary: Option<PathBuf>) -> LocalConfinement {
  LocalConfinement { primary, secondary }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn current_local_confinement() -> LocalConfinement {
  LOCAL_CONFINEMENT.try_with(Clone::clone).unwrap_or_default()
}
#[derive(Clone)]
struct Mount {
  id: u64,
  prefix: String,
  provider: Arc<dyn FsProvider>,
}
impl Mount {
  fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    if chk(self.provider.supported_ops()) { Ok(()) } else { unsup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)) }
  }
}
#[derive(Default)]
struct MountTable {
  catch_all: Option<Mount>,
  schemes: HashMap<String, Mount>,
  prefixes: HashMap<String, BTreeMap<String, Mount>>,
}
impl MountTable {
  fn any_existing_prefix(&self) -> Option<String> {
    if let Some(m) = &self.catch_all {
      return Some(m.prefix.clone());
    }
    if let Some(m) = self.schemes.values().next() {
      return Some(m.prefix.clone());
    }
    self.prefixes.values().find_map(|map| map.keys().next().cloned())
  }
  fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.as_str();
    if p.is_empty() {
      if let Some(existing) = self.any_existing_prefix() {
        return Err(existing);
      }
      self.catch_all = Some(m);
      return Ok(());
    }
    if let Some(existing) = &self.catch_all {
      return Err(existing.prefix.clone());
    }
    if let Some(sc) = p.strip_suffix(':') {
      if let Some(existing) = self.schemes.get(sc) {
        return Err(existing.prefix.clone());
      }
      if let Some(existing) = self.prefixes.get(sc).and_then(|map| map.keys().next()) {
        return Err(existing.clone());
      }
      let sc = sc.to_owned();
      self.schemes.insert(sc, m);
      return Ok(());
    }
    let (sc, _) = p.split_once(':').unwrap_or(("", p));
    if let Some(existing) = self.schemes.get(sc) {
      return Err(existing.prefix.clone());
    }
    let map = self.prefixes.entry(sc.to_owned()).or_default();
    if let Some((k, _)) = map.range::<str, _>((Bound::Unbounded, Bound::Included(p))).next_back()
      && p.starts_with(k.as_str())
    {
      return Err(k.clone());
    }
    if let Some((k, _)) = map.range::<str, _>((Bound::Included(p), Bound::Unbounded)).next()
      && k.starts_with(p)
    {
      return Err(k.clone());
    }
    map.insert(m.prefix.clone(), m);
    Ok(())
  }
  fn remove(&mut self, prefix: &str) {
    if prefix.is_empty() {
      self.catch_all = None;
    } else if let Some(sc) = prefix.strip_suffix(':') {
      self.schemes.remove(sc);
    } else {
      let (sc, _) = prefix.split_once(':').unwrap_or(("", prefix));
      if let Some(map) = self.prefixes.get_mut(sc) {
        map.remove(prefix);
        if map.is_empty() {
          self.prefixes.remove(sc);
        }
      }
    }
  }
  fn match_url(&self, url: &Url) -> Option<Mount> {
    if let Some(m) = &self.catch_all {
      return Some(m.clone());
    }
    let sc = url.scheme();
    if let Some(m) = self.schemes.get(sc) {
      return Some(m.clone());
    }
    let map = self.prefixes.get(sc)?;
    let s = url.as_str();
    if let Some((k, m)) = map.range::<str, _>((Bound::Unbounded, Bound::Included(s))).next_back()
      && s.starts_with(k.as_str())
    {
      return Some(m.clone());
    }
    map.get(&format!("{s}/")).cloned()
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
    return Err(fserr(FsErrorCode::InvalidPath, &url, format!("invalid base URL {url}")));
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
async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url, pol: &FsPolicy, req: FsPermissionSet) -> FsResult<Url> {
  if !p.supported_ops().realpath {
    return Ok(url.clone());
  }
  if let Some(res) = p.resolve_policy_url(url.clone()).await {
    return res;
  }
  let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
  let finish = |mut base: Url, mut suf: Vec<String>| {
    if suf.is_empty() {
      if tr && is_hierarchical(&base) {
        ensure_trailing_slash(&mut base);
      }
      base
    } else {
      suf.reverse();
      append_encoded_segments(&base, &suf, tr)
    }
  };
  loop {
    match p.realpath(cur.clone()).await {
      Ok(r) => return Ok(finish(r.url, suf)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) && e.url.as_deref().is_none_or(|eu| pol.permits(eu, req)) => {
        let Some((par, leaf, _)) = split_parent_leaf(&cur) else {
          return Ok(finish(cur, suf));
        };
        suf.push(leaf);
        cur = par;
      }
      Err(e) => return Err(e),
    }
  }
}
fn redact_err(policy: Option<&FsPolicy>, mut err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
  if let (Some(pol), Some(eu)) = (policy, &err.url)
    && !pol.permits(eu, req)
  {
    return FsError::intercept_denied(Some(requested.clone()), format!("policy denied {op}()"));
  }
  if policy.is_some() && err.code == FsErrorCode::InterceptDenied {
    err.url = Some(Box::new(requested.clone()));
  }
  err
}
async fn resolve_policy_url_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
  let Some(pol) = policy else {
    return Ok(url.clone());
  };
  if !m.provider.supported_ops().realpath {
    return Ok(url.clone());
  }
  let p = m.provider.as_ref();
  let map_err = |e: FsError| {
    let mut e = redact_err(Some(pol), e, url, req, op);
    if e.code == FsErrorCode::InterceptDenied {
      e.url = Some(Box::new(url.clone()));
    }
    e
  };
  let c = if !follow_leaf
    && let Some((par, leaf, tr)) = split_parent_leaf(url)
    && pol.permits(&par, req)
  {
    let root = conf_root(Some(pol), &par, req);
    let cp = with_conf(s_conf(root), canonicalize_for_policy(p, &par, pol, req)).await.map_err(map_err)?;
    append_encoded_segments(&cp, &[leaf], tr)
  } else {
    let root = conf_root(Some(pol), url, req);
    with_conf(s_conf(root), canonicalize_for_policy(p, url, pol, req)).await.map_err(map_err)?
  };
  if !pol.permits(&c, req) {
    return Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {c}")));
  }
  Ok(c)
}
async fn check_ver(prov: &dyn FsProvider, pref: &str, dest: &Url, exp: Option<&str>, follow: bool) -> FsResult<()> {
  let Some(exp) = exp else {
    return Ok(());
  };
  match_version(dest, stat_opt(dest, prov, follow).await?.as_ref(), exp, pref)
}

impl Fs {
  fn new_with_base(base_url: Option<Url>) -> Self {
    let st = FsState { next_mount_id: 1, next_watcher_id: 1, mounts: MountTable::default(), watchers: HashMap::new() };
    Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
  }
  pub fn new() -> Self {
    Self::new_with_base(None)
  }
  pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
    Ok(Self::new_with_base(Some(norm_base(resolve_path(base, None)?)?)))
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
  fn match_mount(&self, url: &Url) -> Option<Mount> {
    read(&self.inner.state).mounts.match_url(url)
  }
  fn route(&self, url: &Url) -> FsResult<Mount> {
    self.match_mount(url).ok_or_else(|| fserr(FsErrorCode::NoProvider, url, format!("no provider for {url}")))
  }
  fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
    if self.policy.as_ref().is_none_or(|p| p.permits(url, req)) { Ok(()) } else { Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {url}"))) }
  }
  fn redact_policy_err(&self, err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
    redact_err(self.policy.as_deref(), err, requested, req, op)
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
  pub async fn read_bytes(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<Vec<u8>> {
    self.file(p)?.bytes(im).await
  }
  pub async fn read_text(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<String> {
    self.file(p)?.text(im).await
  }
  pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.file(p)?.write(d, o).await
  }
  pub async fn append_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.file(p)?.append(d, o).await
  }
  pub(crate) async fn read_text_with_version_url(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<VersionedText> {
    let r = self.open_read(u, range, im)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  pub(crate) fn read_stream(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<ByteStream> {
    let open = self.open_read(u, range, im)?;
    Ok(Box::pin(stream::once(open).flat_map(|r| match r {
      Ok(rd) => rd.stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    })))
  }
  pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true).await?;
    with_conf(conf, m.provider.set_permissions(c, mode)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "set_permissions"))
  }
  pub async fn mkdir(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true).await?;
    with_conf(conf, m.provider.mkdir(c, opts.recursive)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "mkdir"))
  }
  pub async fn remove(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.remove, "remove", false).await?;
    match with_conf(conf, m.provider.remove(c, opts.recursive)).await {
      Ok(()) => Ok(()),
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      Err(e) => Err(self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "remove")),
    }
  }
  async fn target_is_absent(&self, m: &Mount, url: &Url, op: &str) -> bool {
    if !m.provider.supported_ops().stat {
      return false;
    }
    let Ok(canon) = self.resolve_policy_url(m, url, FsPermissionSet::WRITE, op, false).await else {
      return false;
    };
    let root = conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE);
    matches!(with_conf(s_conf(root), m.provider.stat(canon, false)).await, Err(e) if e.code == FsErrorCode::NotFound)
  }
  async fn copy_stream(&self, from: &Url, to: &Url) -> FsResult<u64> {
    let rd = self.open_read(from, None, None)?.await?;
    let dm = self.route(to)?;
    let cleanup_target = self.target_is_absent(&dm, to, "copy").await;
    let total = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&total);
    let counted: ByteStream = Box::pin(rd.stream.map(move |item| {
      if let Ok(ref chunk) = item {
        counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
      }
      item
    }));
    if let Err(err) = self.write_source(to, WriteSource::Stream(counted), WriteOptions::default()).await {
      if cleanup_target && !matches!(err.code, FsErrorCode::AlreadyExists | FsErrorCode::IsADirectory | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) {
        let _ = self.remove(to, RemoveOptions { recursive: false, force: true }).await;
      }
      return Err(err);
    }
    Ok(total.load(Ordering::Relaxed))
  }
  async fn prep_pair(&self, src: (&Mount, &Url, FsPermissionSet), dst: (&Mount, &Url, FsPermissionSet), op: &str, fl: bool) -> FsResult<(Url, Url, LocalConfinement)> {
    let cf = self.resolve_policy_url(src.0, src.1, src.2, op, fl).await?;
    let ct = self.resolve_policy_url(dst.0, dst.1, dst.2, op, fl).await?;
    let conf = d_conf(conf_root(self.policy.as_deref(), &cf, src.2), conf_root(self.policy.as_deref(), &ct, dst.2));
    Ok((cf, ct, conf))
  }
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::READ, "copy")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, conf) = self.prep_pair((&sm, &from, FsPermissionSet::READ), (&dm, &to, FsPermissionSet::WRITE), "copy", true).await?;
      return with_conf(conf, sm.provider.copy(cf, ct)).await.map_err(|e| self.redact_policy_err(e, &from, FsPermissionSet::READ, "copy"));
    }
    self.copy_stream(&from, &to).await
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let target = target.into();
    let u = self.resolve(link)?;
    if target.is_empty() {
      return Err(FsError::invalid_path(Some(u), "empty symlink target"));
    }
    self.check_policy(&u, FsPermissionSet::WRITE, "symlink")?;
    let m = self.route(&u)?;
    m.require_op(|o| o.symlink, "symlink", &u)?;
    let c = self.resolve_policy_url(&m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let conf = s_conf(conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE));
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      let resolved = resolve_path(target.as_str(), Some(&parent))?;
      self.check_policy(&resolved, FsPermissionSet::READ, "symlink")?;
    }
    with_conf(conf, m.provider.symlink(target, c)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> {
    let u = self.resolve(p)?;
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.read_link, "read_link", false).await?;
    with_conf(conf, m.provider.read_link(c)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "read_link"))
  }
  fn copy_tree<'a>(&'a self, from: Url, to: Url, sm: Mount, dm: Mount) -> BoxFuture<'a, FsResult<()>> {
    Box::pin(async move {
      let entry_type = if sm.provider.supported_ops().stat { self.stat(&from, StatOptions { follow: false }).await?.entry_type } else { EntryType::File };
      match entry_type {
        EntryType::Directory => {
          self.mkdir(&to, MkdirOptions { recursive: false }).await?;
          let mut src_dir = from.clone();
          let mut dst_dir = to.clone();
          ensure_trailing_slash(&mut src_dir);
          ensure_trailing_slash(&mut dst_dir);
          for ent in self.readdir(&src_dir).await? {
            let child_src = resolve_path([ent.name.as_str()], Some(&src_dir))?;
            let child_dst = resolve_path([ent.name.as_str()], Some(&dst_dir))?;
            self.copy_tree(child_src, child_dst, sm.clone(), dm.clone()).await?;
          }
          Ok(())
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => {
          let target = self.read_link(&from).await?;
          self.symlink(target, &to).await
        }
        _ => self.copy_stream(&from, &to).await.map(|_| ()),
      }
    })
  }
  pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if sm.id != dm.id {
      self.check_policy(&from, FsPermissionSet::READ, "rename")?;
      let is_dir = sm.provider.supported_ops().stat && self.stat(&from, StatOptions { follow: false }).await?.entry_type == EntryType::Directory;
      let cleanup_target = self.target_is_absent(&dm, &to, "rename").await;
      let res = async {
        self.copy_tree(from.clone(), to.clone(), sm, dm).await?;
        self.remove(&from, RemoveOptions { recursive: is_dir, force: false }).await
      }
      .await;
      if res.is_err() && cleanup_target {
        let _ = self.remove(&to, RemoveOptions { recursive: is_dir, force: true }).await;
      }
      return res;
    }
    sm.require_op(|o| o.rename, "rename", &from)?;
    let (cf, ct, conf) = self.prep_pair((&sm, &from, FsPermissionSet::WRITE), (&sm, &to, FsPermissionSet::WRITE), "rename", false).await?;
    with_conf(conf, sm.provider.rename(cf, ct)).await
  }
  pub async fn stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "stat", opts.follow || is_trailing_dir(&u)).await?;
    with_conf(conf, m.provider.stat(c, opts.follow)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "stat"))
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p, StatOptions::default()).await {
      Ok(_) => Ok(true),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
      Err(e) => Err(e),
    }
  }
  pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> {
    let mut url = self.resolve(p)?;
    if !is_hierarchical(&url) {
      return Err(fserr(FsErrorCode::InvalidPath, &url, format!("non-hierarchical {url}")));
    }
    ensure_trailing_slash(&mut url);
    let (m, c, conf) = self.prep_confined(&url, FsPermissionSet::READ, |o| o.readdir, "readdir", true).await?;
    let (mut st, mut out) = (with_conf(conf, m.provider.readdir(c)).await.map_err(|e| self.redact_policy_err(e, &url, FsPermissionSet::READ, "readdir"))?, Vec::new());
    while let Some(item) = st.next().await {
      let e = item?;
      out.push(ReaddirEntry { name: e.name, entry_type: e.entry_type });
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
    let direct_root = if m.provider.has_local_confinement() { conf_root(self.policy.as_deref(), &u, FsPermissionSet::READ) } else { None };
    let (c, root) = if direct_root.is_some() {
      (u.clone(), direct_root)
    } else {
      let c = self.resolve_policy_url(&m, &u, FsPermissionSet::READ, "realpath", true).await?;
      let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::READ);
      (c, root)
    };
    let r = with_conf(s_conf(root), m.provider.realpath(c)).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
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
    let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
    Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
  }
  pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
    if self.policy.is_some() {
      return Err(FsError::intercept_denied(None, format!("mount denied for {prefix}")));
    }
    let key = normalize_prefix(prefix, false, "mount")?;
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
  async fn resolve_policy_url(&self, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
    resolve_policy_url_with(self.policy.as_deref(), m, url, req, op, follow_leaf).await
  }
  async fn prep_confined(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, name: &str, fl: bool) -> FsResult<(Mount, Url, LocalConfinement)> {
    self.check_policy(url, req, name)?;
    let m = self.route(url)?;
    m.require_op(chk, name, url)?;
    if m.provider.has_local_confinement()
      && let Some(root) = conf_root(self.policy.as_deref(), url, req)
    {
      return Ok((m, url.clone(), s_conf(Some(root))));
    }
    let c = self.resolve_policy_url(&m, url, req, name, fl).await?;
    let root = conf_root(self.policy.as_deref(), &c, req);
    Ok((m, c, s_conf(root)))
  }
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let (m, c, conf) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl).await?;
    let res = with_conf(conf, m.provider.resolve_and_stat(c, fl)).await.map_err(|err| self.redact_policy_err(err, &u, FsPermissionSet::READ, "resolve_and_stat"))?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat")?;
    Ok(res)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    let mut routed = Vec::with_capacity(urls.len());
    for u in urls {
      assert_location(u)?;
      self.check_policy(u, FsPermissionSet::READ, "resolve_and_stat_batch")?;
      let m = self.route(u)?;
      m.require_op(|o| o.stat, "resolve_and_stat_batch", u)?;
      let root = conf_root(self.policy.as_deref(), u, FsPermissionSet::READ);
      routed.push((m, root));
    }
    let check_item = |item: Option<FsResult<ResolveAndStatResult>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(&r.url, FsPermissionSet::READ, "resolve_and_stat_batch").map(|()| r),
      Some(Err(err)) => Err(self.redact_policy_err(err, u, FsPermissionSet::READ, "resolve_and_stat_batch")),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let mut out = Vec::with_capacity(urls.len());
    let mut start = 0;
    while start < urls.len() {
      let (ref m, ref root) = routed[start];
      let mut end = start + 1;
      while end < urls.len() && routed[end].0.id == m.id && routed[end].1 == *root {
        end += 1;
      }
      let slice = &urls[start..end];
      let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
      if self.policy.is_some() && m.provider.supported_ops().realpath && root.is_none() {
        for u in slice {
          match self.resolve_policy_url(m, u, FsPermissionSet::READ, "resolve_and_stat_batch", opts.follow || is_trailing_dir(u)).await {
            Ok(c) => {
              dispatch.push(c);
              pre.push(Ok(()));
            }
            Err(e) => pre.push(Err(e)),
          }
        }
      } else {
        dispatch.extend_from_slice(slice);
        pre.resize_with(slice.len(), || Ok(()));
      }
      let mut batch = if dispatch.is_empty() { Vec::new() } else { with_conf(s_conf(root.clone()), m.provider.resolve_and_stat_batch(&dispatch, opts)).await }.into_iter();
      for (u, p) in slice.iter().zip(pre) {
        out.push(p.and_then(|()| check_item(batch.next(), u)));
      }
      start = end;
    }
    Ok(out)
  }
  fn open_read(&self, url: &Url, range: Option<(Option<i64>, Option<i64>)>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    self.check_policy(url, FsPermissionSet::READ, "read")?;
    let mount = self.route(url)?;
    mount.require_op(|o| o.read, "read", url)?;
    let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
    let (ver_stat, native) = (has_ver_stat(mount.provider.as_ref()), if_match.is_some() && caps.conditional.read);
    if if_match.is_some() && !native && !ver_stat {
      return unsup(url, "conditional read not supported");
    }
    let (url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let p = mount.provider.as_ref();
      let direct_root = if p.has_local_confinement() { conf_root(policy.as_deref(), &url, FsPermissionSet::READ) } else { None };
      let (req_url, url, root) = if direct_root.is_some() {
        (url.clone(), url, direct_root)
      } else {
        let req_url = url.clone();
        let c = resolve_policy_url_with(policy.as_deref(), &mount, &url, FsPermissionSet::READ, "read", true).await?;
        let root = conf_root(policy.as_deref(), &c, FsPermissionSet::READ);
        (req_url, c, root)
      };
      let mut st = None;
      if if_match.is_some() && !native {
        let s = with_conf(s_conf(root.clone()), p.stat(url.clone(), true)).await.map_err(|e| redact_err(policy.as_deref(), e, &req_url, FsPermissionSet::READ, "read"))?;
        if let Some(ref exp) = if_match {
          match_version(&url, Some(&s), exp, &mount.prefix)?;
        }
        st = Some(s);
      }
      let (mut start, mut end) = range.unwrap_or((None, None));
      if caps.range != Some(RangeCapability::Signed) && (start.unwrap_or(0) < 0 || end.unwrap_or(0) < 0) {
        let s = match st {
          Some(s) => Some(s),
          None if ops.stat => with_conf(s_conf(root.clone()), p.stat(url.clone(), true)).await.ok(),
          None => None,
        };
        if let Some(sz) = s.filter(|s| s.entry_type == EntryType::File).map(|s| s.size) {
          let (a, b) = clamp_range(start, end, sz);
          start = Some(a.min(i64::MAX as u64) as i64);
          end = Some(b.min(i64::MAX as u64) as i64);
        }
      }
      with_conf(s_conf(root), p.read(url, ReadOptions { start, end, if_match: if native { if_match } else { None } }))
        .await
        .map_err(|e| redact_err(policy.as_deref(), e, &req_url, FsPermissionSet::READ, "read"))
    })
  }
  pub(crate) async fn write_source(&self, url: &Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
    self.check_policy(url, FsPermissionSet::WRITE, "write")?;
    if opts.exclusive && opts.if_match.is_some() {
      return Err(fserr(FsErrorCode::InvalidPath, url, "cannot combine exclusive and ifMatch"));
    }
    if opts.atomic && opts.append {
      return Err(fserr(FsErrorCode::InvalidPath, url, "cannot combine atomic and append"));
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
    let body = match source {
      WriteSource::Bytes(b) => WriteBody::Bytes(b),
      WriteSource::Stream(s) => WriteBody::Stream(Arc::new(Mutex::new(StreamSlot { stream: Some(s), polled: false }))),
    };
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: native.then(|| opts.if_match.clone()).flatten(), ..opts.clone() };
    if !staged && p.has_local_confinement() {
      let direct_root = if let Some(pol) = self.policy.as_deref() {
        if opts.atomic {
          if is_hierarchical(url) && url.path().ends_with('/') {
            return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
          }
          let cand = temporary_url(url, None)?;
          if !pol.permits(&cand, FsPermissionSet::WRITE) {
            return Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied write() for {url}")));
          }
          conf_root(Some(pol), &cand, FsPermissionSet::WRITE)
        } else {
          conf_root(Some(pol), url, FsPermissionSet::WRITE)
        }
      } else {
        None
      };
      if direct_root.is_some() {
        return with_conf(s_conf(direct_root), p.write(url.clone(), body.take(), fwd)).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
      }
    }
    let canon = self.resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", true).await?;
    if !staged && !(opts.exclusive && ops.realpath) {
      if opts.if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, opts.if_match.as_deref(), true).await?;
        if is_hierarchical(&canon) && canon.path().ends_with('/') {
          return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
        }
      }
      return with_conf(s_conf(conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE)), p.write(canon, body.take(), fwd)).await;
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let canon_root = conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE);
    let (dest, stats) = match with_conf(s_conf(canon_root), resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive)).await {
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
    if (is_hierarchical(&dest) && dest.path().ends_with('/')) || stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory) {
      return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
    }
    if opts.exclusive && stats.is_some() {
      return Err(fserr(FsErrorCode::AlreadyExists, &dest, "file exists"));
    }
    let dest_root = conf_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE);
    if !staged {
      return with_conf(s_conf(dest_root), p.write(dest, body.take(), fwd)).await;
    }
    if let Some(ref s) = stats {
      if s.entry_type != EntryType::File {
        return unsup(url, format!("cannot replace {:?}", s.entry_type));
      }
      if s.mode.is_some_and(|m| (m & 0o222) == 0) {
        return Err(fserr(FsErrorCode::PermissionDenied, &dest, "permission denied"));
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
      let tr = conf_root(self.policy.as_deref(), &cand, FsPermissionSet::WRITE).or_else(|| dest_root.clone());
      match with_conf(s_conf(tr.clone()), p.write(cand.clone(), body.take(), fwd.clone())).await {
        Ok(_) => {
          temp = Some(cand);
          temp_root = tr;
          break;
        }
        Err(e) if e.code == FsErrorCode::AlreadyExists => {
          if !body.can_retry() || attempt + 1 >= TEMP_ATTEMPTS {
            return Err(e);
          }
        }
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
          with_conf(s_conf(dest_root.clone()), check_ver(p, &mount.prefix, &dest, opts.if_match.as_deref(), false)).await?;
        }
        match with_conf(d_conf(temp_root.clone(), dest_root.clone()), p.rename(temp.clone(), dest.clone())).await {
          Ok(()) => return Ok(WriteResult::default()),
          Err(e) if r < RENAME_RETRIES && e.code == FsErrorCode::Busy => sleep_ms(20 * (r as u64 + 1)).await,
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
      let FsState { mounts, watchers, .. } = &mut *st;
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
  fn start_watcher(&self, mount: &Mount, mut url: Url, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    if let Some(pol) = self.policy.as_deref()
      && mount.provider.supported_ops().realpath
    {
      let r = mount
        .provider
        .resolve_watch_url_with_policy(&url, Some(pol))
        .ok_or_else(|| FsError::intercept_denied(Some(url.clone()), "provider missing resolve_watch_url()"))?
        .map_err(|e| self.redact_policy_err(e, &url, FsPermissionSet::WATCH, "watch"))?;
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
  pub async fn watch_async(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(not(target_arch = "wasm32"))]
    {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts)).await.map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.start_watcher(&mount, url, opts)
    }
  }
}
