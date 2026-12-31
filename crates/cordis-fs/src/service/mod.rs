mod copy;
mod file_ref;
mod io;
mod temp;
mod walk;
mod watch;

pub use file_ref::{FileRef, OpenedFile, WriteSource};
pub use temp::{PersistError, TempDir, TempFile, TempFileBuilder};
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub(crate) use walk::{WalkBackend, WalkDriver};

use crate::{
  BoxFuture, ByteStream, CopyOptions, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, FsProvider, FsResult, MkdirOptions, OpContext, OpenOptions,
  PathInput, RangeCapability, ReadOptions, ReadResult, ReaddirEntry, RemoveOptions, ResolveAndOpenResult, ResolveAndStatResult, StatFs, StatOptions, Stats, SupportedOps, WatchOptions, Watcher,
  WriteOptions, WriteResult, bytes_stream,
  entry::{clamp_range, match_version, validate_atomic_target, validate_open_opts, validate_write_opts},
  error::{denied, ensure, fserr, inv_path, not_sup},
  intercept::UrlPrefixTrie,
  path::{
    append_encoded_segments, assert_location, ensure_trailing_slash, is_hierarchical, is_trailing_dir, is_windows_drive_pipe, needs_name_encode, next_temp_hex, next_temp_name, normalize_prefix,
    percent_decode_segment, push_encoded_path, resolve_path, split_parent_leaf,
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
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
async fn retry_backoff(attempt: usize) {
  tokio::time::sleep(std::time::Duration::from_millis(busy_retry_backoff_ms(attempt))).await;
}
#[cfg(all(not(target_arch = "wasm32"), not(feature = "local")))]
mod std_backoff {
  use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    future::Future,
    pin::Pin,
    sync::{Condvar, Mutex, MutexGuard, OnceLock},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
  };

  struct Slot {
    generation: u64,
    waker: Option<Waker>,
  }

  #[derive(Default)]
  struct TimerState {
    worker_running: bool,
    next_gen: u64,
    slots: Vec<Slot>,
    free: Vec<usize>,
    heap: BinaryHeap<Reverse<(Instant, u64, usize)>>,
  }
  impl TimerState {
    fn insert(&mut self, waker: Waker) -> (usize, u64) {
      self.next_gen = self.next_gen.wrapping_add(1);
      let generation = self.next_gen;
      if let Some(idx) = self.free.pop() {
        self.slots[idx] = Slot { generation, waker: Some(waker) };
        (idx, generation)
      } else {
        let idx = self.slots.len();
        self.slots.push(Slot { generation, waker: Some(waker) });
        (idx, generation)
      }
    }
    fn is_live(&self, idx: usize, generation: u64) -> bool {
      self.slots.get(idx).is_some_and(|s| s.generation == generation && s.waker.is_some())
    }
    fn update_waker(&mut self, idx: usize, generation: u64, waker: &Waker) -> Result<Option<Waker>, ()> {
      let Some(slot) = self.slots.get_mut(idx) else { return Err(()) };
      if slot.generation != generation {
        return Err(());
      }
      let Some(existing) = slot.waker.as_mut() else { return Err(()) };
      if existing.will_wake(waker) { Ok(None) } else { Ok(Some(std::mem::replace(existing, waker.clone()))) }
    }
    fn take(&mut self, idx: usize, generation: u64) -> Option<Waker> {
      let slot = self.slots.get_mut(idx)?;
      if slot.generation != generation {
        return None;
      }
      let waker = slot.waker.take()?;
      self.free.push(idx);
      Some(waker)
    }
    fn drain_all_wakers(&mut self) -> Vec<Waker> {
      self.heap.clear();
      let mut ready = Vec::new();
      for (idx, slot) in self.slots.iter_mut().enumerate() {
        if let Some(w) = slot.waker.take() {
          self.free.push(idx);
          ready.push(w);
        }
      }
      ready
    }
  }

  struct TimerWheel {
    state: Mutex<TimerState>,
    cv: Condvar,
  }

  fn lock_state(wheel: &TimerWheel) -> MutexGuard<'_, TimerState> {
    wheel.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  fn timer_wheel() -> &'static TimerWheel {
    static WHEEL: OnceLock<TimerWheel> = OnceLock::new();
    WHEEL.get_or_init(|| TimerWheel { state: Mutex::new(TimerState::default()), cv: Condvar::new() })
  }

  fn ensure_worker(wheel: &'static TimerWheel, st: &mut TimerState) -> bool {
    if st.worker_running {
      return true;
    }
    if std::thread::Builder::new().name("cordis-fs-backoff".into()).spawn(move || run_worker(wheel)).is_ok() {
      st.worker_running = true;
      true
    } else {
      false
    }
  }

  fn run_worker(wheel: &'static TimerWheel) {
    struct WorkerGuard(&'static TimerWheel);
    impl Drop for WorkerGuard {
      fn drop(&mut self) {
        let ready = {
          let mut g = lock_state(self.0);
          g.worker_running = false;
          g.drain_all_wakers()
        };
        for w in ready {
          w.wake();
        }
      }
    }
    let _guard = WorkerGuard(wheel);
    let mut guard = lock_state(wheel);
    loop {
      let now = Instant::now();
      let mut ready = Vec::new();
      while let Some(&Reverse((deadline, generation, idx))) = guard.heap.peek() {
        if deadline <= now {
          let _ = guard.heap.pop();
          if let Some(w) = guard.take(idx, generation) {
            ready.push(w);
          }
        } else {
          break;
        }
      }
      if !ready.is_empty() {
        drop(guard);
        for w in ready {
          w.wake();
        }
        guard = lock_state(wheel);
        continue;
      }
      while let Some(&Reverse((_, generation, idx))) = guard.heap.peek() {
        if !guard.is_live(idx, generation) {
          let _ = guard.heap.pop();
        } else {
          break;
        }
      }
      if let Some(&Reverse((deadline, _, _))) = guard.heap.peek() {
        let wait = deadline.saturating_duration_since(now);
        let (g, _) = wheel.cv.wait_timeout(guard, wait).unwrap_or_else(std::sync::PoisonError::into_inner);
        guard = g;
      } else {
        guard = wheel.cv.wait(guard).unwrap_or_else(std::sync::PoisonError::into_inner);
      }
    }
  }

  pub(super) struct SleepFuture {
    deadline: Instant,
    slot: Option<(usize, u64)>,
  }
  impl SleepFuture {
    pub(super) fn new(dur: Duration) -> Self {
      Self { deadline: Instant::now() + dur, slot: None }
    }
  }
  impl Drop for SleepFuture {
    fn drop(&mut self) {
      if let Some((idx, generation)) = self.slot.take() {
        let waker = lock_state(timer_wheel()).take(idx, generation);
        drop(waker);
      }
    }
  }
  impl Future for SleepFuture {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
      if Instant::now() >= self.deadline {
        self.slot = None;
        return Poll::Ready(());
      }
      let wheel = timer_wheel();
      let mut st = lock_state(wheel);
      if !ensure_worker(wheel, &mut st) {
        let old = self.slot.take().and_then(|(idx, generation)| st.take(idx, generation));
        drop(st);
        drop(old);
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
          std::thread::sleep(rem);
        }
        return Poll::Ready(());
      }
      if let Some((idx, generation)) = self.slot
        && let Ok(old) = st.update_waker(idx, generation, cx.waker())
      {
        drop(st);
        drop(old);
        return Poll::Pending;
      }
      let (idx, generation) = st.insert(cx.waker().clone());
      let is_earlier = st.heap.peek().is_none_or(|Reverse((d, _, _))| self.deadline < *d);
      st.heap.push(Reverse((self.deadline, generation, idx)));
      if is_earlier {
        wheel.cv.notify_one();
      }
      self.slot = Some((idx, generation));
      Poll::Pending
    }
  }
}
#[cfg(all(not(target_arch = "wasm32"), not(feature = "local")))]
async fn retry_backoff(attempt: usize) {
  std_backoff::SleepFuture::new(std::time::Duration::from_millis(busy_retry_backoff_ms(attempt))).await;
}
#[cfg(target_arch = "wasm32")]
async fn retry_backoff(attempt: usize) {
  let _ = busy_retry_backoff_ms(attempt);
  std::future::ready(()).await;
}
pub(crate) fn join_rel_into(buf: &mut String, prefix: &str, name: &str) {
  buf.clear();
  buf.reserve(prefix.len() + 1 + name.len());
  buf.push_str(prefix);
  buf.push('/');
  buf.push_str(name);
}
pub(super) fn strip_trailing_slash(url: &Url) -> Url {
  let mut u = url.clone();
  if is_trailing_dir(url) {
    u.set_path(url.path().trim_end_matches('/'));
  }
  u
}
pub(super) fn decoded_leaf(url: &Url, trim_slash: bool) -> String {
  let path = if trim_slash { url.path().trim_end_matches('/') } else { url.path() };
  let raw = path.rsplit('/').next().unwrap_or(if trim_slash { "" } else { path });
  percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
}
fn join_sibling_url(url: &Url, fast_par: Option<&str>, name: &str) -> FsResult<Url> {
  fast_par.and_then(|par| Url::parse(&format!("{par}{name}")).ok()).map_or_else(|| url.join(name).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e)), Ok)
}
fn fast_parent_prefix(url: &Url) -> Option<&str> {
  (is_hierarchical(url) && url.query().is_none() && url.fragment().is_none()).then(|| url.as_str().rfind('/').map(|pos| &url.as_str()[..=pos])).flatten()
}
pub(super) fn has_dir_slash(url: &Url) -> bool {
  is_hierarchical(url) && url.path().ends_with('/')
}
pub(super) fn join_child_url(dir: &Url, name: &str) -> FsResult<Url> {
  let b = name.as_bytes();
  ensure(!b.is_empty() && b != b"." && b != b".." && !b.contains(&b'/'), || inv_path(dir, format!("invalid segment: {name:?}")))?;
  if dir.scheme() == "file" && is_windows_drive_pipe(b) {
    return resolve_path([name], Some(dir));
  }
  let mut out = dir.clone();
  if b.iter().all(|&c| !needs_name_encode(c))
    && out.path_segments_mut().is_ok_and(|mut s| {
      s.pop_if_empty().push(name);
      true
    })
  {
    return Ok(out);
  }
  let base_path = dir.path().trim_end_matches('/');
  let mut p = String::with_capacity(base_path.len() + 1 + name.len());
  p.push_str(base_path);
  p.push('/');
  push_encoded_path(&mut p, name);
  out.set_path(&p);
  Ok(out)
}
async fn retry_async<T, E, Fut: Future<Output = Result<T, (E, bool)>>, WFut: Future<Output = ()>>(
  attempts: usize, mut f: impl FnMut() -> Fut, mut on_retry: impl FnMut(usize) -> WFut,
) -> Result<T, E> {
  for a in 0..attempts {
    match f().await {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < attempts => on_retry(a).await,
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
pub(super) struct MountInner {
  pub(super) id: u64,
  pub(super) prefix: Box<str>,
  pub(super) provider: Arc<dyn FsProvider>,
}
pub(super) type Mount = Arc<MountInner>;
impl MountInner {
  fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    ensure(chk(self.provider.supported_ops()), || not_sup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)))
  }
}
fn match_mount_ref<'a>(mounts: &'a UrlPrefixTrie<Mount>, url: &Url) -> Option<&'a Mount> {
  let (sc, mut best) = (url.scheme(), None);
  mounts.walk_prefixes(sc, url.as_str(), |m| {
    best = Some(m);
    false
  });
  best.or_else(|| mounts.get_scheme(sc)).or(mounts.catch_all.as_ref())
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
      write(&fs.inner.state).mounts.remove(&self.prefix);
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
  if has_dir_slash(url) {
    return Ok((url.clone(), None));
  }
  let stats = stat_opt(url, prov, false, ctx).await?;
  let parents = is_hierarchical(url) && !prefix.is_empty() && url.as_str().len() > prefix.len() && url.as_str()[prefix.len()..].contains('/');
  if !prov.supported_ops().realpath || (exclusive && stats.is_some()) || (!parents && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink)) {
    return chk(url).map(|()| (url.clone(), stats));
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
    } else if let Some(u) = dest.as_str().strip_prefix(b).and_then(|s| s.strip_prefix('/')).and_then(|r| Url::parse(&format!("{prefix}{r}")).ok()) {
      dest = u;
    }
  }
  ensure(owns(&dest), || fserr(FsErrorCode::CrossesDevices, url, format!("cross-mount write {url} -> {dest}")))?;
  if has_dir_slash(&dest) {
    Ok((dest, None))
  } else {
    chk(&dest)?;
    Ok((dest.clone(), stat_opt(&dest, prov, false, ctx).await?))
  }
}

fn op_ctx(root: Option<Arc<Path>>) -> OpContext {
  OpContext::from_arcs(root, None)
}
struct WatchEntry {
  weak: Weak<Watcher>,
  mount_id: Option<u64>,
  active: bool,
}
struct FsState {
  next_mount_id: u64,
  next_watcher_id: u64,
  max_watchers: Option<usize>,
  mounts: UrlPrefixTrie<Mount>,
  watchers: HashMap<u64, WatchEntry>,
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
fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
  match String::from_utf8(bytes) {
    Ok(mut t) => {
      if t.starts_with('\u{FEFF}') {
        let _ = t.drain(..3);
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
  return pol.check_and_confinement_path(url, req).map_err(|()| deny());
  #[cfg(target_arch = "wasm32")]
  ensure(pol.permits(url, req), deny).map(|()| None)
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
pub(super) async fn resolve_parent_popping<Fut: Future<Output = FsResult<Url>>>(url: &Url, can_pop: impl Fn(&FsError) -> bool, mut resolve: impl FnMut(Url) -> Fut) -> FsResult<Url> {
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
async fn resolve_target_with_root(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, fl: bool, fast_root: Option<Arc<Path>>) -> FsResult<(Url, OpContext)> {
  let Some(pol) = policy else { return Ok((url.clone(), OpContext::unconfined())) };
  if m.provider.capabilities().local_confinement && fast_root.is_some() {
    return Ok((url.clone(), op_ctx(fast_root)));
  }
  let c = resolve_policy_url_with(Some(pol), m, url, req, op, fl).await?;
  Ok((c.clone(), op_ctx(conf_root(Some(pol), &c, url, req, op)?)))
}
async fn resolve_target_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, fl: bool) -> FsResult<(Url, OpContext)> {
  let fast_root = if policy.is_some() && m.provider.capabilities().local_confinement { conf_root(policy, url, url, req, op)? } else { None };
  resolve_target_with_root(policy, m, url, req, op, fl, fast_root).await
}
async fn check_ver(prov: &dyn FsProvider, pref: &str, dest: &Url, exp: Option<&str>, follow: bool, ctx: &OpContext) -> FsResult<()> {
  match exp {
    Some(exp) => match_version(dest, stat_opt(dest, prov, follow, ctx).await?.as_ref(), exp, pref),
    None => Ok(()),
  }
}

impl Fs {
  fn from_base(base_url: Option<Url>) -> Self {
    let st = FsState { next_mount_id: 1, next_watcher_id: 1, max_watchers: None, mounts: UrlPrefixTrie::default(), watchers: HashMap::new() };
    Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
  }
  pub fn new() -> Self {
    Self::from_base(None)
  }
  pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
    Ok(Self::from_base(Some(norm_base(resolve_path(base, None)?)?)))
  }
  pub fn with_max_watchers(self, max: usize) -> Self {
    self.set_max_watchers(Some(max));
    self
  }
  pub fn set_max_watchers(&self, max: Option<usize>) {
    write(&self.inner.state).max_watchers = max;
  }
  pub fn max_watchers(&self) -> Option<usize> {
    read(&self.inner.state).max_watchers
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
    match_mount_ref(&read(&self.inner.state).mounts, url).cloned()
  }
  pub(super) fn has_submounts(&self, url: &Url) -> bool {
    read(&self.inner.state).mounts.has_descendant(url)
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
  fn has_nested_mount(&self, dir: &Url) -> bool {
    read(&self.inner.state).mounts.has_descendant_prefix(dir.as_str())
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
  pub async fn read_bytes(&self, p: impl Into<PathInput>) -> FsResult<Vec<u8>> {
    self.run_op(p, FsPermissionSet::READ, |o| o.read, "read", true, |p, c, ctx| p.read_bytes(c, ctx)).await
  }
  pub async fn read_text(&self, p: impl Into<PathInput>) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.read_bytes(p).await?))
  }
  pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_file_with(p, d, WriteOptions::default()).await
  }
  pub async fn write_file_with(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.write_source(self.resolve(p)?, d.into(), o).await
  }
  pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true, |p, c, ctx| p.set_permissions(c, mode, ctx)).await
  }
  pub async fn truncate(&self, p: impl Into<PathInput>, len: u64) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.truncate, "truncate", true, |p, c, ctx| p.truncate(c, len, ctx)).await
  }
  pub async fn set_times(&self, p: impl Into<PathInput>, times: FileTimes) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.set_times, "set_times", true, |p, c, ctx| p.set_times(c, times, ctx)).await
  }
  pub async fn mkdir(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions::default()).await
  }
  pub async fn mkdir_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions { recursive: true, mode: None }).await
  }
  pub async fn mkdir_with(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true, |p, c, ctx| p.mkdir_with_mode(c, opts.recursive, opts.mode, ctx)).await
  }
  pub async fn remove(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions::default()).await
  }
  pub async fn remove_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions { recursive: true, force: false }).await
  }
  pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> {
    self.run_op(p, FsPermissionSet::READ, |o| o.read_link, "read_link", false, |p, c, ctx| p.read_link(c, ctx)).await
  }
  pub async fn stat(&self, p: impl Into<PathInput>) -> FsResult<Stats> {
    self.stat_with(p, StatOptions::default()).await
  }
  pub async fn lstat(&self, p: impl Into<PathInput>) -> FsResult<Stats> {
    self.stat_with(p, StatOptions { follow: false }).await
  }
  pub async fn statfs(&self, p: impl Into<PathInput>) -> FsResult<StatFs> {
    self.run_op(p, FsPermissionSet::READ, |o| o.statfs, "statfs", true, |p, c, ctx| p.statfs(c, ctx)).await
  }
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>) -> FsResult<ResolveAndStatResult> {
    self.resolve_and_stat_with(p, StatOptions::default()).await
  }
  pub async fn readdir_stream(&self, p: impl Into<PathInput>) -> FsResult<DirEntryStream> {
    self.run_op_resolved(self.resolve_dir(p)?, FsPermissionSet::READ, |o| o.readdir, "readdir", true, |p, c, ctx| p.readdir(c, ctx)).await
  }
  pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> {
    Ok(self.readdir_all_resolved(self.resolve_dir(p)?).await?.into_iter().map(|e| ReaddirEntry { name: e.name, entry_type: e.entry_type }).collect())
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
    let fast_root = conf_root(self.policy.as_deref(), url, url, req, name)?;
    let m = self.route(url)?;
    m.require_op(chk, name, url)?;
    let (c, ctx) = resolve_target_with_root(self.policy.as_deref(), &m, url, req, name, fl, fast_root).await?;
    Ok((m, c, ctx))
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
}
