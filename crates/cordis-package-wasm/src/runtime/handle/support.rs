use super::*;
pub(in crate::runtime) fn truncate_guest_error(msg: String) -> String {
  let mut msg = msg;
  if msg.len() > MAX_GUEST_ERROR_BYTES {
    msg.truncate(msg.floor_char_boundary(MAX_GUEST_ERROR_BYTES));
  }
  msg
}
pub(super) struct CheckedOutInstance<P> {
  pub(super) live: LivePluginInstance,
  pub(super) permit: P,
  pub(super) next_stack: ActivePluginStack,
  pub(super) deadline: Option<Option<tokio::time::Instant>>,
  pub(super) dispose_rx: Option<watch::Receiver<bool>>,
}
#[derive(Clone)]
pub(in crate::runtime) struct CachedCompiledPlugin {
  pub(in crate::runtime) plugin_pre: Arc<PluginPre>,
}
pub(in crate::runtime) enum PluginPre {
  CordisPlugin(bindings::PluginPre<WasmStoreState>),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::WasiHttpProxyPre),
  #[cfg(feature = "wasi-cloud")]
  WasiMessagingHandler(super::super::wasi_cloud_messaging::WasiMessagingHandlerPre),
  WasiCliCommand(wasmtime_wasi::p2::bindings::CommandPre<WasmStoreState>),
  Composed {
    deps: Vec<wasmtime::component::InstancePre<WasmStoreState>>,
    dep_indices: Vec<usize>,
    root: Box<PluginPre>,
  },
}
impl PluginPre {
  pub(in crate::runtime) fn composed_dep_indices(&self) -> &[usize] {
    match self {
      Self::Composed { dep_indices, .. } => dep_indices,
      _ => &[],
    }
  }
  pub(in crate::runtime) fn world(&self) -> WasmComponentWorld {
    match self {
      Self::CordisPlugin(_) => WasmComponentWorld::CordisPlugin,
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(_) => WasmComponentWorld::WasiHttpProxy,
      #[cfg(feature = "wasi-cloud")]
      Self::WasiMessagingHandler(_) => WasmComponentWorld::WasiMessagingHandler,
      Self::WasiCliCommand(_) => WasmComponentWorld::WasiCliCommand,
      Self::Composed { root, .. } => root.world(),
    }
  }
  pub(in crate::runtime) async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    match self {
      Self::CordisPlugin(pre) => Ok(LiveBindings::CordisPlugin(pre.instantiate_async(store).await?)),
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(pre) => Ok(LiveBindings::WasiHttpProxy(pre.instantiate_async(store).await?)),
      #[cfg(feature = "wasi-cloud")]
      Self::WasiMessagingHandler(pre) => Ok(LiveBindings::WasiMessagingHandler(pre.instantiate_async(store).await?)),
      Self::WasiCliCommand(pre) => Ok(LiveBindings::WasiCliCommand(pre.instantiate_async(store).await?)),
      Self::Composed { deps, root, .. } => {
        store.data_mut().dep_instances.clear();
        for (slot, dep_pre) in deps.iter().enumerate() {
          let scope_token = store.data_mut().enter_dep_scope(slot)?;
          let inst_res = dep_pre.instantiate_async(&mut *store).await;
          store.data_mut().exit_dep_scope(scope_token);
          let inst = inst_res?;
          store.data_mut().dep_instances.push(inst);
        }
        Box::pin(root.instantiate_async(store)).await
      }
    }
  }
}
pub(in crate::runtime) enum LiveBindings {
  CordisPlugin(bindings::Plugin),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::WasiHttpProxy),
  #[cfg(feature = "wasi-cloud")]
  WasiMessagingHandler(super::super::wasi_cloud_messaging::WasiMessagingHandler),
  WasiCliCommand(wasmtime_wasi::p2::bindings::Command),
}
/// Per-invocation input overrides for [`WasmPluginHandle::run_wasi_command_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasiCommandInput {
  pub stdin: Option<Vec<u8>>,
  pub args: Option<Vec<String>>,
  pub env: Option<BTreeMap<String, String>>,
}
impl WasiCommandInput {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
    self.stdin = Some(bytes.into());
    self
  }
  pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.args = Some(args.into_iter().map(Into::into).collect());
    self
  }
  pub fn with_env(mut self, env: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>) -> Self {
    self.env = Some(env.into_iter().map(|(k, v)| (k.into(), v.into())).collect());
    self
  }
  pub(super) fn has_overrides(&self) -> bool {
    self.stdin.is_some() || self.args.is_some() || self.env.is_some()
  }
}
/// Captured result of executing a `wasi:cli/command` component via [`WasmPluginHandle::run_wasi_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasiCommandOutput {
  pub exit_code: i32,
  pub stdout: Vec<u8>,
  pub stderr: Vec<u8>,
}
pub(in crate::runtime) type InFlightCompileOutcome = Option<Result<CachedCompiledPlugin, String>>;
pub(in crate::runtime) type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
pub(in crate::runtime) type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;
#[derive(Clone)]
pub(in crate::runtime) struct VerifiedDependencyMeta {
  pub(in crate::runtime) name: String,
  pub(in crate::runtime) digest: Blake3Hash,
  pub(in crate::runtime) signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) verified_validity_window: (Option<u64>, Option<u64>),
  pub(in crate::runtime) provenance_signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_finished_on_unix_secs: Option<u64>,
  pub(in crate::runtime) verified_provenance_policy: Option<Arc<crate::signature::SlsaProvenancePolicy>>,
  pub(in crate::runtime) capabilities: Option<crate::runtime::WasmCapabilitySet>,
  pub(in crate::runtime) fs_root: Option<String>,
  pub(in crate::runtime) wasi_policy: Option<crate::manifest::WasmWasiPolicy>,
}
#[derive(Clone)]
pub struct CompiledWasmPlugin {
  pub(in crate::runtime) name: String,
  pub(in crate::runtime) root_digest: Blake3Hash,
  pub(in crate::runtime) composed_digest: Blake3Hash,
  pub(in crate::runtime) signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_finished_on_unix_secs: Option<u64>,
  pub(in crate::runtime) verified_provenance_policy: Option<Arc<crate::signature::SlsaProvenancePolicy>>,
  pub(in crate::runtime) verified_provenance_subject: Option<String>,
  pub(in crate::runtime) verified_manifest_digest: Option<Blake3Hash>,
  pub(in crate::runtime) verified_manifest_envelope: Option<Arc<crate::signature::WasmSignedEnvelope>>,
  pub(in crate::runtime) trust_store_gen: u64,
  pub(in crate::runtime) verified_validity_window: (Option<u64>, Option<u64>),
  pub(in crate::runtime) dependencies: Vec<VerifiedDependencyMeta>,
  pub(in crate::runtime) plugin_pre: Arc<PluginPre>,
}
impl CompiledWasmPlugin {
  pub fn name(&self) -> &str {
    &self.name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  #[inline]
  pub fn world(&self) -> WasmComponentWorld {
    self.plugin_pre.world()
  }
  pub fn digest(&self) -> Blake3Hash {
    self.composed_digest
  }
  pub fn signer_key_id(&self) -> Option<Blake3Hash> {
    self.signer_key_id
  }
  pub fn verified_manifest_digest(&self) -> Option<Blake3Hash> {
    self.verified_manifest_digest
  }
}
#[derive(Clone)]
pub(super) struct ReentrantCallInfo {
  pub(super) plugin_name: String,
  pub(super) fiber_id: u64,
  pub(super) active_depth: usize,
}
pub(super) struct ReentrantSlot {
  triggered: AtomicBool,
  info: Mutex<Option<ReentrantCallInfo>>,
}
impl ReentrantSlot {
  fn new() -> Self {
    Self { triggered: AtomicBool::new(false), info: Mutex::new(None) }
  }
  fn record(&self, info: ReentrantCallInfo) {
    *lock(&self.info) = Some(info);
    self.triggered.store(true, Ordering::Release);
  }
  fn clear(&self) {
    if self.triggered.load(Ordering::Acquire) {
      self.triggered.store(false, Ordering::Release);
      *lock(&self.info) = None;
    }
  }
  pub(super) fn get(&self) -> Option<ReentrantCallInfo> {
    if !self.triggered.load(Ordering::Acquire) {
      return None;
    }
    lock(&self.info).clone()
  }
}
#[derive(Clone)]
pub(crate) struct ActivePluginStack {
  fibers: Vec<u64>,
  reentrant: Arc<ReentrantSlot>,
}
impl ActivePluginStack {
  #[inline]
  pub(in crate::runtime) fn single(fiber_id: u64) -> Self {
    Self { fibers: vec![fiber_id], reentrant: Arc::new(ReentrantSlot::new()) }
  }
  #[inline]
  fn push_cloned(&self, fiber_id: u64) -> Self {
    let mut next = Vec::with_capacity(self.fibers.len() + 1);
    next.extend_from_slice(&self.fibers);
    next.push(fiber_id);
    Self { fibers: next, reentrant: Arc::clone(&self.reentrant) }
  }
  #[inline]
  pub(crate) fn count(&self, fiber_id: u64) -> usize {
    self.fibers.iter().filter(|&&id| id == fiber_id).count()
  }
  #[inline]
  pub(super) fn reentrant_slot(&self) -> Arc<ReentrantSlot> {
    Arc::clone(&self.reentrant)
  }
}
tokio::task_local! { pub(super) static ACTIVE_PLUGIN_STACK: ActivePluginStack; }
pub(super) fn record_active_reentrant_call(plugin_name: String, fiber_id: u64, active_depth: usize) {
  let _ = ACTIVE_PLUGIN_STACK.try_with(|s| s.reentrant.record(ReentrantCallInfo { plugin_name, fiber_id, active_depth }));
}
pub(in crate::runtime) fn clear_active_reentrant_call() {
  let _ = ACTIVE_PLUGIN_STACK.try_with(|s| s.reentrant.clear());
}
pub(in crate::runtime) fn active_plugin_fiber_depth(fiber_id: u64) -> usize {
  ACTIVE_PLUGIN_STACK.try_with(|s| s.count(fiber_id)).unwrap_or(0)
}
pub(super) fn try_push_active_plugin_fiber(fiber_id: u64) -> Result<ActivePluginStack, usize> {
  ACTIVE_PLUGIN_STACK
    .try_with(|s| {
      let d = s.count(fiber_id);
      if d >= 1 { Err(d) } else { Ok(s.push_cloned(fiber_id)) }
    })
    .unwrap_or_else(|_| Ok(ActivePluginStack::single(fiber_id)))
}
pub(crate) fn current_active_plugin_stack() -> Option<ActivePluginStack> {
  ACTIVE_PLUGIN_STACK.try_with(Clone::clone).ok()
}
pub(in crate::runtime) async fn with_active_plugin_fiber<F: Future<Output = T>, T>(fiber_id: u64, fut: F) -> T {
  let next = ACTIVE_PLUGIN_STACK.try_with(|s| s.push_cloned(fiber_id)).unwrap_or_else(|_| ActivePluginStack::single(fiber_id));
  ACTIVE_PLUGIN_STACK.scope(next, fut).await
}
pub(crate) async fn with_inherited_plugin_stack<F: Future<Output = T>, T>(stack: Option<ActivePluginStack>, fut: F) -> T {
  match stack {
    Some(stack) => ACTIVE_PLUGIN_STACK.scope(stack, fut).await,
    None => fut.await,
  }
}
#[inline]
async fn poll_once_ready<T, F: Future<Output = T>>(fut: &mut std::pin::Pin<&mut F>) -> Option<T> {
  std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
}
#[inline]
pub(in crate::runtime) async fn run_with_timeout<T, F: Future<Output = T>>(timeout: Option<Duration>, fut: F) -> Result<T, Duration> {
  let Some(dur) = timeout else {
    return Ok(fut.await);
  };
  let mut fut = pin!(fut);
  if let Some(val) = poll_once_ready(&mut fut).await {
    return Ok(val);
  }
  tokio::time::timeout(dur, fut).await.map_err(|_| dur)
}
#[cold]
async fn race_disposed_slow<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<(Duration, &mut Option<Option<tokio::time::Instant>>)>,
  fut: std::pin::Pin<&mut F>,
) -> Option<Result<T, Duration>> {
  let rx = dispose_rx.get_or_insert_with(|| dispose_tx.subscribe());
  if *rx.borrow() || disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, deadline)) = timeout
    && let Some(instant) = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur))
  {
    return match select(pin!(rx.wait_for(|&d| d)), pin!(tokio::time::timeout_at(instant, fut))).await {
      Either::Left(_) => None,
      Either::Right((res, _)) => Some(res.map_err(|_| dur)),
    };
  }
  match select(pin!(rx.wait_for(|&d| d)), fut).await {
    Either::Left(_) => None,
    Either::Right((val, _)) => Some(Ok(val)),
  }
}
#[inline]
pub(super) async fn race_disposed_inner<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<(Duration, &mut Option<Option<tokio::time::Instant>>)>, fut: F,
) -> Option<Result<T, Duration>> {
  if disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, ref deadline)) = timeout
    && let Some(Some(dl)) = **deadline
    && tokio::time::Instant::now() >= dl
  {
    return Some(Err(dur));
  }
  let mut fut = pin!(fut);
  if let Some(val) = poll_once_ready(&mut fut).await {
    return Some(Ok(val));
  }
  race_disposed_slow(disposed, dispose_tx, dispose_rx, timeout, fut).await
}
pub(in crate::runtime) struct InFlightCompileGuard {
  pub(in crate::runtime) map: InFlightCompileMap,
  pub(in crate::runtime) digest: Blake3Hash,
  pub(in crate::runtime) tx: InFlightCompileSender,
}
impl Drop for InFlightCompileGuard {
  fn drop(&mut self) {
    let mut map = lock(&self.map);
    if map.get(&self.digest).is_some_and(|e| e.same_channel(&self.tx)) {
      map.remove(&self.digest);
    }
  }
}
pub(super) struct CallRaceState {
  pub(super) timeout: Option<Duration>,
  pub(super) deadline: Option<Option<tokio::time::Instant>>,
  pub(super) dispose_rx: Option<watch::Receiver<bool>>,
}
