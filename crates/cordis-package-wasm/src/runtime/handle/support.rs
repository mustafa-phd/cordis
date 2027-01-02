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
pub(in crate::runtime) struct SinglePluginPre {
  pub(in crate::runtime) instance_pre: wasmtime::component::InstancePre<WasmStoreState>,
  pub(in crate::runtime) primary_world: WasmComponentWorld,
  pub(in crate::runtime) exported_worlds: Box<[WasmComponentWorld]>,
  pub(in crate::runtime) cordis_plugin_indices: Option<bindings::PluginIndices>,
  #[cfg(feature = "wasi-http")]
  pub(in crate::runtime) wasi_http_handle_index: Option<wasmtime::component::ComponentExportIndex>,
  #[cfg(feature = "wasi-messaging")]
  pub(in crate::runtime) wasi_messaging_handle_index: Option<wasmtime::component::ComponentExportIndex>,
  pub(in crate::runtime) wasi_cli_command_indices: Option<wasmtime_wasi::p2::bindings::CommandIndices>,
}
impl SinglePluginPre {
  async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    let instance = self.instance_pre.instantiate_async(&mut *store).await?;
    let cordis_plugin = match &self.cordis_plugin_indices {
      Some(indices) => Some(indices.load(&mut *store, &instance)?),
      None => None,
    };
    #[cfg(feature = "wasi-http")]
    let wasi_http_proxy = match &self.wasi_http_handle_index {
      Some(handle_idx) => Some(wasi_http::WasiHttpProxy::from_instance(&mut *store, &instance, handle_idx)?),
      None => None,
    };
    #[cfg(feature = "wasi-messaging")]
    let wasi_messaging_handler = match &self.wasi_messaging_handle_index {
      Some(handle_idx) => Some(super::super::wasi_cloud_messaging::WasiMessagingHandler::from_instance(&mut *store, &instance, handle_idx)?),
      None => None,
    };
    let wasi_cli_command = match &self.wasi_cli_command_indices {
      Some(indices) => Some(indices.load(&mut *store, &instance)?),
      None => None,
    };
    Ok(LiveBindings {
      cordis_plugin,
      #[cfg(feature = "wasi-http")]
      wasi_http_proxy,
      #[cfg(feature = "wasi-messaging")]
      wasi_messaging_handler,
      wasi_cli_command,
    })
  }
}
pub(in crate::runtime) enum PluginPre {
  Single(SinglePluginPre),
  Composed { deps: Vec<wasmtime::component::InstancePre<WasmStoreState>>, dep_indices: Vec<usize>, root: Box<PluginPre> },
}
impl PluginPre {
  pub(in crate::runtime) fn composed_dep_indices(&self) -> &[usize] {
    match self {
      Self::Composed { dep_indices, .. } => dep_indices,
      Self::Single(_) => &[],
    }
  }
  pub(in crate::runtime) fn world(&self) -> WasmComponentWorld {
    match self {
      Self::Single(s) => s.primary_world,
      Self::Composed { root, .. } => root.world(),
    }
  }
  pub(in crate::runtime) fn exported_worlds(&self) -> &[WasmComponentWorld] {
    match self {
      Self::Single(s) => &s.exported_worlds,
      Self::Composed { root, .. } => root.exported_worlds(),
    }
  }
  pub(in crate::runtime) fn exports_world(&self, world: WasmComponentWorld) -> bool {
    self.exported_worlds().contains(&world)
  }
  pub(in crate::runtime) async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    match self {
      Self::Single(s) => s.instantiate_async(store).await,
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
pub(in crate::runtime) struct LiveBindings {
  pub(in crate::runtime) cordis_plugin: Option<bindings::Plugin>,
  #[cfg(feature = "wasi-http")]
  pub(in crate::runtime) wasi_http_proxy: Option<wasi_http::WasiHttpProxy>,
  #[cfg(feature = "wasi-messaging")]
  pub(in crate::runtime) wasi_messaging_handler: Option<super::super::wasi_cloud_messaging::WasiMessagingHandler>,
  pub(in crate::runtime) wasi_cli_command: Option<wasmtime_wasi::p2::bindings::Command>,
}
impl LiveBindings {
  pub(in crate::runtime) fn is_pure_wasi_cli_command(&self) -> bool {
    #[cfg(feature = "wasi-http")]
    let no_http = self.wasi_http_proxy.is_none();
    #[cfg(not(feature = "wasi-http"))]
    let no_http = true;
    #[cfg(feature = "wasi-messaging")]
    let no_messaging = self.wasi_messaging_handler.is_none();
    #[cfg(not(feature = "wasi-messaging"))]
    let no_messaging = true;
    self.wasi_cli_command.is_some() && self.cordis_plugin.is_none() && no_http && no_messaging
  }
  #[cfg(feature = "wasi-cloud")]
  pub(in crate::runtime) fn is_stateless_incoming_handler(&self) -> bool {
    if self.cordis_plugin.is_some() {
      return false;
    }
    #[cfg(feature = "wasi-http")]
    if self.wasi_http_proxy.is_some() {
      return true;
    }
    #[cfg(feature = "wasi-messaging")]
    if self.wasi_messaging_handler.is_some() {
      return true;
    }
    false
  }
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::runtime) struct VerifiedTufMeta {
  pub(in crate::runtime) expires_at: u64,
  pub(in crate::runtime) timestamp_version: u64,
  pub(in crate::runtime) snapshot_version: u64,
  pub(in crate::runtime) targets_role: String,
  pub(in crate::runtime) targets_version: u64,
  pub(in crate::runtime) target_path: String,
  pub(in crate::runtime) timestamp_key_id: Blake3Hash,
  pub(in crate::runtime) snapshot_key_id: Blake3Hash,
  pub(in crate::runtime) targets_key_ids: Box<[Blake3Hash]>,
  pub(in crate::runtime) targets_threshold: usize,
}
impl VerifiedTufMeta {
  pub(in crate::runtime) fn from_verified(snap: &crate::signature::VerifiedSnapshot, targets: &crate::signature::VerifiedTargets, target_path: &str, targets_threshold: usize) -> Self {
    let expires_at = snap.timestamp().expires_at.min(snap.snapshot_expires_at()).min(targets.expires_at());
    Self {
      expires_at,
      timestamp_version: snap.timestamp().version,
      snapshot_version: snap.snapshot_version(),
      targets_role: targets.role().to_owned(),
      targets_version: targets.version(),
      target_path: target_path.to_owned(),
      timestamp_key_id: snap.timestamp_key_id(),
      snapshot_key_id: snap.snapshot_key_id(),
      targets_key_ids: targets.signer_key_ids().to_vec().into_boxed_slice(),
      targets_threshold: targets_threshold.max(1),
    }
  }
  pub(in crate::runtime) fn with_target_path(&self, target_path: &str) -> Self {
    let mut cloned = self.clone();
    cloned.target_path = target_path.to_owned();
    cloned
  }
  pub(in crate::runtime) fn revalidate_at(
    &self, store: &crate::signature::TrustStore, policy: &crate::signature::TufFreshnessPolicy, state: &crate::signature::TufMetadataState, plugin_name: &str, now_unix_secs: u64,
  ) -> Result<(), WasmHostError> {
    use crate::signature::KeyRoles;
    if now_unix_secs > self.expires_at {
      return Err(WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason: format!("cached TUF metadata expired at {} (now: {now_unix_secs})", self.expires_at) });
    }
    if self.timestamp_version < state.timestamp_version {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: plugin_name.to_owned(),
        reason: format!("cached TUF timestamp version {} rolls back current state version {}", self.timestamp_version, state.timestamp_version),
      });
    }
    if self.snapshot_version < state.snapshot_version {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: plugin_name.to_owned(),
        reason: format!("cached TUF snapshot version {} rolls back current state version {}", self.snapshot_version, state.snapshot_version),
      });
    }
    if let Some(&min_targets_ver) = state.target_role_versions.get(self.targets_role.as_str())
      && self.targets_version < min_targets_ver
    {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: plugin_name.to_owned(),
        reason: format!("cached TUF targets role {:?} version {} rolls back current state version {min_targets_ver}", self.targets_role, self.targets_version),
      });
    }
    let required_threshold = policy.targets_threshold.max(1);
    if required_threshold > self.targets_threshold || self.targets_key_ids.len() < required_threshold {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: plugin_name.to_owned(),
        reason: format!("TUF targets threshold increased to {required_threshold} (cached artifact verified with threshold {})", self.targets_threshold),
      });
    }
    store
      .resolve_key_for_role_at(&self.timestamp_key_id, KeyRoles::TIMESTAMP, now_unix_secs)
      .map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason: format!("cached TUF timestamp signer key is no longer valid: {e}") })?;
    store
      .resolve_key_for_role_at(&self.snapshot_key_id, KeyRoles::SNAPSHOT, now_unix_secs)
      .map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason: format!("cached TUF snapshot signer key is no longer valid: {e}") })?;
    let valid_targets_keys = self.targets_key_ids.iter().filter(|k| store.resolve_key_for_role_and_path_at(k, KeyRoles::TARGETS, &self.target_path, now_unix_secs).is_ok()).count();
    if valid_targets_keys < required_threshold {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: plugin_name.to_owned(),
        reason: format!("cached TUF targets signers no longer meet threshold {required_threshold} ({valid_targets_keys} valid remaining)"),
      });
    }
    Ok(())
  }
}
#[derive(Clone)]
pub(in crate::runtime) struct VerifiedDependencyMeta {
  pub(in crate::runtime) name: String,
  pub(in crate::runtime) digest: Blake3Hash,
  pub(in crate::runtime) signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) verified_validity_window: (Option<u64>, Option<u64>),
  pub(in crate::runtime) provenance_signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_finished_on_unix_secs: Option<u64>,
  pub(in crate::runtime) verified_provenance_policy: Option<Arc<crate::signature::SlsaProvenancePolicy>>,
  pub(in crate::runtime) verified_tuf: Option<VerifiedTufMeta>,
  pub(in crate::runtime) capabilities: Option<crate::runtime::WasmCapabilitySet>,
  pub(in crate::runtime) fs_root: Option<String>,
  pub(in crate::runtime) wasi_policy: Option<crate::manifest::WasmWasiPolicy>,
}
#[derive(Clone)]
pub struct CompiledWasmPlugin {
  pub(in crate::runtime) name: String,
  pub(in crate::runtime) root_digest: Blake3Hash,
  pub(in crate::runtime) composition_state_digest: Blake3Hash,
  pub(in crate::runtime) signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_signer_key_id: Option<Blake3Hash>,
  pub(in crate::runtime) provenance_finished_on_unix_secs: Option<u64>,
  pub(in crate::runtime) verified_provenance_policy: Option<Arc<crate::signature::SlsaProvenancePolicy>>,
  pub(in crate::runtime) verified_provenance_subject: Option<String>,
  pub(in crate::runtime) verified_tuf: Option<VerifiedTufMeta>,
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
  #[inline]
  pub fn exported_worlds(&self) -> &[WasmComponentWorld] {
    self.plugin_pre.exported_worlds()
  }
  #[inline]
  pub fn exports_world(&self, world: WasmComponentWorld) -> bool {
    self.plugin_pre.exports_world(world)
  }
  pub fn digest(&self) -> Blake3Hash {
    self.composition_state_digest
  }
  pub fn composition_state_digest(&self) -> Blake3Hash {
    self.composition_state_digest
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
