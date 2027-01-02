mod compile;
mod component;
use super::capability::{CapabilitySource, WasmCapabilityCeilingPolicy, WasmCapabilitySet};
use super::composition::{WasmComponentDependency, compile_composed_pre, composition_cache_key, composition_state_digest};
use super::engine::{
  ComponentSpec, DepCapabilitySpec, InstanceFactory, LazyEventDelivery, PluginInstanceHost, build_engine_components, default_plugin_name_from_path, extract_config_bytes, has_wasm_provenance_suffix,
  has_wasm_sig_suffix, instantiate_plugin_pre, record_wasm_ledger_event, resolve_manifest_plugin_name, validate_fs_root, validate_manifest_config_bytes, validate_wasm_component_header,
  validate_wasm_file_path,
};
use super::handle::{
  CachedCompiledPlugin, CompiledWasmPlugin, InFlightCompileGuard, InFlightCompileMap, InFlightCompileOutcome, InFlightCompileSender, PluginPre, VerifiedDependencyMeta, VerifiedTufMeta,
  WasmPluginHandle, WasmPluginHandleSlot, WasmPluginObserver, current_active_plugin_stack, run_with_timeout,
};
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::{
  rpc::PluginResourceRegistry,
  store::{CompiledWasiPolicy, WasmStoreState},
};
use crate::signature::{
  CachedProvenance, DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, SlsaProvenancePolicy, TrustStore, TufFreshnessPolicy, TufMetadataBundle, TufMetadataState, VerifiedProvenanceCacheKey, VerifiedSigCacheKey,
  VerifiedTargets, VerifiedWasmArtifact, WasmSignedEnvelope, WasmTrustPolicy, decode_wasm_envelope, discover_tuf_bundle_in_cap_dir, discover_tuf_bundle_in_dir, load_tuf_state,
  manifest_canonical_digest, map_provenance_err, reject_unbound_policy_overrides, revalidate_cached_signer_at, update_tuf_state_locked, verified_sig_cache_key, verify_tuf_bundle_for_wasm_at,
  verify_wasm_envelope_cached_with_precomputed_digest_at, verify_wasm_provenance_cached_at, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};
use crate::{
  abi::WasmLogSink,
  error::{WasmErrorContext, WasmHostError, WasmLifecycleStage},
  limits::{WasmResourceLimits, WasmResourceProfile},
  manifest::{WasmPluginManifest, WasmWasiPolicy, parse_blake3_hex, read_regular_file_bounded_io, read_regular_file_relative_bounded_io},
  safe_open::{CapDir, is_symlink_io_error, open_dir_nofollow},
};
use cordis_core::LruCache;
use cordis_core::{
  lock::{lock, read, write},
  {Component, CoreError, EffectOutput, Inject},
};
use cordis_integrity::{
  Blake3Hash, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash,
  fxhash::{FxHashMap, FxHashSet},
};
use std::{
  collections::{HashMap, VecDeque},
  path::{Path, PathBuf},
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, OnceLock, RwLock},
};
use tokio::sync::watch;
use wasmtime::{
  component::{Component as WasmComponent, Linker},
  {Cache, Engine},
};
static NEXT_TRUST_STORE_GEN: AtomicU64 = AtomicU64::new(1);
#[inline]
fn next_trust_store_gen() -> u64 {
  NEXT_TRUST_STORE_GEN.fetch_add(1, Ordering::Relaxed)
}
#[inline]
fn merge_validity_windows(a: (Option<u64>, Option<u64>), b: (Option<u64>, Option<u64>)) -> (Option<u64>, Option<u64>) {
  (a.0.map_or(b.0, |x| Some(b.0.map_or(x, |y| x.max(y)))), a.1.map_or(b.1, |x| Some(b.1.map_or(x, |y| x.min(y)))))
}
fn compile_component_pre(engine: &Engine, linker: &Linker<WasmStoreState>, bytes: &[u8], deps: &[WasmComponentDependency]) -> wasmtime::Result<PluginPre> {
  if deps.is_empty() {
    let comp = WasmComponent::new(engine, bytes)?;
    instantiate_plugin_pre(linker, &comp)
  } else {
    compile_composed_pre(engine, linker, bytes, deps)
  }
}
fn clamp_wasi_with_limits(policy: &WasmWasiPolicy, ceiling: &WasmWasiPolicy, l: &WasmResourceLimits) -> WasmWasiPolicy {
  policy.clamp_to(
    ceiling,
    crate::manifest::WasmWasiClampLimits {
      allow_stdin: l.wasi_allow_stdin,
      allow_stdout: l.wasi_allow_stdout,
      allow_stderr: l.wasi_allow_stderr,
      allow_env: l.wasi_allow_env,
      allow_args: l.wasi_allow_args,
      allow_wall_clock: l.wasi_allow_wall_clock,
      allow_monotonic_clock: l.wasi_allow_monotonic_clock,
      allow_random: l.wasi_allow_random,
      allow_tcp: l.wasi_allow_tcp,
      allow_udp: l.wasi_allow_udp,
      allow_ip_name_lookup: l.wasi_allow_ip_name_lookup,
      max_env_entries: l.max_wasi_env_entries,
      max_args: l.max_wasi_args,
      max_socket_addrs: l.max_wasi_socket_addrs,
      max_stdio_line_bytes: l.effective_max_stdio_line_bytes(),
      max_stdio_buffer_bytes: l.effective_max_stdio_buffer_bytes(),
    },
  )
}
struct CachedComponentEntry {
  plugin: CachedCompiledPlugin,
  member_digests: Box<[Blake3Hash]>,
}
struct ComponentCache {
  cap: usize,
  lru: LruCache<Blake3Hash, CachedComponentEntry>,
  by_component: FxHashMap<Blake3Hash, FxHashSet<Blake3Hash>>,
}
impl ComponentCache {
  fn with_capacity(cap: usize) -> Self {
    Self { cap, lru: LruCache::with_capacity(cap), by_component: FxHashMap::default() }
  }
  fn len(&self) -> usize {
    self.lru.len()
  }
  fn reverse_index_counts(&self) -> (usize, usize) {
    (self.by_component.len(), self.by_component.values().map(FxHashSet::len).sum())
  }
  fn get(&mut self, key: &Blake3Hash) -> Option<&CachedCompiledPlugin> {
    self.lru.get(key).map(|entry| &entry.plugin)
  }
  fn remove_reverse_links(&mut self, key: &Blake3Hash, member_digests: &[Blake3Hash]) {
    for digest in member_digests {
      if let Some(bucket) = self.by_component.get_mut(digest) {
        bucket.remove(key);
        if bucket.is_empty() {
          self.by_component.remove(digest);
        }
      }
    }
  }
  fn insert(&mut self, key: Blake3Hash, val: CachedCompiledPlugin, member_digests: &[Blake3Hash]) {
    if self.cap == 0 {
      return;
    }
    if let Some(prev) = self.lru.remove(&key) {
      self.remove_reverse_links(&key, &prev.member_digests);
    }
    let mut links = Vec::with_capacity(member_digests.len());
    for &digest in member_digests {
      if digest != key && self.by_component.entry(digest).or_default().insert(key) {
        links.push(digest);
      }
    }
    let entry = CachedComponentEntry { plugin: val, member_digests: links.into_boxed_slice() };
    if let Some((evicted_key, evicted_entry)) = self.lru.insert_with_evicted(key, entry) {
      self.remove_reverse_links(&evicted_key, &evicted_entry.member_digests);
    }
  }
  fn evict_by_digest(&mut self, digest: &Blake3Hash) -> bool {
    let mut removed = false;
    if let Some(entry) = self.lru.remove(digest) {
      self.remove_reverse_links(digest, &entry.member_digests);
      removed = true;
    }
    if let Some(keys) = self.by_component.remove(digest) {
      for key in keys {
        if let Some(entry) = self.lru.remove(&key) {
          self.remove_reverse_links(&key, &entry.member_digests);
          removed = true;
        }
      }
    }
    removed
  }
  fn clear(&mut self) {
    self.lru.clear();
    self.by_component.clear();
  }
}
struct PreparedWasmMeta {
  name: String,
  digest: Blake3Hash,
  composed_digest: Blake3Hash,
  composition_state_digest: Blake3Hash,
  signer: Option<Blake3Hash>,
  provenance_signer_key_id: Option<Blake3Hash>,
  provenance_finished_on_unix_secs: Option<u64>,
  verified_provenance_policy: Option<Arc<SlsaProvenancePolicy>>,
  verified_provenance_subject: Option<String>,
  verified_tuf: Option<VerifiedTufMeta>,
  verified_manifest_digest: Option<Blake3Hash>,
  verified_manifest_envelope: Option<Arc<WasmSignedEnvelope>>,
  trust_store_gen: u64,
  verified_validity_window: (Option<u64>, Option<u64>),
  dependencies: Vec<VerifiedDependencyMeta>,
}
struct PreparedWasmModule {
  bytes: Vec<u8>,
  meta: PreparedWasmMeta,
}
/// Options controlling verification, manifest binding, and digest-skip caching in [`WasmPluginLoader::compile`].
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
  pub envelope: Option<WasmSignedEnvelope>,
  pub manifest: Option<WasmPluginManifest>,
  pub provenance: Option<DsseEnvelope>,
  pub tuf_metadata: Option<TufMetadataBundle>,
  pub skip_if_digest: Option<Blake3Hash>,
}
/// Options for building a Cordis [`Component`] via [`WasmPluginLoader::into_component`].
#[derive(Clone, Default)]
pub struct ComponentOptions {
  pub inject: Inject,
  pub manifest: Option<WasmPluginManifest>,
  pub observer: Option<WasmPluginObserver>,
}
struct ModuleRootAnchor {
  canonical_root: PathBuf,
  dir: CapDir,
}
#[derive(Clone)]
pub struct WasmPluginLoader {
  engine: Engine,
  linker: Arc<Linker<WasmStoreState>>,
  compilation_cache: Option<Cache>,
  limits: Arc<WasmResourceLimits>,
  wasi_policy: Arc<CompiledWasiPolicy>,
  #[cfg(feature = "wasi-http")]
  wasi_http: wasi_http::WasiHttpHostState,
  #[cfg(feature = "wasi-cloud")]
  kv_store: Option<crate::stores::KvStore>,
  #[cfg(feature = "wasi-cloud")]
  variables_store: Option<crate::stores::VariablesStore>,
  #[cfg(feature = "wasi-cloud")]
  blob_store: Option<crate::stores::BlobStore>,
  #[cfg(feature = "wasi-messaging")]
  messaging_broker: Option<crate::stores::MessagingBroker>,
  #[cfg(feature = "wasi-cloud")]
  sql_store: Option<crate::stores::SqlStore>,
  #[cfg(feature = "wasi-cloud")]
  secrets_store: Option<crate::stores::SecretsStore>,
  wasi_policy_error: Option<String>,
  fs_root: Option<Arc<str>>,
  log_sink: Option<WasmLogSink>,
  module_root: Option<PathBuf>,
  module_root_anchor: Arc<OnceLock<ModuleRootAnchor>>,
  capability_ceiling: WasmCapabilityCeilingPolicy,
  trust_policy: WasmTrustPolicy,
  trust_store: Arc<RwLock<(Arc<TrustStore>, u64)>>,
  trust_store_gen: Arc<AtomicU64>,
  verified_signatures: Arc<Mutex<LruCache<VerifiedSigCacheKey, ()>>>,
  provenance_policy: Option<Arc<SlsaProvenancePolicy>>,
  verified_provenances: Arc<Mutex<LruCache<VerifiedProvenanceCacheKey, CachedProvenance>>>,
  tuf_policy: Option<Arc<TufFreshnessPolicy>>,
  tuf_state: Arc<Mutex<TufMetadataState>>,
  clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
  ledger: Arc<Mutex<IntegrityLedger>>,
  component_cache: Arc<Mutex<ComponentCache>>,
  in_flight: InFlightCompileMap,
  tick_epoch: Arc<AtomicU64>,
  dependencies: Arc<[WasmComponentDependency]>,
}
/// Source artifact passed to [`WasmPluginLoader::compile`].
#[derive(Debug, Clone)]
pub enum WasmSource {
  Bytes { name: String, bytes: Vec<u8> },
  File(PathBuf),
}
enum ResolvedModuleTarget<'a> {
  Confined { anchor: &'a ModuleRootAnchor, rel: PathBuf, display: PathBuf },
  Unconfined(PathBuf),
}
impl PreparedWasmMeta {
  fn into_compiled(self, cached: CachedCompiledPlugin) -> CompiledWasmPlugin {
    CompiledWasmPlugin {
      name: self.name,
      root_digest: self.digest,
      composition_state_digest: self.composition_state_digest,
      signer_key_id: self.signer,
      provenance_signer_key_id: self.provenance_signer_key_id,
      provenance_finished_on_unix_secs: self.provenance_finished_on_unix_secs,
      verified_provenance_policy: self.verified_provenance_policy,
      verified_provenance_subject: self.verified_provenance_subject,
      verified_tuf: self.verified_tuf,
      verified_manifest_digest: self.verified_manifest_digest,
      verified_manifest_envelope: self.verified_manifest_envelope,
      trust_store_gen: self.trust_store_gen,
      verified_validity_window: self.verified_validity_window,
      dependencies: self.dependencies,
      plugin_pre: cached.plugin_pre,
    }
  }
}
impl WasmSource {
  pub fn bytes(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
    Self::Bytes { name: name.into(), bytes: bytes.into() }
  }
  pub fn file(path: impl Into<PathBuf>) -> Self {
    Self::File(path.into())
  }
}
impl CompileOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_provenance(provenance: DsseEnvelope) => provenance = Some(provenance);
    with_tuf_metadata(tuf_metadata: TufMetadataBundle) => tuf_metadata = Some(tuf_metadata);
    with_skip_if_digest(digest: Option<Blake3Hash>) => skip_if_digest = digest;
  }
}
impl ComponentOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_builders! {
    with_inject(inject: Inject) => inject = inject;
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_observer(observer: WasmPluginObserver) => observer = Some(observer);
    with_optional_observer(observer: Option<WasmPluginObserver>) => observer = observer;
  }
}
impl ResolvedModuleTarget<'_> {
  fn display_path(&self) -> &Path {
    match self {
      Self::Confined { display, .. } => display,
      Self::Unconfined(p) => p,
    }
  }
}
macro_rules! loader_accessors {
  ($($(#[$meta:meta])* $name:ident (&$self:ident) -> $ret:ty => $body:expr;)+) => {
    $($(#[$meta])* pub fn $name(&$self) -> $ret { $body })+
  };
}
impl WasmPluginLoader {
  pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
    Self::build_with_log_sink(limits, None)
  }
  pub fn with_defaults() -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::default())
  }
  pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::from_profile(profile))
  }
  /// Registers custom host WIT interfaces or functions on the loader's Wasmtime component linker.
  ///
  /// The hook runs on a cloned [`wasmtime::component::Linker<WasmStoreState>`] and resets the
  /// loader's compiled-component cache so subsequent compilations link against the updated host
  /// bindings.
  pub fn with_linker_hook<F>(mut self, hook: F) -> Result<Self, WasmHostError>
  where
    F: FnOnce(&mut Linker<WasmStoreState>) -> wasmtime::Result<()>,
  {
    let mut linker = (*self.linker).clone();
    hook(&mut linker).map_err(WasmHostError::Wasmtime)?;
    self.linker = Arc::new(linker);
    let cache_cap = lock(&self.component_cache).cap;
    self.component_cache = Arc::new(Mutex::new(ComponentCache::with_capacity(cache_cap)));
    self.in_flight = Arc::new(Mutex::new(HashMap::new()));
    Ok(self)
  }
  pub fn with_trusted_key(self, pk: MlDsa65PublicKey) -> Self {
    let mut next = (*read(&self.trust_store).0).clone();
    let _ = next.insert(pk);
    self.replace_trust_store(next);
    self
  }
  pub fn with_trust_store(self, store: TrustStore) -> Self {
    self.replace_trust_store(store);
    self
  }
  /// Atomically replaces the active [`TrustStore`] without rebuilding the loader.
  pub fn replace_trust_store(&self, store: TrustStore) {
    let next_gen = next_trust_store_gen();
    *write(&self.trust_store) = (Arc::new(store), next_gen);
    self.trust_store_gen.store(next_gen, Ordering::Release);
  }
  fn load_trust_store(&self) -> (Arc<TrustStore>, u64) {
    let guard = read(&self.trust_store);
    (Arc::clone(&guard.0), guard.1)
  }
  fn build_with_log_sink(limits: WasmResourceLimits, log_sink: Option<WasmLogSink>) -> Result<Self, WasmHostError> {
    let (built, dw) = (build_engine_components(&limits)?, WasmWasiPolicy::bounded_logger());
    let (wasi_policy, cap, init_gen) = (Arc::new(CompiledWasiPolicy::new(clamp_wasi_with_limits(&dw, &dw, &limits), &limits)), limits.max_cached_components, next_trust_store_gen());
    Ok(Self {
      engine: built.engine,
      linker: built.linker,
      compilation_cache: built.compilation_cache,
      limits: Arc::new(limits),
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: wasi_http::WasiHttpHostState::new(),
      #[cfg(feature = "wasi-cloud")]
      kv_store: None,
      #[cfg(feature = "wasi-cloud")]
      variables_store: None,
      #[cfg(feature = "wasi-cloud")]
      blob_store: None,
      #[cfg(feature = "wasi-messaging")]
      messaging_broker: None,
      #[cfg(feature = "wasi-cloud")]
      sql_store: None,
      #[cfg(feature = "wasi-cloud")]
      secrets_store: None,
      wasi_policy_error: None,
      fs_root: None,
      log_sink,
      module_root: None,
      module_root_anchor: Arc::default(),
      capability_ceiling: WasmCapabilityCeilingPolicy::deny_all(),
      trust_policy: WasmTrustPolicy::Strict,
      trust_store: Arc::new(RwLock::new((Arc::new(TrustStore::new()), init_gen))),
      trust_store_gen: Arc::new(AtomicU64::new(init_gen)),
      verified_signatures: Arc::new(Mutex::new(LruCache::with_capacity(cap.clamp(64, 1024)))),
      provenance_policy: None,
      verified_provenances: Arc::new(Mutex::new(LruCache::with_capacity(cap.clamp(64, 1024)))),
      tuf_policy: None,
      tuf_state: Arc::new(Mutex::new(TufMetadataState::new())),
      clock: None,
      ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
      component_cache: Arc::new(Mutex::new(ComponentCache::with_capacity(cap))),
      in_flight: Arc::default(),
      tick_epoch: built.tick_epoch,
      dependencies: Arc::from([]),
    })
  }
  /// Registers a local/configured WASM dependency component whose exported WIT interfaces
  /// can be imported by components compiled through this loader.
  pub fn with_dependency(mut self, dep: WasmComponentDependency) -> Self {
    let mut next = self.dependencies.to_vec();
    next.push(dep);
    self.dependencies = Arc::from(next);
    self
  }
  /// Registers multiple WASM dependency components for component-to-component composition.
  pub fn with_dependencies(mut self, deps: impl IntoIterator<Item = WasmComponentDependency>) -> Self {
    let mut next = self.dependencies.to_vec();
    next.extend(deps);
    self.dependencies = Arc::from(next);
    self
  }
  pub fn with_fs_root(mut self, root: impl Into<String>) -> Result<Self, WasmHostError> {
    self.fs_root = Some(Arc::from(validate_fs_root(&root.into())?));
    Ok(self)
  }
  pub fn with_wasi_policy(mut self, policy: WasmWasiPolicy) -> Self {
    self.wasi_policy_error = policy.validate().err().map(|e| e.to_string());
    self.wasi_policy = Arc::new(CompiledWasiPolicy::new(clamp_wasi_with_limits(&policy, &policy, &self.limits), &self.limits));
    drop(policy);
    self
  }
  pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
    self.module_root = Some(root.into());
    self.module_root_anchor = Arc::new(OnceLock::new());
    self
  }
  pub fn with_provenance_policy(mut self, policy: SlsaProvenancePolicy) -> Self {
    let cap = self.limits.max_cached_components.clamp(64, 1024);
    self.provenance_policy = Some(Arc::new(policy));
    self.verified_provenances = Arc::new(Mutex::new(LruCache::with_capacity(cap)));
    self
  }
  /// Enables TUF Timestamp -> Snapshot -> Targets freshness and rollback verification.
  /// If `policy.state_path` is set and exists on disk, persisted rollback state is loaded immediately.
  pub fn with_tuf_policy(mut self, policy: TufFreshnessPolicy) -> Result<Self, WasmHostError> {
    let initial = match policy.state_path.as_deref() {
      Some(p) => load_tuf_state(p).map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: p.display().to_string(), reason: format!("failed to load persisted TUF state: {e}") })?,
      None => TufMetadataState::new(),
    };
    self.tuf_policy = Some(Arc::new(policy));
    self.tuf_state = Arc::new(Mutex::new(initial));
    Ok(self)
  }
  /// Overrides the Unix-second wall clock used for signature and SLSA provenance freshness checks.
  pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
    self.clock = Some(clock);
    self
  }
  pub(super) fn now_unix_secs(&self) -> Result<u64, WasmHostError> {
    if let Some(ref clock) = self.clock {
      return Ok(clock());
    }
    cordis_integrity::current_unix_secs("WasmPluginLoader::now_unix_secs").map_err(|e| WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() })
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_http_policy(mut self, policy: &super::http_policy::WasmHttpPolicy) -> Self {
    self.wasi_http.apply_policy(policy);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_outbound_tls(mut self, tls: super::http_policy::HttpTlsConfig) -> Self {
    self.wasi_http.tls_policy.default_tls = Some(tls);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_client_tls(mut self, rule: super::http_policy::WasmOutboundTlsConfig) -> Self {
    self.wasi_http.tls_policy.rules.push(rule);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_client_tls_rules(mut self, rules: impl IntoIterator<Item = super::http_policy::WasmOutboundTlsConfig>) -> Self {
    self.wasi_http.tls_policy.rules.extend(rules);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_outbound_tls_policy(mut self, policy: super::http_policy::WasmOutboundTlsPolicy) -> Self {
    self.wasi_http.tls_policy = policy;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_allow_loopback_http(mut self, allow: bool) -> Self {
    self.wasi_http.policy.allow_loopback = allow;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_block_private_ips(mut self, block: bool) -> Self {
    self.wasi_http.policy.block_private_ips = block;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_max_http_chain_depth(mut self, max_depth: u8) -> Self {
    self.wasi_http.max_chain_depth = max_depth.clamp(1, wasi_http::MAX_HTTP_CHAIN_DEPTH_CAP);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn register_local_http_service(&self, service_name: &str, handle: WasmPluginHandle) -> Result<(), WasmHostError> {
    self.wasi_http.register_local_service(service_name, handle)
  }
  #[cfg(feature = "wasi-http")]
  pub fn unregister_local_http_service(&self, service_name: &str) -> bool {
    self.wasi_http.unregister_local_service(service_name)
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_outbound_http_hook(self, hook: wasi_http::WasiHttpOutboundHook) -> Self {
    self.wasi_http.set_outbound_hook(Some(hook));
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn set_outbound_http_hook(&self, hook: Option<wasi_http::WasiHttpOutboundHook>) {
    self.wasi_http.set_outbound_hook(hook)
  }
  opt_builders! {
    with_log_sink(sink: WasmLogSink) => log_sink = Some(sink);
    #[cfg(feature = "wasi-cloud")]
    with_kv_store(store: crate::stores::KvStore) => kv_store = Some(store);
    #[cfg(feature = "wasi-cloud")]
    with_variables_store(store: crate::stores::VariablesStore) => variables_store = Some(store);
    #[cfg(feature = "wasi-cloud")]
    with_blob_store(store: crate::stores::BlobStore) => blob_store = Some(store);
    #[cfg(feature = "wasi-messaging")]
    with_messaging_broker(broker: crate::stores::MessagingBroker) => messaging_broker = Some(broker);
    #[cfg(feature = "wasi-cloud")]
    with_sql_store(store: crate::stores::SqlStore) => sql_store = Some(store);
    #[cfg(feature = "wasi-cloud")]
    with_secrets_store(store: crate::stores::SecretsStore) => secrets_store = Some(store);
    with_trust_policy(p: WasmTrustPolicy) => trust_policy = p;
    with_capabilities(c: WasmCapabilitySet) => capability_ceiling = WasmCapabilityCeilingPolicy::Allowlist(c);
    with_per_plugin_capabilities(c: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) => capability_ceiling = WasmCapabilityCeilingPolicy::per_plugin(c);
    with_capability_ceiling(p: WasmCapabilityCeilingPolicy) => capability_ceiling = p;
  }
  loader_accessors! {
    #[cfg(feature = "wasi-http")] allow_loopback_http(&self) -> bool => self.wasi_http.policy.allow_loopback;
    #[cfg(feature = "wasi-http")] outbound_tls_policy(&self) -> &super::http_policy::WasmOutboundTlsPolicy => &self.wasi_http.tls_policy;
    trust_policy(&self) -> WasmTrustPolicy => self.trust_policy;
    trust_store(&self) -> Arc<TrustStore> => Arc::clone(&read(&self.trust_store).0);
    provenance_policy(&self) -> Option<&SlsaProvenancePolicy> => self.provenance_policy.as_deref();
    tuf_policy(&self) -> Option<&TufFreshnessPolicy> => self.tuf_policy.as_deref();
    tuf_state(&self) -> TufMetadataState => lock(&self.tuf_state).clone();
    ledger_snapshot(&self) -> IntegrityLedger => lock(&self.ledger).clone();
    ledger_len(&self) -> usize => lock(&self.ledger).len();
    verify_ledger(&self) -> Result<(), IntegrityError> => lock(&self.ledger).verify();
    fs_root(&self) -> Option<&str> => self.fs_root.as_deref();
    log_sink(&self) -> Option<&WasmLogSink> => self.log_sink.as_ref();
    #[cfg(feature = "wasi-cloud")] kv_store(&self) -> Option<&crate::stores::KvStore> => self.kv_store.as_ref();
    #[cfg(feature = "wasi-cloud")] variables_store(&self) -> Option<&crate::stores::VariablesStore> => self.variables_store.as_ref();
    #[cfg(feature = "wasi-cloud")] blob_store(&self) -> Option<&crate::stores::BlobStore> => self.blob_store.as_ref();
    #[cfg(feature = "wasi-messaging")] messaging_broker(&self) -> Option<&crate::stores::MessagingBroker> => self.messaging_broker.as_ref();
    #[cfg(feature = "wasi-cloud")] sql_store(&self) -> Option<&crate::stores::SqlStore> => self.sql_store.as_ref();
    #[cfg(feature = "wasi-cloud")] secrets_store(&self) -> Option<&crate::stores::SecretsStore> => self.secrets_store.as_ref();
    wasi_policy(&self) -> &WasmWasiPolicy => &self.wasi_policy.policy;
    module_root(&self) -> Option<&Path> => self.module_root.as_deref();
    capabilities(&self) -> &WasmCapabilitySet => self.capability_ceiling.as_allowlist();
    capability_ceiling(&self) -> &WasmCapabilityCeilingPolicy => &self.capability_ceiling;
    compilation_cache_dir(&self) -> Option<&Path> => self.compilation_cache.as_ref().map(|c| c.directory().as_path());
    compilation_cache_hits(&self) -> usize => self.compilation_cache.as_ref().map_or(0, Cache::cache_hits);
    compilation_cache_misses(&self) -> usize => self.compilation_cache.as_ref().map_or(0, Cache::cache_misses);
    cached_component_count(&self) -> usize => self.lock_cache().len();
    #[doc(hidden)] cached_component_reverse_index_counts(&self) -> (usize, usize) => self.lock_cache().reverse_index_counts();
    engine(&self) -> &Engine => &self.engine;
    limits(&self) -> &WasmResourceLimits => &self.limits;
  }
  fn record_ledger_event(&self, kind: &str, name: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
    record_wasm_ledger_event(&self.ledger, kind, name, digest, signer)
  }
  fn reject_unsigned(&self, plugin_name: String, digest: Blake3Hash) -> WasmHostError {
    self.record_ledger_event("wasm.rejected", &plugin_name, digest, None);
    WasmHostError::UnsignedPluginRejected { plugin_name }
  }
  fn validate_loader_wasi_policy(&self) -> Result<(), WasmHostError> {
    self.wasi_policy_error.as_ref().map_or(Ok(()), |msg| Err(WasmHostError::InvalidManifest(msg.clone())))
  }
}
macro_rules! loader_cap_builders {
  (infallible: $($fn:ident),+ $(,)?; fallible: $($ffn:ident),+ $(,)? $(;)?) => {
    impl WasmPluginLoader {
      $(
        pub fn $fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, items: I) -> Self {
          let caps = self.capability_ceiling.as_allowlist_mut();
          *caps = std::mem::take(caps).$fn(items);
          self
        }
      )+
      $(
        pub fn $ffn<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, items: I) -> Result<Self, WasmHostError> {
          let caps = self.capability_ceiling.as_allowlist_mut();
          *caps = std::mem::take(caps).$ffn(items)?;
          Ok(self)
        }
      )+
    }
  };
}
loader_cap_builders!(
  infallible: with_allowed_inject, with_allowed_events, with_allowed_env, with_allowed_kv_stores, with_allowed_variables, with_allowed_provides, with_allowed_blob_containers, with_allowed_sql_databases, with_allowed_secrets, with_allowed_secret_reveals;
  fallible: with_allowed_outbound_hosts, with_allowed_messaging_topics;
);
impl WasmPluginLoader {
  fn verify_manifest_signature_with_store(
    &self, trust_store: &TrustStore, m: &WasmPluginManifest, fallback_name: Option<&str>, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest_digest: Blake3Hash,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    let manifest_name = Some(m.name.trim()).filter(|s| !s.is_empty());
    let resolved_name = manifest_name.or_else(|| fallback_name.map(str::trim).filter(|s| !s.is_empty()));
    let expected_name = manifest_name.filter(|_| env.body.plugin_name.is_some());
    verify_wasm_envelope_cached_with_precomputed_digest_at(trust_store, digest, env, expected_name, resolved_name, Some(manifest_digest), self.now_unix_secs()?, &self.verified_signatures)
  }
  fn manifest_signature_eligible_for_passthrough(&self, m: &WasmPluginManifest, fallback_name: Option<&str>) -> bool {
    let Some(ref env) = m.signature else {
      return false;
    };
    let Some(expected_hex) = m.expected_blake3.as_deref() else {
      return false;
    };
    let Ok(digest) = parse_blake3_hex(expected_hex) else {
      return false;
    };
    let (store, _) = self.load_trust_store();
    self.verify_manifest_signature_with_store(&store, m, fallback_name, digest, env, manifest_canonical_digest(m)).is_ok()
  }
  #[inline]
  fn resolve_canonical_plugin_name<'a>(manifest_name: &'a str, compiled_name: &'a str, manifest_sig_verified: bool) -> &'a str {
    let (trimmed_manifest, trimmed_compiled) = (manifest_name.trim(), compiled_name.trim());
    if !trimmed_manifest.is_empty() && (manifest_sig_verified || trimmed_manifest == trimmed_compiled) { trimmed_manifest } else { trimmed_compiled }
  }
  pub fn resolve_manifest_inject(&self, m: &WasmPluginManifest) -> Inject {
    self.resolve_manifest_inject_for_plugin(m, None)
  }
  /// Resolves the allowed [`Inject`] set for `m` under the loader's capability ceiling,
  /// applying the verified canonical plugin identity rule when a host-supplied `compiled_name` is provided.
  pub fn resolve_manifest_inject_for_plugin(&self, m: &WasmPluginManifest, compiled_name: Option<&str>) -> Inject {
    if m.inject.is_empty() {
      return Inject::default();
    }
    let allowed = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.allowed_inject(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let sig_verified = m.signature.is_some() && self.manifest_signature_eligible_for_passthrough(m, compiled_name);
        let sig_invalid = m.signature.is_some() && !sig_verified;
        let key = match compiled_name {
          Some(host_label) => Self::resolve_canonical_plugin_name(&m.name, host_label, sig_verified),
          None => m.name.trim(),
        };
        let ceiling = if sig_invalid || key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) };
        ceiling.allowed_inject()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => {
        if self.manifest_signature_eligible_for_passthrough(m, compiled_name) {
          return Inject::from_names(m.inject.iter().cloned());
        }
        fallback.allowed_inject()
      }
    };
    if allowed.is_empty() {
      return Inject::default();
    }
    let (small, large) = if m.inject.len() <= allowed.len() { (&m.inject, allowed) } else { (allowed, &m.inject) };
    Inject::from_names(small.iter().filter(|s| large.contains(*s)).cloned())
  }
  pub fn resolve_manifest_limits(&self, m: &WasmPluginManifest) -> Result<WasmResourceLimits, WasmHostError> {
    self.limits.apply_manifest_profile_and_limits(m.profile, m.limits.as_ref())
  }
  pub fn resolve_manifest_wasi_policy(&self, m: &WasmPluginManifest) -> Result<WasmWasiPolicy, WasmHostError> {
    let l = self.resolve_manifest_limits(m)?;
    self.resolve_manifest_wasi_policy_with_limits(m, &l)
  }
  pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
    let raw_digest = blake3_hash(bytes);
    let composed_key = composition_cache_key(raw_digest, &self.dependencies);
    let mut cache = self.lock_cache();
    let mut evicted = cache.evict_by_digest(&composed_key);
    if raw_digest != composed_key {
      evicted |= cache.evict_by_digest(&raw_digest);
    }
    evicted
  }
  pub fn clear_component_cache(&self) {
    self.lock_cache().clear();
  }
  #[doc(hidden)]
  pub fn reinsert_cached_component_for_test(&self, root_bytes: &[u8], member_digests: &[Blake3Hash]) -> bool {
    let key = composition_cache_key(blake3_hash(root_bytes), &self.dependencies);
    let mut cache = self.lock_cache();
    let Some(existing) = cache.get(&key).cloned() else {
      return false;
    };
    cache.insert(key, existing, member_digests);
    true
  }
  fn lock_cache(&self) -> std::sync::MutexGuard<'_, ComponentCache> {
    lock(&self.component_cache)
  }
  fn lock_in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
    lock(&self.in_flight)
  }
  pub fn increment_epoch(&self) {
    self.tick_epoch.fetch_add(1, Ordering::Release);
    self.engine.increment_epoch();
  }
  fn check_wasm_bytes_len(&self, name: &str, bytes: &[u8]) -> Result<(), WasmHostError> {
    if bytes.len() > self.limits.max_wasm_module_bytes {
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: bytes.len(), max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)));
    }
    Ok(())
  }
  fn verify_envelope_sync(
    &self, trust_store: &TrustStore, name: &str, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest_name: Option<&str>, manifest_digest: Option<Blake3Hash>,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    verify_wasm_envelope_cached_with_precomputed_digest_at(trust_store, digest, env, Some(name), manifest_name, manifest_digest, self.now_unix_secs()?, &self.verified_signatures)
      .inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id)))
  }
  fn load_sidecar_envelope_sync(&self, path: &Path, name: &str, bytes: &[u8], digest: Option<Blake3Hash>) -> Result<WasmSignedEnvelope, WasmHostError> {
    let (sig_path, reject) = (wasm_signature_sidecar_path(path), || self.record_ledger_event("wasm.rejected", name, digest.unwrap_or_else(|| blake3_hash(bytes)), None));
    let confined = self.resolve_confined_path_sync(&sig_path, compile::ConfinedArtifactKind::Signature).inspect_err(|_| reject())?;
    let sig_bytes = Self::read_resolved_file_bounded(&confined, self.limits.max_signature_bytes, compile::ConfinedArtifactKind::Signature).inspect_err(|_| reject())?;
    decode_wasm_envelope(&sig_bytes).inspect_err(|_| reject())
  }
  fn load_sidecar_provenance_sync(&self, path: &Path, name: &str, digest: Blake3Hash) -> Result<DsseEnvelope, WasmHostError> {
    let (prov_path, reject) = (wasm_provenance_sidecar_path(path), || self.record_ledger_event("wasm.rejected", name, digest, None));
    let confined = self.resolve_confined_path_sync(&prov_path, compile::ConfinedArtifactKind::Provenance).inspect_err(|_| reject())?;
    let prov_bytes = Self::read_resolved_file_bounded(&confined, MAX_DSSE_ENVELOPE_BYTES, compile::ConfinedArtifactKind::Provenance).inspect_err(|_| reject())?;
    let json = std::str::from_utf8(&prov_bytes)
      .map_err(|err| WasmHostError::IntegrityMismatch { plugin_name: name.to_owned(), reason: format!("invalid UTF-8 in SLSA provenance sidecar {}: {err}", prov_path.display()) })
      .inspect_err(|_| reject())?;
    DsseEnvelope::from_json(json)
      .map_err(|err| WasmHostError::IntegrityMismatch { plugin_name: name.to_owned(), reason: format!("invalid SLSA provenance sidecar {}: {err}", prov_path.display()) })
      .inspect_err(|_| reject())
  }
  fn read_verified_wasm_file(&self, path: &Path) -> Result<(PathBuf, Vec<u8>, Blake3Hash), WasmHostError> {
    let resolved = self.resolve_confined_path_sync(path, compile::ConfinedArtifactKind::Module)?;
    let (bytes, display) = (Self::read_resolved_file_bounded(&resolved, self.limits.max_wasm_module_bytes, compile::ConfinedArtifactKind::Module)?, resolved.display_path().to_path_buf());
    validate_wasm_component_header(Some(&display), &bytes)?;
    let digest = blake3_hash(&bytes);
    Ok((display, bytes, digest))
  }
  /// Wraps a [`CompiledWasmPlugin`] into a Cordis [`Component`] with optional manifest policy clamping and lifecycle observer.
  pub fn into_component(&self, compiled: CompiledWasmPlugin, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.build_component_from_compiled(compiled, options, None)
  }
  fn resolve_manifest_wasi_policy_with_limits(&self, m: &WasmPluginManifest, l: &WasmResourceLimits) -> Result<WasmWasiPolicy, WasmHostError> {
    self.validate_loader_wasi_policy()?;
    let ceiling = &self.wasi_policy.policy;
    if let Some(p) = &m.wasi {
      p.validate()?;
      Ok(clamp_wasi_with_limits(p, ceiling, l))
    } else {
      let mut req = ceiling.clone();
      req.preopened_dirs.clear();
      (req.allow_tcp, req.allow_udp, req.allow_ip_name_lookup, req.block_private_ips, req.allow_loopback) = (false, false, false, true, false);
      req.allowed_socket_addrs.clear();
      req.allowed_bind_addrs.clear();
      req.allowed_dns_hosts.clear();
      Ok(clamp_wasi_with_limits(&req, ceiling, l))
    }
  }
  fn resolve_confined_fs_root(&self, requested: Option<&str>) -> Result<Option<String>, WasmHostError> {
    let manifest_root = requested.map(validate_fs_root).transpose()?;
    let (Some(loader_root), Some(manifest_root)) = (self.fs_root.as_deref(), manifest_root) else {
      return Ok(None);
    };
    fn norm(p: &str) -> Vec<&str> {
      p.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect()
    }
    let (a, b) = (norm(loader_root), norm(&manifest_root));
    let narrower = if b.starts_with(&a) {
      &b
    } else if a.starts_with(&b) {
      &a
    } else {
      return Ok(None);
    };
    Ok((!narrower.is_empty()).then(|| narrower.join("/")))
  }
  pub fn resolve_manifest_fs_root(&self, m: &WasmPluginManifest) -> Result<Option<String>, WasmHostError> {
    self.resolve_confined_fs_root(m.fs_root.as_deref())
  }
  #[inline]
  fn lookup_cached_component(&self, digest: &Blake3Hash) -> Option<CachedCompiledPlugin> {
    if self.limits.max_cached_components == 0 {
      return None;
    }
    self.lock_cache().get(digest).cloned()
  }
  fn revalidate_compiled_signer(&self, compiled: &mut CompiledWasmPlugin, trust_store: &TrustStore, plugin_name: Option<&str>) -> Result<(), WasmHostError> {
    let Some(key_id) = compiled.signer_key_id else {
      return Ok(());
    };
    let target = plugin_name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&compiled.name);
    if let Err(err) = revalidate_cached_signer_at(trust_store, key_id, compiled.verified_validity_window, Some(target), self.now_unix_secs()?) {
      if self.trust_policy == WasmTrustPolicy::Strict {
        self.record_ledger_event("wasm.rejected", target, compiled.root_digest, Some(key_id));
        return Err(err);
      }
      (compiled.signer_key_id, compiled.verified_manifest_digest, compiled.verified_manifest_envelope, compiled.verified_validity_window) = (None, None, None, (None, None));
    }
    Ok(())
  }
  fn revalidate_compiled_provenance(&self, compiled: &CompiledWasmPlugin, trust_store: &TrustStore, plugin_name: Option<&str>) -> Result<(), WasmHostError> {
    let Some(policy) = self.provenance_policy.as_deref() else {
      return Ok(());
    };
    let name = plugin_name.unwrap_or(&compiled.name);
    let reject = |signer: Option<Blake3Hash>, err: WasmHostError| {
      self.record_ledger_event("wasm.rejected", name, compiled.root_digest, signer);
      Err(err)
    };
    let Some(prov_key_id) = compiled.provenance_signer_key_id else {
      return reject(
        None,
        WasmHostError::IntegrityMismatch { plugin_name: name.to_owned(), reason: "SLSA provenance policy is configured but cached plugin has no verified provenance attestation".into() },
      );
    };
    if compiled.verified_provenance_policy.as_deref() != Some(policy) {
      return reject(Some(prov_key_id), WasmHostError::IntegrityMismatch { plugin_name: name.to_owned(), reason: "SLSA provenance policy changed since plugin was compiled".into() });
    }
    if compiled.verified_provenance_subject.as_deref() != Some(name) {
      return reject(
        Some(prov_key_id),
        WasmHostError::IntegrityMismatch {
          plugin_name: name.to_owned(),
          reason: format!("SLSA provenance subject {:?} does not match resolved plugin name {:?}", compiled.verified_provenance_subject.as_deref().unwrap_or("<none>"), name),
        },
      );
    }
    let now = match self.now_unix_secs() {
      Ok(now) => now,
      Err(err) => return reject(Some(prov_key_id), err),
    };
    if let Err(err) = revalidate_cached_signer_at(trust_store, prov_key_id, (None, None), Some(name), now) {
      return reject(Some(prov_key_id), err);
    }
    if let Err(err) = policy.verify_finished_on_freshness(compiled.provenance_finished_on_unix_secs, Some(now)) {
      return reject(Some(prov_key_id), map_provenance_err(err, Some(name)));
    }
    Ok(())
  }
  fn check_manifest_expected_digest(&self, manifest: &WasmPluginManifest, plugin_name: &str, digest: Blake3Hash) -> Result<(), WasmHostError> {
    if let Some(ref hex) = manifest.expected_blake3 {
      let expected = parse_blake3_hex(hex)?;
      if digest != expected {
        self.record_ledger_event("wasm.rejected", plugin_name, digest, None);
        return Err(WasmHostError::DigestMismatch { expected, actual: digest });
      }
    }
    Ok(())
  }
  fn verify_manifest_integrity(
    &self, trust_store: &TrustStore, manifest: &WasmPluginManifest, plugin_name: &str, digest: Blake3Hash, manifest_digest: Option<Blake3Hash>,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    self.check_manifest_expected_digest(manifest, plugin_name, digest)?;
    let signer_key_id = match manifest.signature {
      Some(ref env) => {
        self
          .verify_manifest_signature_with_store(trust_store, manifest, Some(plugin_name), digest, env, manifest_digest.unwrap_or_else(|| manifest_canonical_digest(manifest)))
          .inspect_err(|_| self.record_ledger_event("wasm.rejected", plugin_name, digest, Some(env.key_id)))?
          .signer_key_id
      }
      None => None,
    };
    Ok(VerifiedWasmArtifact { digest, signer_key_id })
  }
}
