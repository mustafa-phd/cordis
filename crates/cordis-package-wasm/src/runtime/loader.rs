use super::capability::{CapabilitySource, WasmCapabilityCeilingPolicy, WasmCapabilitySet};
use super::engine::{
  ComponentSpec, InstanceFactory, LazyEventDelivery, PluginInstanceHost, build_engine_components, default_plugin_name_from_path, extract_config_bytes, has_wasm_sig_suffix, instantiate_plugin_pre,
  record_wasm_ledger_event, resolve_manifest_plugin_name, validate_fs_root, validate_manifest_config_bytes, validate_wasm_component_header, validate_wasm_file_path,
};
use super::handle::{
  CachedCompiledPlugin, CompiledWasmPlugin, InFlightCompileGuard, InFlightCompileMap, InFlightCompileOutcome, InFlightCompileSender, PluginPre, WasmPluginHandle, WasmPluginHandleSlot,
  WasmPluginObserver, current_active_plugin_stack, run_with_timeout,
};
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::{rpc::PluginResourceRegistry, store::WasmStoreState};
use crate::signature::{
  TrustStore, VerifiedSigCacheKey, VerifiedWasmArtifact, WasmSignedEnvelope, WasmTrustPolicy, decode_wasm_envelope, manifest_canonical_digest, reject_unbound_policy_overrides,
  revalidate_cached_signer, verified_sig_cache_key, verify_wasm_envelope_cached_with_precomputed_digest, wasm_signature_sidecar_path,
};
use crate::{
  abi::WasmLogSink,
  error::{WasmErrorContext, WasmHostError, WasmLifecycleStage},
  limits::{WasmResourceLimits, WasmResourceProfile},
  manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy, parse_blake3_hex, read_regular_file_bounded_io, read_regular_file_relative_bounded_io},
  safe_open::{CapDir, is_symlink_io_error, open_dir_nofollow},
};
use cordis_core::{
  lock::{lock, read, write},
  {Component, CoreError, EffectOutput, Inject, LruCache},
};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash};
use std::{
  collections::{HashMap, VecDeque},
  path::{Path, PathBuf},
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, OnceLock, RwLock},
  time::Duration,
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
  let nb = match (a.0, b.0) {
    (Some(x), Some(y)) => Some(x.max(y)),
    (x, y) => x.or(y),
  };
  let exp = match (a.1, b.1) {
    (Some(x), Some(y)) => Some(x.min(y)),
    (x, y) => x.or(y),
  };
  (nb, exp)
}
def_struct! {
  struct PreparedWasmMeta {
    name: String, digest: Blake3Hash, signer: Option<Blake3Hash>, verified_manifest_digest: Option<Blake3Hash>, verified_manifest_envelope: Option<Arc<WasmSignedEnvelope>>,
    trust_store_gen: u64, verified_validity_window: (Option<u64>, Option<u64>),
  }
}
impl PreparedWasmMeta {
  fn into_compiled(self, cached: CachedCompiledPlugin) -> CompiledWasmPlugin {
    CompiledWasmPlugin {
      name: self.name,
      digest: self.digest,
      signer_key_id: self.signer,
      verified_manifest_digest: self.verified_manifest_digest,
      verified_manifest_envelope: self.verified_manifest_envelope,
      trust_store_gen: self.trust_store_gen,
      verified_validity_window: self.verified_validity_window,
      plugin_pre: cached.plugin_pre,
    }
  }
}
struct PreparedWasmModule {
  bytes: Vec<u8>,
  meta: PreparedWasmMeta,
}
/// Source artifact passed to [`WasmPluginLoader::compile`].
#[derive(Debug, Clone)]
pub enum WasmSource {
  Bytes { name: String, bytes: Vec<u8> },
  File(PathBuf),
}
impl WasmSource {
  pub fn bytes(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
    Self::Bytes { name: name.into(), bytes: bytes.into() }
  }
  pub fn file(path: impl Into<PathBuf>) -> Self {
    Self::File(path.into())
  }
}
def_struct! {
  /// Options controlling verification, manifest binding, and digest-skip caching in [`WasmPluginLoader::compile`].
  #[derive(Debug, Clone, Default)] pub struct CompileOptions {
    pub envelope: Option<WasmSignedEnvelope>, pub manifest: Option<WasmPluginManifest>, pub skip_if_digest: Option<Blake3Hash>,
  }
}
impl CompileOptions {
  methods! { pub fn new() -> Self => Self::default(); }
  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_skip_if_digest(digest: Option<Blake3Hash>) => skip_if_digest = digest;
  }
}
def_struct! {
  /// Options for building a Cordis [`Component`] via [`WasmPluginLoader::into_component`].
  #[derive(Clone, Default)] pub struct ComponentOptions {
    pub inject: Inject, pub manifest: Option<WasmPluginManifest>, pub observer: Option<WasmPluginObserver>,
  }
}
impl ComponentOptions {
  methods! { pub fn new() -> Self => Self::default(); }
  opt_builders! {
    with_inject(inject: Inject) => inject = inject;
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_observer(observer: WasmPluginObserver) => observer = Some(observer);
    with_optional_observer(observer: Option<WasmPluginObserver>) => observer = observer;
  }
}
def_struct! {
  struct ComponentBuildParams {
    compiled: CompiledWasmPlugin, inject: Inject, limits: WasmResourceLimits, wasi_policy: WasmWasiPolicy, fs_root: Option<String>, capabilities: WasmCapabilitySet,
    capability_source: CapabilitySource, manifest_schema: Option<Arc<WasmConfigSchema>>, observer: Option<WasmPluginObserver>,
  }
}
fn compile_component_pre(engine: &Engine, linker: &Linker<WasmStoreState>, bytes: &[u8]) -> wasmtime::Result<PluginPre> {
  let comp = WasmComponent::new(engine, bytes)?;
  instantiate_plugin_pre(linker, &comp)
}
fn clamp_wasi_with_limits(policy: &WasmWasiPolicy, ceiling: &WasmWasiPolicy, l: &WasmResourceLimits) -> WasmWasiPolicy {
  policy.clamp_to(
    ceiling,
    crate::manifest::WasmWasiClampLimits {
      allow_stdout: l.wasi_allow_stdout,
      allow_stderr: l.wasi_allow_stderr,
      allow_env: l.wasi_allow_env,
      allow_args: l.wasi_allow_args,
      allow_wall_clock: l.wasi_allow_wall_clock,
      allow_monotonic_clock: l.wasi_allow_monotonic_clock,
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
struct ModuleRootAnchor {
  canonical_root: PathBuf,
  dir: CapDir,
}
enum ResolvedModuleTarget<'a> {
  Confined { anchor: &'a ModuleRootAnchor, rel: PathBuf, display: PathBuf },
  Unconfined(PathBuf),
}
impl ResolvedModuleTarget<'_> {
  fn display_path(&self) -> &Path {
    match self {
      Self::Confined { display, .. } => display,
      Self::Unconfined(p) => p,
    }
  }
}
def_struct! {
  #[derive(Clone)] pub struct WasmPluginLoader {
    engine: Engine, linker: Arc<Linker<WasmStoreState>>, compilation_cache: Option<Cache>, limits: WasmResourceLimits, wasi_policy: WasmWasiPolicy,
    #[cfg(feature = "wasi-http")] wasi_http: wasi_http::WasiHttpHostState, #[cfg(feature = "wasi-cloud")] kv_store: Option<crate::stores::KvStore>,
    #[cfg(feature = "wasi-cloud")] variables_store: Option<crate::stores::VariablesStore>, wasi_policy_error: Option<String>, fs_root: Option<String>, log_sink: Option<WasmLogSink>,
    module_root: Option<PathBuf>, module_root_anchor: Arc<OnceLock<ModuleRootAnchor>>, capability_ceiling: WasmCapabilityCeilingPolicy, trust_policy: WasmTrustPolicy,
    trust_store: Arc<RwLock<(Arc<TrustStore>, u64)>>, trust_store_gen: Arc<AtomicU64>, verified_signatures: Arc<Mutex<LruCache<VerifiedSigCacheKey, ()>>>,
    ledger: Arc<Mutex<IntegrityLedger>>, component_cache: Arc<Mutex<LruCache<Blake3Hash, CachedCompiledPlugin>>>,
    last_compiled: Arc<RwLock<Option<(Blake3Hash, CachedCompiledPlugin)>>>, in_flight: InFlightCompileMap, tick_epoch: Arc<AtomicU64>, epoch_tick_interval: Option<Duration>,
    compile_count: Arc<AtomicU64>,
  }
}
macro_rules! loader_accessors {
  ($($(#[$meta:meta])* $name:ident (&$self:ident) -> $ret:ty => $body:expr;)+) => {
    $($(#[$meta])* pub fn $name(&$self) -> $ret { $body })+
  };
}
impl WasmPluginLoader {
  methods! { pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> => Self::build_with_log_sink(limits, None); }
  methods! { pub fn with_defaults() -> Result<Self, WasmHostError> => Self::new(WasmResourceLimits::default()); }
  methods! { pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> => Self::new(WasmResourceLimits::from_profile(profile)); }
  fn build_with_log_sink(limits: WasmResourceLimits, log_sink: Option<WasmLogSink>) -> Result<Self, WasmHostError> {
    let (built, dw) = (build_engine_components(&limits)?, WasmWasiPolicy::bounded_logger());
    let (wasi_policy, cap) = (clamp_wasi_with_limits(&dw, &dw, &limits), limits.max_cached_components);
    let init_gen = next_trust_store_gen();
    Ok(Self {
      engine: built.engine,
      linker: built.linker,
      compilation_cache: built.compilation_cache,
      limits,
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: wasi_http::WasiHttpHostState::new(),
      #[cfg(feature = "wasi-cloud")]
      kv_store: None,
      #[cfg(feature = "wasi-cloud")]
      variables_store: None,
      wasi_policy_error: None,
      fs_root: None,
      log_sink,
      module_root: None,
      module_root_anchor: Arc::new(OnceLock::new()),
      capability_ceiling: WasmCapabilityCeilingPolicy::deny_all(),
      trust_policy: WasmTrustPolicy::Strict,
      trust_store: Arc::new(RwLock::new((Arc::new(TrustStore::new()), init_gen))),
      trust_store_gen: Arc::new(AtomicU64::new(init_gen)),
      verified_signatures: Arc::new(Mutex::new(LruCache::with_capacity(cap.clamp(64, 1024)))),
      ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
      component_cache: Arc::new(Mutex::new(LruCache::with_capacity(cap))),
      last_compiled: Arc::new(RwLock::new(None)),
      in_flight: Arc::new(Mutex::new(HashMap::new())),
      tick_epoch: built.tick_epoch,
      epoch_tick_interval: built.epoch_tick_interval,
      compile_count: Arc::new(AtomicU64::new(0)),
    })
  }
  pub fn with_trusted_key(self, pk: MlDsa65PublicKey) -> Self {
    {
      let mut guard = write(&self.trust_store);
      let mut next = (*guard.0).clone();
      let _ = next.insert(pk);
      let next_gen = next_trust_store_gen();
      *guard = (Arc::new(next), next_gen);
      self.trust_store_gen.store(next_gen, Ordering::Release);
    }
    self
  }
  methods! { pub fn with_trust_store(self, store: TrustStore) -> Self => { self.replace_trust_store(store); self }; }
  /// Atomically replaces the active [`TrustStore`] without rebuilding the loader.
  pub fn replace_trust_store(&self, store: TrustStore) {
    let next_gen = next_trust_store_gen();
    *write(&self.trust_store) = (Arc::new(store), next_gen);
    self.trust_store_gen.store(next_gen, Ordering::Release);
  }
  methods! { fn load_trust_store(&self) -> (Arc<TrustStore>, u64) => { let guard = read(&self.trust_store); (Arc::clone(&guard.0), guard.1) }; }
  pub fn with_fs_root(mut self, root: impl Into<String>) -> Result<Self, WasmHostError> {
    self.fs_root = Some(validate_fs_root(&root.into())?);
    Ok(self)
  }
  pub fn with_wasi_policy(mut self, policy: WasmWasiPolicy) -> Self {
    self.wasi_policy_error = policy.validate().err().map(|e| e.to_string());
    self.wasi_policy = clamp_wasi_with_limits(&policy, &policy, &self.limits);
    self
  }
  pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
    self.module_root = Some(root.into());
    self.module_root_anchor = Arc::new(OnceLock::new());
    self
  }
  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, h: I) -> Result<Self, WasmHostError> {
    let caps = self.capability_ceiling.as_allowlist_mut();
    *caps = std::mem::take(caps).with_allowed_outbound_hosts(h)?;
    Ok(self)
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_allow_loopback_http(mut self, allow: bool) -> Self {
    self.wasi_http.allow_loopback = allow;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_block_private_ips(mut self, block: bool) -> Self {
    self.wasi_http.block_private_ips = block;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_max_http_chain_depth(mut self, max_depth: u8) -> Self {
    self.wasi_http.max_chain_depth = max_depth.clamp(1, wasi_http::MAX_HTTP_CHAIN_DEPTH_CAP);
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn register_local_http_service(&self, service_name: &str, handle: super::handle::WasmPluginHandle) -> Result<(), WasmHostError> {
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
    self.wasi_http.set_outbound_hook(hook);
  }
  opt_builders! {
    with_log_sink(sink: WasmLogSink) => log_sink = Some(sink);
    #[cfg(feature = "wasi-cloud")]
    with_kv_store(store: crate::stores::KvStore) => kv_store = Some(store);
    #[cfg(feature = "wasi-cloud")]
    with_variables_store(store: crate::stores::VariablesStore) => variables_store = Some(store);
    with_trust_policy(p: WasmTrustPolicy) => trust_policy = p;
    with_capabilities(c: WasmCapabilitySet) => capability_ceiling = WasmCapabilityCeilingPolicy::Allowlist(c);
    with_per_plugin_capabilities(c: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) => capability_ceiling = WasmCapabilityCeilingPolicy::per_plugin(c);
    with_capability_ceiling(p: WasmCapabilityCeilingPolicy) => capability_ceiling = p;
  }
  loader_accessors! {
    #[cfg(feature = "wasi-http")] allow_loopback_http(&self) -> bool => self.wasi_http.allow_loopback;
    trust_policy(&self) -> WasmTrustPolicy => self.trust_policy;
    trust_store(&self) -> Arc<TrustStore> => Arc::clone(&read(&self.trust_store).0);
    #[doc(hidden)] compile_count(&self) -> u64 => self.compile_count.load(Ordering::Acquire);
    #[doc(hidden)] tick_epoch(&self) -> u64 => self.tick_epoch.load(Ordering::Acquire);
    #[doc(hidden)] effective_epoch_tick_interval(&self) -> Option<Duration> => self.epoch_tick_interval;
    #[doc(hidden)] tick_epoch_weak(&self) -> std::sync::Weak<AtomicU64> => Arc::downgrade(&self.tick_epoch);
    #[doc(hidden)] in_flight_len(&self) -> usize => self.lock_in_flight().len();
    ledger_snapshot(&self) -> IntegrityLedger => lock(&self.ledger).clone();
    ledger_len(&self) -> usize => lock(&self.ledger).len();
    verify_ledger(&self) -> Result<(), IntegrityError> => lock(&self.ledger).verify();
    fs_root(&self) -> Option<&str> => self.fs_root.as_deref();
    log_sink(&self) -> Option<&WasmLogSink> => self.log_sink.as_ref();
    #[cfg(feature = "wasi-cloud")] kv_store(&self) -> Option<&crate::stores::KvStore> => self.kv_store.as_ref();
    #[cfg(feature = "wasi-cloud")] variables_store(&self) -> Option<&crate::stores::VariablesStore> => self.variables_store.as_ref();
    wasi_policy(&self) -> &WasmWasiPolicy => &self.wasi_policy;
    module_root(&self) -> Option<&Path> => self.module_root.as_deref();
    capabilities(&self) -> &WasmCapabilitySet => self.capability_ceiling.as_allowlist();
    capability_ceiling(&self) -> &WasmCapabilityCeilingPolicy => &self.capability_ceiling;
    compilation_cache_dir(&self) -> Option<&Path> => self.compilation_cache.as_ref().map(|c| c.directory().as_path());
    compilation_cache_hits(&self) -> usize => self.compilation_cache.as_ref().map_or(0, Cache::cache_hits);
    compilation_cache_misses(&self) -> usize => self.compilation_cache.as_ref().map_or(0, Cache::cache_misses);
    cached_component_count(&self) -> usize => self.lock_cache().len();
    engine(&self) -> &Engine => &self.engine;
    limits(&self) -> &WasmResourceLimits => &self.limits;
  }
  fn record_ledger_event(&self, kind: &str, name: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
    record_wasm_ledger_event(&self.ledger, kind, name, digest, signer);
  }
  fn validate_loader_wasi_policy(&self) -> Result<(), WasmHostError> {
    when!(let Some(ref msg) = self.wasi_policy_error => return Err(WasmHostError::InvalidManifest(msg.clone())));
    Ok(())
  }
}
macro_rules! loader_cap_builders {
  ($($fn:ident),+ $(,)?) => {
    impl WasmPluginLoader {
      $(
        pub fn $fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, items: I) -> Self {
          let caps = self.capability_ceiling.as_allowlist_mut();
          *caps = std::mem::take(caps).$fn(items);
          self
        }
      )+
    }
  };
}
loader_cap_builders!(with_allowed_inject, with_allowed_events, with_allowed_env, with_allowed_kv_stores, with_allowed_variables, with_allowed_provides);
impl WasmPluginLoader {
  fn verify_manifest_signature_with_store(
    &self, trust_store: &TrustStore, m: &WasmPluginManifest, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest_digest: Blake3Hash,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    let trimmed = m.name.trim();
    let expected_name = (!trimmed.is_empty()).then_some(trimmed).filter(|_| env.body.plugin_name.is_some());
    verify_wasm_envelope_cached_with_precomputed_digest(trust_store, digest, env, expected_name, Some(m.name.as_str()), Some(manifest_digest), &self.verified_signatures)
  }
  fn manifest_signature_eligible_for_passthrough(&self, m: &WasmPluginManifest) -> bool {
    let_or!(Some(ref env) = m.signature => return false);
    let digest = match m.expected_blake3.as_deref() {
      Some(hex) => match parse_blake3_hex(hex) {
        Ok(d) => d,
        Err(_) => return false,
      },
      None => env.body.artifact_digest,
    };
    let (store, _) = self.load_trust_store();
    let md = manifest_canonical_digest(m);
    self.verify_manifest_signature_with_store(&store, m, digest, env, md).is_ok()
  }
  #[inline]
  fn resolve_canonical_plugin_name<'a>(manifest_name: &'a str, compiled_name: &'a str, manifest_sig_verified: bool) -> &'a str {
    let (trimmed_manifest, trimmed_compiled) = (manifest_name.trim(), compiled_name.trim());
    if !trimmed_manifest.is_empty() && (manifest_sig_verified || trimmed_manifest == trimmed_compiled) { trimmed_manifest } else { trimmed_compiled }
  }
  methods! { pub fn resolve_manifest_inject(&self, m: &WasmPluginManifest) -> Inject => self.resolve_manifest_inject_for_plugin(m, None); }
  /// Resolves the allowed [`Inject`] set for `m` under the loader's capability ceiling,
  /// applying the verified canonical plugin identity rule when a host-supplied `compiled_name` is provided.
  pub fn resolve_manifest_inject_for_plugin(&self, m: &WasmPluginManifest, compiled_name: Option<&str>) -> Inject {
    bail_if!(m.inject.is_empty(), Inject::default());
    let allowed = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.allowed_inject(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let sig_verified = m.signature.is_some() && self.manifest_signature_eligible_for_passthrough(m);
        let sig_invalid = m.signature.is_some() && !sig_verified;
        let key = match compiled_name {
          Some(host_label) => Self::resolve_canonical_plugin_name(&m.name, host_label, sig_verified),
          None => m.name.trim(),
        };
        let ceiling = if sig_invalid || key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) };
        ceiling.allowed_inject()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => {
        bail_if!(self.manifest_signature_eligible_for_passthrough(m), Inject::from_names(m.inject.iter().cloned()));
        fallback.allowed_inject()
      }
    };
    bail_if!(allowed.is_empty(), Inject::default());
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
  fn resolve_manifest_wasi_policy_with_limits(&self, m: &WasmPluginManifest, l: &WasmResourceLimits) -> Result<WasmWasiPolicy, WasmHostError> {
    self.validate_loader_wasi_policy()?;
    match &m.wasi {
      Some(p) => {
        p.validate()?;
        Ok(clamp_wasi_with_limits(p, &self.wasi_policy, l))
      }
      None => {
        let req = WasmWasiPolicy {
          preopened_dirs: Vec::new(),
          allow_tcp: false,
          allow_udp: false,
          allow_ip_name_lookup: false,
          allowed_socket_addrs: std::collections::BTreeSet::new(),
          allowed_bind_addrs: std::collections::BTreeSet::new(),
          allowed_dns_hosts: std::collections::BTreeSet::new(),
          block_private_ips: true,
          allow_loopback: false,
          ..self.wasi_policy.clone()
        };
        Ok(clamp_wasi_with_limits(&req, &self.wasi_policy, l))
      }
    }
  }
  pub fn resolve_manifest_fs_root(&self, m: &WasmPluginManifest) -> Result<Option<String>, WasmHostError> {
    let manifest_root = m.fs_root.as_deref().map(validate_fs_root).transpose()?;
    let_or!((Some(loader_root), Some(manifest_root)) = (self.fs_root.as_deref(), manifest_root) => return Ok(None));
    methods! { fn norm(p: &str) -> Vec<&str> => p.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect(); }
    let (a, b) = (norm(loader_root), norm(&manifest_root));
    let narrower = if b.starts_with(&a) {
      &b
    } else if a.starts_with(&b) {
      &a
    } else {
      return Ok(None);
    };
    bail_if!(narrower.is_empty(), Ok(None));
    Ok(Some(narrower.join("/")))
  }
  pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
    let digest = blake3_hash(bytes);
    let mut cache = self.lock_cache();
    let removed = cache.remove(&digest).is_some();
    let mut last = write(&self.last_compiled);
    when!(last.as_ref().is_some_and(|(d, _)| *d == digest) => *last = None);
    removed
  }
  methods! { pub fn clear_component_cache(&self) => { let mut cache = self.lock_cache(); cache.clear(); *write(&self.last_compiled) = None; }; }
  #[inline]
  fn lookup_cached_component(&self, digest: &Blake3Hash) -> Option<CachedCompiledPlugin> {
    bail_if!(self.limits.max_cached_components == 0, None);
    if let Some((d, c)) = read(&self.last_compiled).as_ref()
      && d == digest
    {
      return Some(c.clone());
    }
    let mut cache = self.lock_cache();
    let found = cache.get(digest).cloned()?;
    *write(&self.last_compiled) = Some((*digest, found.clone()));
    Some(found)
  }
  methods! {
    fn lock_cache(&self) -> std::sync::MutexGuard<'_, LruCache<Blake3Hash, CachedCompiledPlugin>> => lock(&self.component_cache);
    fn lock_in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> => lock(&self.in_flight);
  }
  methods! { pub fn increment_epoch(&self) => { self.tick_epoch.fetch_add(1, Ordering::Release); self.engine.increment_epoch(); }; }
  fn revalidate_compiled_signer(&self, compiled: &mut CompiledWasmPlugin, trust_store: &TrustStore, plugin_name: &str) -> Result<(), WasmHostError> {
    let_or!(Some(key_id) = compiled.signer_key_id => return Ok(()));
    if let Err(err) = revalidate_cached_signer(trust_store, key_id, compiled.verified_validity_window) {
      when!(self.trust_policy == WasmTrustPolicy::Strict => { self.record_ledger_event("wasm.rejected", plugin_name, compiled.digest, Some(key_id)); return Err(err); });
      compiled.signer_key_id = None;
      compiled.verified_manifest_digest = None;
      compiled.verified_manifest_envelope = None;
      compiled.verified_validity_window = (None, None);
    }
    Ok(())
  }
  fn check_manifest_expected_digest(&self, manifest: &WasmPluginManifest, plugin_name: &str, digest: Blake3Hash) -> Result<(), WasmHostError> {
    if let Some(ref hex) = manifest.expected_blake3 {
      let expected = parse_blake3_hex(hex)?;
      when!(digest != expected => { self.record_ledger_event("wasm.rejected", plugin_name, digest, None); return Err(WasmHostError::DigestMismatch { expected, actual: digest }); });
    }
    Ok(())
  }
  fn verify_manifest_integrity(
    &self, trust_store: &TrustStore, manifest: &WasmPluginManifest, plugin_name: &str, digest: Blake3Hash, manifest_digest: Option<Blake3Hash>,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    self.check_manifest_expected_digest(manifest, plugin_name, digest)?;
    let signer_key_id = if let Some(ref env) = manifest.signature {
      let md = manifest_digest.unwrap_or_else(|| manifest_canonical_digest(manifest));
      self.verify_manifest_signature_with_store(trust_store, manifest, digest, env, md).inspect_err(|_| self.record_ledger_event("wasm.rejected", plugin_name, digest, Some(env.key_id)))?.signer_key_id
    } else {
      None
    };
    Ok(VerifiedWasmArtifact { digest, signer_key_id })
  }
  fn module_root_anchor_sync(&self) -> Result<Option<&ModuleRootAnchor>, WasmHostError> {
    let_or!(Some(ref root) = self.module_root => return Ok(None));
    when!(let Some(anchor) = self.module_root_anchor.get() => return Ok(Some(anchor)));
    let canonical_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let dir = open_dir_nofollow(&canonical_root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm module root {}: {e}", root.display())))?;
    Ok(Some(self.module_root_anchor.get_or_init(|| ModuleRootAnchor { canonical_root, dir })))
  }
  fn resolve_confined_path_sync(&self, path: &Path, is_sig: bool) -> Result<ResolvedModuleTarget<'_>, WasmHostError> {
    if is_sig {
      bail_if!(!has_wasm_sig_suffix(path), Err(WasmHostError::CapabilityDenied(format!("wasm signature path {} lacks required .wasm.sig suffix", path.display()))));
    } else {
      validate_wasm_file_path(path)?;
    }
    let_or!(Some(anchor) = self.module_root_anchor_sync()? => return Ok(ResolvedModuleTarget::Unconfined(path.to_path_buf())));
    let raw_rel = if !path.is_absolute() {
      path
    } else if let Ok(r) = path.strip_prefix(&anchor.canonical_root) {
      r
    } else if let Some(raw_root) = self.module_root.as_deref()
      && let Ok(r) = path.strip_prefix(raw_root)
    {
      r
    } else {
      let matched = path.ancestors().skip(1).find_map(|anc| if std::fs::canonicalize(anc).ok().as_deref() == Some(anchor.canonical_root.as_path()) { path.strip_prefix(anc).ok() } else { None });
      let Some(r) = matched else {
        let kind = if is_sig { "signature" } else { "module" };
        return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes configured module root {}", path.display(), anchor.canonical_root.display())));
      };
      r
    };
    let rel = crate::normalize_confined_rel(raw_rel, path, &anchor.canonical_root, if is_sig { "signature" } else { "module" }, "configured module root")?;
    let display = anchor.canonical_root.join(&rel);
    Ok(ResolvedModuleTarget::Confined { anchor, rel, display })
  }
  fn read_resolved_file_bounded(&self, target: &ResolvedModuleTarget<'_>, max_bytes: usize, is_sig: bool) -> Result<Vec<u8>, WasmHostError> {
    match target {
      ResolvedModuleTarget::Unconfined(path) => read_regular_file_bounded_io(path, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if is_sig && source.kind() == std::io::ErrorKind::NotFound => WasmHostError::MissingSignature { path },
        other => other,
      }),
      ResolvedModuleTarget::Confined { anchor, rel, display } => read_regular_file_relative_bounded_io(&anchor.dir, rel, display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if source.kind() == std::io::ErrorKind::NotFound => {
          if is_sig {
            WasmHostError::MissingSignature { path }
          } else {
            WasmHostError::CapabilityDenied(format!("failed to open wasm module path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
          }
        }
        WasmHostError::Io { path, source } if is_symlink_io_error(&source, &anchor.dir, rel) => {
          if !is_sig
            && let Ok(link_target) = anchor.dir.read_link_contents(rel)
            && let Err(e @ WasmHostError::NativeAddonForbidden { .. }) = validate_wasm_file_path(&link_target)
          {
            return e;
          }
          let kind = if is_sig { "signature" } else { "module" };
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
        }
        other => other,
      }),
    }
  }
  fn check_wasm_bytes_len(&self, name: &str, bytes: &[u8]) -> Result<(), WasmHostError> {
    bail_if!(
      bytes.len() > self.limits.max_wasm_module_bytes,
      Err(WasmHostError::PayloadTooLarge { actual_bytes: bytes.len(), max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)))
    );
    Ok(())
  }
  fn verify_envelope_sync(
    &self, trust_store: &TrustStore, name: &str, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest_name: Option<&str>, manifest_digest: Option<Blake3Hash>,
  ) -> Result<VerifiedWasmArtifact, WasmHostError> {
    verify_wasm_envelope_cached_with_precomputed_digest(trust_store, digest, env, Some(name), manifest_name, manifest_digest, &self.verified_signatures)
      .inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id)))
  }
  fn load_sidecar_envelope_sync(&self, path: &Path, name: &str, bytes: &[u8], digest: Option<Blake3Hash>) -> Result<WasmSignedEnvelope, WasmHostError> {
    let (sig_path, reject) = (wasm_signature_sidecar_path(path), || self.record_ledger_event("wasm.rejected", name, digest.unwrap_or_else(|| blake3_hash(bytes)), None));
    let confined = self.resolve_confined_path_sync(&sig_path, true).inspect_err(|_| reject())?;
    let sig_bytes = self.read_resolved_file_bounded(&confined, self.limits.max_signature_bytes, true).inspect_err(|_| reject())?;
    decode_wasm_envelope(&sig_bytes).inspect_err(|_| reject())
  }
  fn read_verified_wasm_file(&self, path: &Path) -> Result<(PathBuf, Vec<u8>, Blake3Hash), WasmHostError> {
    let resolved = self.resolve_confined_path_sync(path, false)?;
    let (bytes, display) = (self.read_resolved_file_bounded(&resolved, self.limits.max_wasm_module_bytes, false)?, resolved.display_path().to_path_buf());
    validate_wasm_component_header(Some(&display), &bytes)?;
    let digest = blake3_hash(&bytes);
    Ok((display, bytes, digest))
  }
  fn prepare_input(&self, source: WasmSource, options: CompileOptions) -> Result<Option<PreparedWasmModule>, WasmHostError> {
    let CompileOptions { envelope, manifest, skip_if_digest } = options;
    let (bytes, digest, path, source_name) = match source {
      WasmSource::Bytes { name, bytes } => {
        let source_name = if name.trim().is_empty() { "wasm-plugin".to_owned() } else { name };
        self.check_wasm_bytes_len(&source_name, &bytes)?;
        let digest = blake3_hash(&bytes);
        (bytes, digest, None, source_name)
      }
      WasmSource::File(path) => {
        let (resolved_path, bytes, digest) = self.read_verified_wasm_file(&path)?;
        let default_name = default_plugin_name_from_path(&resolved_path);
        (bytes, digest, Some(resolved_path), default_name)
      }
    };
    let require_signature = self.trust_policy == WasmTrustPolicy::Strict;
    if !require_signature && envelope.is_none() && manifest.is_none() {
      bail_if!(skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest), Ok(None));
      let trust_store_gen = self.trust_store_gen.load(Ordering::Acquire);
      return Ok(Some(PreparedWasmModule {
        bytes,
        meta: PreparedWasmMeta { name: source_name, digest, signer: None, verified_manifest_digest: None, verified_manifest_envelope: None, trust_store_gen, verified_validity_window: (None, None) },
      }));
    }
    let ((trust_store, trust_store_gen), manifest_digest) = (self.load_trust_store(), manifest.as_ref().map(manifest_canonical_digest));
    let (v_signer, verified_manifest_envelope, manifest_window) = match manifest.as_ref() {
      Some(m) => {
        let label = if !m.name.trim().is_empty() { m.name.trim() } else { source_name.as_str() };
        let (v, verified_env) = (self.verify_manifest_integrity(&trust_store, m, label, digest, manifest_digest)?, m.signature.as_ref().map(|env| Arc::new(env.clone())));
        let window = m.signature.as_ref().map_or((None, None), |env| (env.body.not_before, env.body.expires_at));
        (v.signer_key_id, verified_env, window)
      }
      None => (None, None, (None, None)),
    };
    let effective_env = if let Some(env) = envelope {
      Some(env)
    } else if require_signature && manifest.as_ref().is_none_or(|m| m.signature.is_none()) {
      let Some(p) = path.as_deref() else {
        self.record_ledger_event("wasm.rejected", &source_name, digest, None);
        return Err(WasmHostError::UnsignedPluginRejected { plugin_name: source_name });
      };
      Some(self.load_sidecar_envelope_sync(p, &source_name, &bytes, Some(digest))?)
    } else {
      None
    };
    let (signer, verified_manifest_digest, manifest_sig_verified, verified_validity_window) = if let Some(env) = effective_env.as_ref() {
      if require_signature {
        reject_unbound_policy_overrides(manifest.as_ref(), env, &source_name).inspect_err(|_| self.record_ledger_event("wasm.rejected", &source_name, digest, None))?;
      }
      let check_name = manifest.as_ref().map(|m| m.name.trim()).filter(|s| !s.is_empty()).unwrap_or(source_name.as_str());
      let check_md = manifest_digest.filter(|_| env.body.manifest_digest.is_some());
      let verified = self.verify_envelope_sync(&trust_store, check_name, digest, env, manifest.as_ref().map(|m| m.name.as_str()), check_md)?;
      let (md_verified, env_window) = (env.body.manifest_digest.is_some() && env.body.manifest_digest == manifest_digest, (env.body.not_before, env.body.expires_at));
      let window = if verified_manifest_envelope.is_some() { merge_validity_windows(manifest_window, env_window) } else { env_window };
      (verified.signer_key_id, env.body.manifest_digest, md_verified || env.body.plugin_name.as_deref() == Some(check_name), window)
    } else if manifest.as_ref().is_some_and(|m| m.signature.is_some()) {
      (v_signer, manifest_digest, true, manifest_window)
    } else {
      (v_signer, None, false, (None, None))
    };
    let name = if manifest_sig_verified
      && let Some(m) = manifest.as_ref()
      && !m.name.trim().is_empty()
    {
      m.name.trim().to_owned()
    } else {
      source_name
    };
    bail_if!(skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest), Ok(None));
    Ok(Some(PreparedWasmModule { bytes, meta: PreparedWasmMeta { name, digest, signer, verified_manifest_digest, verified_manifest_envelope, trust_store_gen, verified_validity_window } }))
  }
  async fn compile_verified_bytes_async_inner(&self, prepared: PreparedWasmModule) -> Result<CompiledWasmPlugin, WasmHostError> {
    let PreparedWasmModule { bytes, meta } = prepared;
    let digest = meta.digest;
    when!(let Some(c) = self.lookup_cached_component(&digest) => { drop(bytes); return Ok(meta.into_compiled(c)); });
    let ctx = || WasmErrorContext::new(&meta.name, WasmLifecycleStage::Compile);
    validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
    enum CompileRole {
      Waiter(watch::Receiver<InFlightCompileOutcome>),
      Leader(InFlightCompileSender),
    }
    loop {
      let role = {
        let mut map = self.lock_in_flight();
        if let Some(ex) = map.get(&digest) {
          CompileRole::Waiter(ex.subscribe())
        } else if self.limits.max_cached_components > 0
          && let Some(c) = {
            let mut cache = self.lock_cache();
            cache.get(&digest).cloned().inspect(|c| {
              *write(&self.last_compiled) = Some((digest, c.clone()));
            })
          }
        {
          drop(map);
          drop(bytes);
          return Ok(meta.into_compiled(c));
        } else {
          let (tx, _rx) = watch::channel(None);
          map.insert(digest, tx.clone());
          CompileRole::Leader(tx)
        }
      };
      let tx = match role {
        CompileRole::Waiter(mut rx) => match rx.wait_for(|v| v.is_some()).await {
          Ok(g) => match g.as_ref() {
            Some(Ok(c)) => {
              let c = c.clone();
              drop(g);
              drop(bytes);
              return Ok(meta.into_compiled(c));
            }
            Some(Err(m)) => return Err(WasmHostError::InvalidArtifact { message: m.clone() }.with_context(ctx())),
            None => continue,
          },
          Err(_) => continue,
        },
        CompileRole::Leader(tx) => tx,
      };
      let guard = InFlightCompileGuard { map: Arc::clone(&self.in_flight), digest, tx: tx.clone() };
      self.compile_count.fetch_add(1, Ordering::Release);
      let (engine, linker) = (self.engine.clone(), Arc::clone(&self.linker));
      let res = tokio::task::spawn_blocking(move || compile_component_pre(&engine, &linker, &bytes))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(ctx()))
        .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));
      match res {
        Ok(pre) => {
          let c = if self.limits.max_cached_components == 0 {
            CachedCompiledPlugin { plugin_pre: Arc::new(pre) }
          } else {
            let mut cache = self.lock_cache();
            if let Some(existing) = cache.get(&digest).cloned() {
              *write(&self.last_compiled) = Some((digest, existing.clone()));
              existing
            } else {
              let entry = CachedCompiledPlugin { plugin_pre: Arc::new(pre) };
              cache.insert(digest, entry.clone());
              *write(&self.last_compiled) = Some((digest, entry.clone()));
              entry
            }
          };
          drop(guard);
          let _ = tx.send(Some(Ok(c.clone())));
          return Ok(meta.into_compiled(c));
        }
        Err(err) => {
          let msg = err.to_string();
          drop(guard);
          let _ = tx.send(Some(Err(msg)));
          return Err(err);
        }
      }
    }
  }
  /// Compiles a WASM plugin from bytes or a `.wasm` file with optional signature envelope, manifest, and skip-if-digest caching.
  pub async fn compile(&self, source: WasmSource, options: CompileOptions) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
    const INLINE_PREPARE_MAX_BYTES: usize = 256 * 1024;
    let is_small_bytes = matches!(&source, WasmSource::Bytes { bytes, .. } if bytes.len() <= INLINE_PREPARE_MAX_BYTES);
    let run_inline = is_small_bytes
      && ((self.trust_policy != WasmTrustPolicy::Strict && options.envelope.is_none() && options.manifest.as_ref().is_none_or(|m| m.signature.is_none()))
        || (options.envelope.is_some() || options.manifest.as_ref().is_some_and(|m| m.signature.is_some()))
          && [options.envelope.as_ref(), options.manifest.as_ref().and_then(|m| m.signature.as_ref())]
            .into_iter()
            .flatten()
            .all(|env| lock(&self.verified_signatures).get(&verified_sig_cache_key(env)).is_some()));
    let prepared = if run_inline {
      self.prepare_input(source, options)?
    } else {
      let err_info = match &source {
        WasmSource::Bytes { name, .. } => Err(options.manifest.as_ref().map_or_else(|| name.clone(), |m| resolve_manifest_plugin_name(m, None))),
        WasmSource::File(path) => Ok(path.clone()),
      };
      let loader = self.clone();
      tokio::task::spawn_blocking(move || loader.prepare_input(source, options)).await.map_err(|e| match err_info {
        Ok(path) => WasmHostError::Io { path, source: std::io::Error::other(e.to_string()) },
        Err(name) => WasmHostError::from(e).with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile)),
      })??
    };
    let_or!(Some(prepared) = prepared => return Ok(None));
    self.compile_verified_bytes_async_inner(prepared).await.map(Some)
  }
  async fn load_source(&self, source: WasmSource, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled = self.compile(source, compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    let precomputed_md = compiled.verified_manifest_digest;
    self.build_component_from_compiled(compiled, options, precomputed_md)
  }
  /// Compiles a WASM plugin from in-memory bytes and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_bytes(&self, name: impl Into<String>, bytes: impl Into<Vec<u8>>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.load_source(WasmSource::bytes(name, bytes.into()), options).await
  }
  /// Compiles a WASM plugin from a `.wasm` file path and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_file(&self, path: impl Into<PathBuf>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.load_source(WasmSource::file(path), options).await
  }
  /// Wraps a [`CompiledWasmPlugin`] into a Cordis [`Component`] with optional manifest policy clamping and lifecycle observer.
  pub fn into_component(&self, compiled: CompiledWasmPlugin, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.build_component_from_compiled(compiled, options, None)
  }
  fn build_component_from_compiled(&self, mut compiled: CompiledWasmPlugin, options: ComponentOptions, precomputed_manifest_digest: Option<Blake3Hash>) -> Result<Component, WasmHostError> {
    let (trust_store, current_gen) = self.load_trust_store();
    let Some(ref m) = options.manifest else {
      let plugin_name = compiled.name().to_owned();
      self.revalidate_compiled_signer(&mut compiled, &trust_store, &plugin_name)?;
      if self.trust_policy == WasmTrustPolicy::Strict && (compiled.signer_key_id().is_none() || compiled.verified_manifest_digest().is_some()) {
        self.record_ledger_event("wasm.rejected", &plugin_name, compiled.digest(), None);
        return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
      }
      self.validate_loader_wasi_policy()?;
      let (wasi, caps) = (clamp_wasi_with_limits(&self.wasi_policy, &self.wasi_policy, &self.limits), self.capability_ceiling.ceiling_for_plugin(compiled.name().trim()).clone());
      return Ok(self.build_component(ComponentBuildParams {
        compiled,
        inject: options.inject,
        limits: self.limits.clone(),
        wasi_policy: wasi,
        fs_root: self.fs_root.clone(),
        capabilities: caps,
        capability_source: CapabilitySource::Loader,
        manifest_schema: None,
        observer: options.observer,
      }));
    };
    let (digest, trimmed_m_name) = (compiled.digest(), m.name.trim());
    let plugin_name = if !trimmed_m_name.is_empty() { trimmed_m_name.to_owned() } else { compiled.name().to_owned() };
    let actual_md = precomputed_manifest_digest.unwrap_or_else(|| manifest_canonical_digest(m));
    let already_verified = compiled.signer_key_id.is_some()
      && compiled.trust_store_gen == current_gen
      && compiled.verified_manifest_digest == Some(actual_md)
      && match m.signature.as_ref() {
        Some(env) => compiled.verified_manifest_envelope.as_deref() == Some(env),
        None => true,
      };
    if already_verified {
      self.revalidate_compiled_signer(&mut compiled, &trust_store, &plugin_name)?;
      if precomputed_manifest_digest.is_none() {
        m.validate()?;
        self.check_manifest_expected_digest(m, &plugin_name, digest)?;
      }
    } else {
      let v = self.verify_manifest_integrity(&trust_store, m, &plugin_name, digest, Some(actual_md))?;
      if let Some(ref env) = m.signature {
        compiled.signer_key_id = v.signer_key_id;
        compiled.verified_manifest_digest = Some(actual_md);
        compiled.verified_manifest_envelope = Some(Arc::new(env.clone()));
        compiled.trust_store_gen = current_gen;
        compiled.verified_validity_window = (env.body.not_before, env.body.expires_at);
      } else {
        self.revalidate_compiled_signer(&mut compiled, &trust_store, &plugin_name)?;
        when!(compiled.signer_key_id.is_some() => compiled.trust_store_gen = current_gen);
      }
    }
    let trimmed_compiled_name = compiled.name().trim();
    let manifest_sig_verified = compiled.signer_key_id.is_some() && compiled.trust_store_gen == current_gen && compiled.verified_manifest_digest == Some(actual_md);
    if self.trust_policy == WasmTrustPolicy::Strict
      && (compiled.signer_key_id().is_none()
        || (compiled.verified_manifest_digest().is_some() && !manifest_sig_verified)
        || (m.has_policy_overrides() && !manifest_sig_verified)
        || (!manifest_sig_verified && !trimmed_m_name.is_empty() && trimmed_m_name != trimmed_compiled_name))
    {
      self.record_ledger_event("wasm.rejected", &plugin_name, digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
    }
    let limits = self.resolve_manifest_limits(m)?;
    let (wasi, fs_root) = (self.resolve_manifest_wasi_policy_with_limits(m, &limits)?, self.resolve_manifest_fs_root(m)?);
    let canonical_name = Self::resolve_canonical_plugin_name(trimmed_m_name, trimmed_compiled_name, manifest_sig_verified);
    let trust_verified = compiled.signer_key_id().is_some() && (!m.has_policy_overrides() || manifest_sig_verified);
    let (caps, schema) = (WasmCapabilitySet::from_manifest(m)?.clamp_to_policy_for_plugin(&self.capability_ceiling, canonical_name, trust_verified), m.config_schema.clone().map(Arc::new));
    let inject = if !options.inject.names().is_empty() {
      options.inject
    } else if caps.allowed_inject().is_empty() {
      Inject::default()
    } else {
      Inject::from_names(caps.allowed_inject().iter().cloned())
    };
    when!(canonical_name != compiled.name() => compiled.name = canonical_name.to_owned());
    Ok(self.build_component(ComponentBuildParams {
      compiled,
      inject,
      limits,
      wasi_policy: wasi,
      fs_root,
      capabilities: caps,
      capability_source: CapabilitySource::Manifest,
      manifest_schema: schema,
      observer: options.observer,
    }))
  }
  fn build_component(&self, params: ComponentBuildParams) -> Component {
    let ComponentBuildParams { compiled, inject, limits, wasi_policy, fs_root, capabilities, capability_source, manifest_schema, observer } = params;
    let component_name = compiled.name;
    #[cfg(feature = "wasi-http")]
    let max_open_http_streams = limits.max_open_http_streams;
    let spec = Arc::new(ComponentSpec {
      engine: self.engine.clone(),
      plugin_pre: compiled.plugin_pre,
      plugin_name: Arc::from(component_name.as_str()),
      inject: inject.clone(),
      limits: Arc::new(limits),
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: self.wasi_http.for_plugin(max_open_http_streams),
      #[cfg(feature = "wasi-cloud")]
      kv_store: self.kv_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      variables_store: self.variables_store.clone(),
      fs_root: fs_root.map(Arc::from),
      log_sink: self.log_sink.clone(),
      capabilities: Arc::new(capabilities),
      capability_source,
      manifest_schema,
      observer,
      tick_epoch: Arc::clone(&self.tick_epoch),
      ledger: Arc::clone(&self.ledger),
      digest: compiled.digest,
      signer: compiled.signer_key_id,
    });
    Component::from_executor(Arc::new(move |ctx, raw_config| {
      let spec = Arc::clone(&spec);
      Box::pin(async move {
        let config_bytes: Arc<[u8]> = Arc::from(extract_config_bytes(&raw_config, spec.limits.max_payload_bytes)?);
        when!(let Some(schema) = spec.manifest_schema.as_deref() => validate_manifest_config_bytes(schema, &spec.plugin_name, &config_bytes)?);
        let aborted = Arc::new(AtomicBool::new(false));
        let (ea, aa) = (spec.engine.clone(), Arc::clone(&aborted));
        ctx.fiber().signal().on_abort(move || {
          aa.store(true, Ordering::Release);
          ea.increment_epoch();
        });
        let (handle_slot, resources) = (WasmPluginHandleSlot::new(), PluginResourceRegistry::new(&ctx, spec.limits.max_subscriptions, spec.limits.max_provided_services));
        let delivery_stack = current_active_plugin_stack();
        let (event_delivery, root_ctx) = (LazyEventDelivery::new(spec.limits.event_queue_capacity.max(1), ctx.clone(), spec.observer.clone(), handle_slot.clone(), delivery_stack), ctx.root());
        let factory = InstanceFactory {
          spec: Arc::clone(&spec),
          ctx: ctx.clone(),
          root_ctx,
          wire: None,
          event_delivery: Arc::clone(&event_delivery),
          handle_slot: handle_slot.clone(),
          resources: Arc::clone(&resources),
          aborted,
          config_bytes,
        };
        let initial = factory.instantiate_and_apply(false).await?;
        #[cfg(feature = "wasi-http")]
        let default_concurrent = match spec.plugin_pre.world() {
          super::WasmComponentWorld::WasiHttpProxy => crate::limits::DEFAULT_WASI_HTTP_MAX_CONCURRENT_INSTANCES,
          _ => 1,
        };
        #[cfg(not(feature = "wasi-http"))]
        let default_concurrent = 1;
        let mut max_concurrent = spec.limits.max_concurrent_instances.unwrap_or(default_concurrent).max(1);
        if spec.limits.enable_pooling_allocator {
          let pool_cap = usize::try_from(spec.limits.pool_total_component_instances.max(1)).unwrap_or(usize::MAX);
          max_concurrent = max_concurrent.min(pool_cap).max(1);
        }
        let (dispose_tx, _dispose_rx) = watch::channel(false);
        let host = Arc::new(PluginInstanceHost {
          permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
          max_concurrent,
          idle: Mutex::new(VecDeque::from([initial])),
          disposing: AtomicBool::new(false),
          disposed: AtomicBool::new(false),
          dispose_tx,
          resources,
          factory,
          #[cfg(feature = "wasi-http")]
          wasi_http_peak_tracked: std::sync::atomic::AtomicUsize::new(0),
        });
        let handle = WasmPluginHandle { plugin_name: Arc::clone(&spec.plugin_name), host: Arc::clone(&host) };
        handle_slot.set(handle.clone());
        event_delivery.mark_ready();
        when!(let Some(obs) = &spec.observer => obs.record_handle(handle));
        record_wasm_ledger_event(&spec.ledger, if spec.signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, &spec.plugin_name, spec.digest, spec.signer);
        Ok(EffectOutput::async_disposer(move || {
          let (spec, slot, host, event_delivery) = (Arc::clone(&spec), handle_slot.clone(), Arc::clone(&host), Arc::clone(&event_delivery));
          Box::pin(async move {
            host.disposing.store(true, Ordering::Release);
            let _ = host.dispose_tx.send(true);
            host.factory.aborted.store(true, Ordering::Release);
            slot.clear();
            host.resources.close();
            event_delivery.shutdown().await;
            let drain_permits = u32::try_from(host.max_concurrent).unwrap_or(u32::MAX);
            let _all_permits = match host.permits.try_acquire_many(drain_permits) {
              Ok(permits) => Some(Ok(permits)),
              Err(_) => {
                spec.engine.increment_epoch();
                run_with_timeout(spec.limits.max_call_duration, host.permits.acquire_many(drain_permits)).await.ok()
              }
            };
            let live_instances = std::mem::take(&mut *lock(&host.idle));
            let mut dispose_err = None;
            for mut live in live_instances {
              when!(let Err(err) = live.dispose(&spec.plugin_name, true, None).await => dispose_err = Some(err));
              drop(live);
            }
            host.resources.drain_all();
            record_wasm_ledger_event(&spec.ledger, "wasm.unload", &spec.plugin_name, spec.digest, spec.signer);
            host.disposed.store(true, Ordering::Release);
            when!(let Some(err) = dispose_err => return Err(CoreError::from(err)));
            Ok(())
          })
        }))
      })
    }))
    .with_name(component_name)
    .with_inject(inject)
  }
}
