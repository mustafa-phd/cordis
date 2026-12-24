use super::capability::{CapabilitySource, WasmCapabilityCeilingPolicy, WasmCapabilitySet};
use super::engine::{
  ComponentSpec, InstanceFactory, PluginInstanceHost, build_engine_components, contextualize_wasmtime_error, default_plugin_name_from_path, extract_config_bytes, handle_delivery_err,
  has_wasm_sig_suffix, instantiate_plugin_pre, record_wasm_ledger_event, resolve_manifest_plugin_name, set_store_epoch_callback, validate_fs_root, validate_manifest_config_bytes,
  validate_wasm_component_header, validate_wasm_file_path,
};
use super::handle::{
  CachedCompiledPlugin, CompiledWasmPlugin, InFlightCompileGuard, InFlightCompileMap, InFlightCompileOutcome, InFlightCompileSender, LiveBindings, PluginPre, WasmPluginHandle, WasmPluginHandleSlot,
  WasmPluginObserver, current_active_plugin_stack, run_with_timeout, with_inherited_plugin_stack,
};
use super::rpc::PluginResourceRegistry;
use super::store::WasmStoreState;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use crate::abi::WasmLogSink;
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::limits::{WasmResourceLimits, WasmResourceProfile};
use crate::manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy, parse_blake3_hex, read_regular_file_bounded_io, read_regular_file_relative_bounded_io};
use crate::safe_open::{CapDir, is_symlink_io_error, open_dir_nofollow};
use crate::signature::{
  TrustStore, VerifiedWasmArtifact, WasmSignedEnvelope, WasmTrustPolicy, decode_wasm_envelope, manifest_canonical_digest, verify_wasm_envelope_with_digest, wasm_signature_sidecar_path,
};
use cordis_core::lock::lock;
use cordis_core::{Component, CoreError, EffectOutput, Inject, LruCache};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use wasmtime::Engine;
use wasmtime::component::{Component as WasmComponent, Linker};

struct PreparedWasmMeta {
  name: String,
  digest: Blake3Hash,
  signer: Option<Blake3Hash>,
  verified_manifest_digest: Option<Blake3Hash>,
}

impl PreparedWasmMeta {
  fn into_compiled(self, cached: CachedCompiledPlugin) -> CompiledWasmPlugin {
    CompiledWasmPlugin { name: self.name, digest: self.digest, signer_key_id: self.signer, verified_manifest_digest: self.verified_manifest_digest, plugin_pre: cached.plugin_pre }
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
  pub fn bytes(name: impl Into<String>, bytes: Vec<u8>) -> Self {
    Self::Bytes { name: name.into(), bytes }
  }
  pub fn file(path: impl Into<PathBuf>) -> Self {
    Self::File(path.into())
  }
}

/// Options controlling verification, manifest binding, and digest-skip caching in [`WasmPluginLoader::compile`].
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
  pub envelope: Option<WasmSignedEnvelope>,
  pub manifest: Option<WasmPluginManifest>,
  pub skip_if_digest: Option<Blake3Hash>,
}

impl CompileOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_skip_if_digest(digest: Option<Blake3Hash>) => skip_if_digest = digest;
  }
}

/// Options for building a Cordis [`Component`] via [`WasmPluginLoader::into_component`].
#[derive(Clone, Default)]
pub struct ComponentOptions {
  pub inject: Inject,
  pub manifest: Option<WasmPluginManifest>,
  pub observer: Option<WasmPluginObserver>,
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

fn compile_component_pre(engine: &Engine, linker: &Linker<WasmStoreState>, bytes: &[u8]) -> wasmtime::Result<PluginPre> {
  let comp = WasmComponent::new(engine, bytes)?;
  instantiate_plugin_pre(linker, &comp)
}

fn clamp_wasi_with_limits(policy: &WasmWasiPolicy, ceiling: &WasmWasiPolicy, l: &WasmResourceLimits) -> WasmWasiPolicy {
  policy.clamp_to(
    ceiling,
    l.wasi_allow_stdout,
    l.wasi_allow_stderr,
    l.wasi_allow_env,
    l.wasi_allow_args,
    l.wasi_allow_wall_clock,
    l.wasi_allow_monotonic_clock,
    l.max_wasi_env_entries,
    l.max_wasi_args,
    l.effective_max_stdio_line_bytes(),
    l.effective_max_stdio_buffer_bytes(),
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

#[derive(Clone)]
pub struct WasmPluginLoader {
  engine: Engine,
  linker: Arc<Linker<WasmStoreState>>,
  limits: WasmResourceLimits,
  wasi_policy: WasmWasiPolicy,
  #[cfg(feature = "wasi-http")]
  wasi_http: wasi_http::WasiHttpHostState,
  wasi_policy_error: Option<String>,
  fs_root: Option<String>,
  log_sink: Option<WasmLogSink>,
  module_root: Option<PathBuf>,
  module_root_anchor: Arc<OnceLock<ModuleRootAnchor>>,
  capability_ceiling: WasmCapabilityCeilingPolicy,
  trust_policy: WasmTrustPolicy,
  trust_store: Arc<TrustStore>,
  ledger: Arc<Mutex<IntegrityLedger>>,
  component_cache: Arc<Mutex<LruCache<Blake3Hash, CachedCompiledPlugin>>>,
  in_flight: InFlightCompileMap,
  tick_epoch: Arc<AtomicU64>,
  epoch_tick_interval: Option<Duration>,
  compile_count: Arc<AtomicU64>,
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

  fn build_with_log_sink(limits: WasmResourceLimits, log_sink: Option<WasmLogSink>) -> Result<Self, WasmHostError> {
    let built = build_engine_components(&limits)?;
    let dw = WasmWasiPolicy::bounded_logger();
    let wasi_policy = clamp_wasi_with_limits(&dw, &dw, &limits);
    let cap = limits.max_cached_components;
    Ok(Self {
      engine: built.engine,
      linker: built.linker,
      limits,
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: wasi_http::WasiHttpHostState::new(),
      wasi_policy_error: None,
      fs_root: None,
      log_sink,
      module_root: None,
      module_root_anchor: Arc::new(OnceLock::new()),
      capability_ceiling: WasmCapabilityCeilingPolicy::deny_all(),
      trust_policy: WasmTrustPolicy::Strict,
      trust_store: Arc::new(TrustStore::new()),
      ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
      component_cache: Arc::new(Mutex::new(LruCache::with_capacity(cap))),
      in_flight: Arc::new(Mutex::new(HashMap::new())),
      tick_epoch: built.tick_epoch,
      epoch_tick_interval: built.epoch_tick_interval,
      compile_count: Arc::new(AtomicU64::new(0)),
    })
  }

  pub fn with_trusted_key(mut self, pk: MlDsa65PublicKey) -> Self {
    let _ = Arc::make_mut(&mut self.trust_store).insert(pk);
    self
  }
  pub fn with_fs_root(mut self, root: impl Into<String>) -> Result<Self, WasmHostError> {
    self.fs_root = Some(validate_fs_root(&root.into())?);
    Ok(self)
  }
  pub fn with_log_sink(mut self, sink: WasmLogSink) -> Self {
    self.log_sink = Some(sink);
    self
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
  pub fn allow_loopback_http(&self) -> bool {
    self.wasi_http.allow_loopback
  }
  opt_builders! {
    with_trust_policy(p: WasmTrustPolicy) => trust_policy = p;
    with_trust_store(s: TrustStore) => trust_store = Arc::new(s);
    with_capabilities(c: WasmCapabilitySet) => capability_ceiling = WasmCapabilityCeilingPolicy::Allowlist(c);
    with_per_plugin_capabilities(c: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) => capability_ceiling = WasmCapabilityCeilingPolicy::per_plugin(c);
    with_capability_ceiling(p: WasmCapabilityCeilingPolicy) => capability_ceiling = p;
  }
  loader_accessors! {
    trust_policy(&self) -> WasmTrustPolicy => self.trust_policy;
    trust_store(&self) -> &TrustStore => &self.trust_store;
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
    wasi_policy(&self) -> &WasmWasiPolicy => &self.wasi_policy;
    module_root(&self) -> Option<&Path> => self.module_root.as_deref();
    capabilities(&self) -> &WasmCapabilitySet => self.capability_ceiling.as_allowlist();
    capability_ceiling(&self) -> &WasmCapabilityCeilingPolicy => &self.capability_ceiling;
  }
  fn record_ledger_event(&self, kind: &str, name: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
    record_wasm_ledger_event(&self.ledger, kind, name, digest, signer);
  }
  fn validate_loader_wasi_policy(&self) -> Result<(), WasmHostError> {
    if let Some(ref msg) = self.wasi_policy_error {
      return Err(WasmHostError::InvalidManifest(msg.clone()));
    }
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
  fn verify_manifest_signature(&self, m: &WasmPluginManifest, digest: Blake3Hash, env: &WasmSignedEnvelope) -> Result<VerifiedWasmArtifact, WasmHostError> {
    let expected_name = (!m.name.trim().is_empty()).then_some(m.name.as_str()).filter(|_| env.body.plugin_name.is_some());
    verify_wasm_envelope_with_digest(&self.trust_store, digest, env, expected_name, Some(m))
  }

  fn manifest_signature_eligible_for_passthrough(&self, m: &WasmPluginManifest) -> bool {
    let Some(ref env) = m.signature else {
      return false;
    };
    let digest = match m.expected_blake3.as_deref() {
      Some(hex) => match parse_blake3_hex(hex) {
        Ok(d) => d,
        Err(_) => return false,
      },
      None => env.body.artifact_digest,
    };
    self.verify_manifest_signature(m, digest, env).is_ok()
  }

  pub fn resolve_manifest_inject(&self, m: &WasmPluginManifest) -> Inject {
    if m.inject.is_empty() {
      return Inject::default();
    }
    let allowed = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.allowed_inject(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let key = m.name.trim();
        let ceiling = if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) };
        ceiling.allowed_inject()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => {
        if self.manifest_signature_eligible_for_passthrough(m) {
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
  fn resolve_manifest_wasi_policy_with_limits(&self, m: &WasmPluginManifest, l: &WasmResourceLimits) -> Result<WasmWasiPolicy, WasmHostError> {
    self.validate_loader_wasi_policy()?;
    let req = match &m.wasi {
      Some(p) => {
        p.validate()?;
        p
      }
      None => &self.wasi_policy,
    };
    Ok(clamp_wasi_with_limits(req, &self.wasi_policy, l))
  }
  pub fn resolve_manifest_fs_root(&self, m: &WasmPluginManifest) -> Result<Option<String>, WasmHostError> {
    let manifest_root = m.fs_root.as_deref().map(validate_fs_root).transpose()?;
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
    if narrower.is_empty() {
      return Ok(None);
    }
    Ok(Some(narrower.join("/")))
  }

  pub fn cached_component_count(&self) -> usize {
    self.lock_cache().len()
  }
  pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
    self.lock_cache().remove(&blake3_hash(bytes)).is_some()
  }
  pub fn clear_component_cache(&self) {
    self.lock_cache().clear();
  }
  fn lock_cache(&self) -> std::sync::MutexGuard<'_, LruCache<Blake3Hash, CachedCompiledPlugin>> {
    lock(&self.component_cache)
  }
  fn lock_in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
    lock(&self.in_flight)
  }
  pub fn engine(&self) -> &Engine {
    &self.engine
  }
  pub fn limits(&self) -> &WasmResourceLimits {
    &self.limits
  }
  pub fn increment_epoch(&self) {
    self.tick_epoch.fetch_add(1, Ordering::Release);
    self.engine.increment_epoch();
  }

  fn verify_manifest_integrity(&self, manifest: &WasmPluginManifest, plugin_name: &str, existing_signer: Option<Blake3Hash>, digest: Blake3Hash) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    let reject = |key_id| self.record_ledger_event("wasm.rejected", plugin_name, digest, key_id);
    if let Some(ref hex) = manifest.expected_blake3 {
      let expected = parse_blake3_hex(hex)?;
      if digest != expected {
        reject(None);
        return Err(WasmHostError::DigestMismatch { expected, actual: digest });
      }
    }
    let signer_key_id =
      if let Some(ref env) = manifest.signature { self.verify_manifest_signature(manifest, digest, env).inspect_err(|_| reject(Some(env.key_id)))?.signer_key_id } else { existing_signer };
    Ok(VerifiedWasmArtifact { digest, signer_key_id })
  }

  fn module_root_anchor_sync(&self) -> Result<Option<&ModuleRootAnchor>, WasmHostError> {
    let Some(ref root) = self.module_root else {
      return Ok(None);
    };
    if let Some(anchor) = self.module_root_anchor.get() {
      return Ok(Some(anchor));
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let dir = open_dir_nofollow(&canonical_root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm module root {}: {e}", root.display())))?;
    Ok(Some(self.module_root_anchor.get_or_init(|| ModuleRootAnchor { canonical_root, dir })))
  }

  fn resolve_confined_path_sync(&self, path: &Path, is_sig: bool) -> Result<ResolvedModuleTarget<'_>, WasmHostError> {
    if is_sig {
      if !has_wasm_sig_suffix(path) {
        return Err(WasmHostError::CapabilityDenied(format!("wasm signature path {} lacks required .wasm.sig suffix", path.display())));
      }
    } else {
      validate_wasm_file_path(path)?;
    }
    let Some(anchor) = self.module_root_anchor_sync()? else {
      return Ok(ResolvedModuleTarget::Unconfined(path.to_path_buf()));
    };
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
    if bytes.len() > self.limits.max_wasm_module_bytes {
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: bytes.len(), max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)));
    }
    Ok(())
  }

  fn verify_envelope_sync(&self, name: &str, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest: Option<&WasmPluginManifest>) -> Result<VerifiedWasmArtifact, WasmHostError> {
    verify_wasm_envelope_with_digest(&self.trust_store, digest, env, Some(name), manifest).inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id)))
  }

  fn load_sidecar_envelope_sync(&self, path: &Path, name: &str, bytes: &[u8], digest: Option<Blake3Hash>) -> Result<WasmSignedEnvelope, WasmHostError> {
    let sig_path = wasm_signature_sidecar_path(path);
    let reject = || self.record_ledger_event("wasm.rejected", name, digest.unwrap_or_else(|| blake3_hash(bytes)), None);
    let confined = self.resolve_confined_path_sync(&sig_path, true).inspect_err(|_| reject())?;
    let sig_bytes = self.read_resolved_file_bounded(&confined, self.limits.max_signature_bytes, true).inspect_err(|_| reject())?;
    decode_wasm_envelope(&sig_bytes).inspect_err(|_| reject())
  }

  fn read_verified_wasm_file(&self, path: &Path) -> Result<(PathBuf, Vec<u8>, Blake3Hash), WasmHostError> {
    let resolved = self.resolve_confined_path_sync(path, false)?;
    let bytes = self.read_resolved_file_bounded(&resolved, self.limits.max_wasm_module_bytes, false)?;
    let display = resolved.display_path().to_path_buf();
    validate_wasm_component_header(Some(&display), &bytes)?;
    let digest = blake3_hash(&bytes);
    Ok((display, bytes, digest))
  }

  fn prepare_input(&self, source: WasmSource, options: CompileOptions) -> Result<Option<PreparedWasmModule>, WasmHostError> {
    let CompileOptions { envelope, manifest, skip_if_digest } = options;
    let (bytes, digest, path, fallback_name) = match source {
      WasmSource::Bytes { name, bytes } => {
        let resolved_name = manifest.as_ref().map_or(name, |m| resolve_manifest_plugin_name(m, None));
        self.check_wasm_bytes_len(&resolved_name, &bytes)?;
        let digest = blake3_hash(&bytes);
        (bytes, digest, None, resolved_name)
      }
      WasmSource::File(path) => {
        let (resolved_path, bytes, digest) = self.read_verified_wasm_file(&path)?;
        let default_name = default_plugin_name_from_path(&resolved_path);
        (bytes, digest, Some(resolved_path), default_name)
      }
    };
    let require_signature = self.trust_policy == WasmTrustPolicy::Strict;
    let (name, signer, verified_manifest_digest) = match (manifest.as_ref(), envelope.as_ref()) {
      (Some(m), opt_env) => {
        let v = self.verify_manifest_integrity(m, &m.name, None, digest)?;
        let name = if path.is_some() { resolve_manifest_plugin_name(m, path.as_deref()) } else { fallback_name };
        let (signer, verified_md) = if let Some(env) = opt_env {
          if require_signature && m.has_policy_overrides() && env.body.manifest_digest.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          }
          let check_manifest = env.body.manifest_digest.is_some().then_some(m);
          let verified = self.verify_envelope_sync(&name, digest, env, check_manifest)?;
          (verified.signer_key_id, env.body.manifest_digest)
        } else if m.signature.is_some() {
          (v.signer_key_id, Some(manifest_canonical_digest(m)))
        } else if require_signature {
          let Some(p) = path.as_deref() else {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          };
          let sidecar = self.load_sidecar_envelope_sync(p, &name, &bytes, Some(digest))?;
          if m.has_policy_overrides() && sidecar.body.manifest_digest.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          }
          let check_manifest = sidecar.body.manifest_digest.is_some().then_some(m);
          let verified = self.verify_envelope_sync(&name, digest, &sidecar, check_manifest)?;
          (verified.signer_key_id, sidecar.body.manifest_digest)
        } else {
          (v.signer_key_id, None)
        };
        (name, signer, verified_md)
      }
      (None, Some(e)) => {
        let verified = self.verify_envelope_sync(&fallback_name, digest, e, None)?;
        (fallback_name, verified.signer_key_id, e.body.manifest_digest)
      }
      (None, None) => {
        let (signer, verified_md) = if require_signature {
          match path.as_deref() {
            Some(p) => {
              let sidecar = self.load_sidecar_envelope_sync(p, &fallback_name, &bytes, Some(digest))?;
              let verified = self.verify_envelope_sync(&fallback_name, digest, &sidecar, None)?;
              (verified.signer_key_id, sidecar.body.manifest_digest)
            }
            None => {
              self.record_ledger_event("wasm.rejected", &fallback_name, digest, None);
              return Err(WasmHostError::UnsignedPluginRejected { plugin_name: fallback_name });
            }
          }
        } else {
          (None, None)
        };
        (fallback_name, signer, verified_md)
      }
    };
    if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest) {
      return Ok(None);
    }
    Ok(Some(PreparedWasmModule { bytes, meta: PreparedWasmMeta { name, digest, signer, verified_manifest_digest } }))
  }

  async fn compile_verified_bytes_async_inner(&self, prepared: PreparedWasmModule) -> Result<CompiledWasmPlugin, WasmHostError> {
    let PreparedWasmModule { bytes, meta } = prepared;
    let digest = meta.digest;
    self.check_wasm_bytes_len(&meta.name, &bytes)?;
    if let Some(c) = self.lock_cache().get(&digest).cloned() {
      drop(bytes);
      return Ok(meta.into_compiled(c));
    }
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
        } else if let Some(c) = self.lock_cache().get(&digest).cloned() {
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
          let c = {
            let mut cache = self.lock_cache();
            if let Some(existing) = cache.get(&digest) {
              existing.clone()
            } else {
              let entry = CachedCompiledPlugin { plugin_pre: Arc::new(pre) };
              cache.insert(digest, entry.clone());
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
    let err_info = match &source {
      WasmSource::Bytes { name, .. } => Err(options.manifest.as_ref().map_or_else(|| name.clone(), |m| resolve_manifest_plugin_name(m, None))),
      WasmSource::File(path) => Ok(path.clone()),
    };
    let loader = self.clone();
    let prepared = tokio::task::spawn_blocking(move || loader.prepare_input(source, options)).await.map_err(|e| match err_info {
      Ok(path) => WasmHostError::Io { path, source: std::io::Error::other(e.to_string()) },
      Err(name) => WasmHostError::from(e).with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile)),
    })??;
    let Some(prepared) = prepared else {
      return Ok(None);
    };
    self.compile_verified_bytes_async_inner(prepared).await.map(Some)
  }

  /// Compiles a WASM plugin from in-memory bytes and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_bytes(&self, name: impl Into<String>, bytes: impl Into<Vec<u8>>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled =
      self.compile(WasmSource::bytes(name, bytes.into()), compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    self.into_component(compiled, options)
  }

  /// Compiles a WASM plugin from a `.wasm` file path and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_file(&self, path: impl Into<PathBuf>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled = self.compile(WasmSource::file(path), compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    self.into_component(compiled, options)
  }

  fn resolve_manifestless_capabilities(&self, plugin_name: &str) -> WasmCapabilitySet {
    match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.clone(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let key = plugin_name.trim();
        if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) }.clone()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => fallback.clone(),
    }
  }

  /// Wraps a [`CompiledWasmPlugin`] into a Cordis [`Component`] with optional manifest policy clamping and lifecycle observer.
  pub fn into_component(&self, mut compiled: CompiledWasmPlugin, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let Some(ref m) = options.manifest else {
      if self.trust_policy == WasmTrustPolicy::Strict && compiled.signer_key_id().is_none() {
        let plugin_name = compiled.name().to_owned();
        self.record_ledger_event("wasm.rejected", &plugin_name, compiled.digest(), None);
        return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
      }
      self.validate_loader_wasi_policy()?;
      let caps = self.resolve_manifestless_capabilities(compiled.name());
      return Ok(self.build_component(compiled, options.inject, self.limits.clone(), self.wasi_policy.clone(), self.fs_root.clone(), caps, CapabilitySource::Loader, None, options.observer));
    };
    let digest = compiled.digest();
    let plugin_name = if !m.name.trim().is_empty() { m.name.clone() } else { compiled.name().to_owned() };
    let v = self.verify_manifest_integrity(m, &plugin_name, compiled.signer_key_id, digest)?;
    compiled.signer_key_id = v.signer_key_id;
    let manifest_digest = manifest_canonical_digest(m);
    let manifest_sig_verified = m.signature.is_some() || (compiled.signer_key_id.is_some() && compiled.verified_manifest_digest == Some(manifest_digest));
    if self.trust_policy == WasmTrustPolicy::Strict
      && (compiled.signer_key_id().is_none() || (m.has_policy_overrides() && !manifest_sig_verified) || (!manifest_sig_verified && !m.name.trim().is_empty() && m.name != compiled.name()))
    {
      self.record_ledger_event("wasm.rejected", &plugin_name, digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
    }
    let limits = self.resolve_manifest_limits(m)?;
    let wasi = self.resolve_manifest_wasi_policy_with_limits(m, &limits)?;
    let fs_root = self.resolve_manifest_fs_root(m)?;
    let trust_verified = compiled.signer_key_id().is_some() && (!m.has_policy_overrides() || manifest_sig_verified);
    let requested_caps = WasmCapabilitySet::from_manifest(m)?;
    let caps = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let canonical_id = compiled.name().trim();
        let ceiling = if !canonical_id.is_empty() { ceilings.get(canonical_id).unwrap_or(default) } else { default };
        requested_caps.clamp_to(ceiling)
      }
      _ => requested_caps.clamp_to_policy(&self.capability_ceiling, trust_verified),
    };
    let schema = m.config_schema.clone().map(Arc::new);
    let inject = if !options.inject.names().is_empty() {
      options.inject
    } else if caps.allowed_inject().is_empty() {
      Inject::default()
    } else {
      Inject::from_names(caps.allowed_inject().iter().cloned())
    };
    if !m.name.trim().is_empty() {
      compiled.name = m.name.clone();
    }
    Ok(self.build_component(compiled, inject, limits, wasi, fs_root, caps, CapabilitySource::Manifest, schema, options.observer))
  }

  #[allow(clippy::too_many_arguments)]
  fn build_component(
    &self, compiled: CompiledWasmPlugin, inject: Inject, limits: WasmResourceLimits, wasi_policy: WasmWasiPolicy, fs_root: Option<String>, capabilities: WasmCapabilitySet,
    capability_source: CapabilitySource, manifest_schema: Option<Arc<WasmConfigSchema>>, observer: Option<WasmPluginObserver>,
  ) -> Component {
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
      fs_root,
      log_sink: self.log_sink.clone(),
      capabilities,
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
        if let Some(schema) = spec.manifest_schema.as_deref() {
          validate_manifest_config_bytes(schema, &spec.plugin_name, &config_bytes)?;
        }
        let (event_tx, event_rx) = mpsc::channel(spec.limits.event_queue_capacity.max(1));
        let aborted = Arc::new(AtomicBool::new(false));
        let (ea, aa) = (spec.engine.clone(), Arc::clone(&aborted));
        ctx.fiber().signal().on_abort(move || {
          aa.store(true, Ordering::Release);
          ea.increment_epoch();
        });
        let handle_slot = WasmPluginHandleSlot::new();
        let resources = PluginResourceRegistry::new(&ctx, spec.limits.max_subscriptions, spec.limits.max_provided_services);
        let factory = InstanceFactory { spec: Arc::clone(&spec), ctx: ctx.clone(), event_tx, handle_slot: handle_slot.clone(), resources: Arc::clone(&resources), aborted, config_bytes };
        let initial = factory.instantiate_and_apply().await?;
        let mut max_concurrent = spec.limits.max_concurrent_instances.max(1);
        #[cfg(feature = "wasi-http")]
        if matches!(spec.plugin_pre.world(), super::WasmComponentWorld::WasiHttpProxy) {
          max_concurrent = max_concurrent.max(crate::limits::DEFAULT_WASI_HTTP_MAX_CONCURRENT_INSTANCES);
        }
        if spec.limits.enable_pooling_allocator {
          let pool_cap = usize::try_from(spec.limits.pool_total_component_instances.max(1)).unwrap_or(usize::MAX);
          max_concurrent = max_concurrent.min(pool_cap).max(1);
        }
        let (dispose_tx, _dispose_rx) = watch::channel(false);
        let host = Arc::new(PluginInstanceHost {
          permits: tokio::sync::Semaphore::new(max_concurrent),
          max_concurrent,
          idle: Mutex::new(vec![initial]),
          disposing: AtomicBool::new(false),
          disposed: AtomicBool::new(false),
          dispose_tx,
          resources,
          factory,
        });
        let handle = WasmPluginHandle { plugin_name: Arc::clone(&spec.plugin_name), host: Arc::clone(&host) };
        handle_slot.set(handle.clone());
        if let Some(obs) = &spec.observer {
          obs.record_handle(handle.clone());
        }
        record_wasm_ledger_event(&spec.ledger, if spec.signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, &spec.plugin_name, spec.digest, spec.signer);
        let (dh, dc, dobs) = (handle, ctx, spec.observer.clone());
        let delivery_stack = current_active_plugin_stack();
        let mut event_rx = event_rx;
        let delivery_task = tokio::spawn(with_inherited_plugin_stack(delivery_stack, async move {
          while dh.is_alive().await {
            let Some(env) = event_rx.recv().await else {
              break;
            };
            if !dh.is_alive().await {
              break;
            }
            let res = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(dh.call_event_with_hops(&env.topic, &env.payload, env.hops))).await;
            match res {
              Ok(Ok(())) => {}
              Ok(Err(err)) => {
                if !handle_delivery_err(dh.is_alive().await, &dobs, &dc, &err) {
                  break;
                }
              }
              Err(payload) => {
                let msg = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("event delivery task panicked");
                let err = WasmHostError::TaskJoin(format!("task panicked: {msg}")).with_context(WasmErrorContext::new(dh.name(), WasmLifecycleStage::Event));
                let _ = handle_delivery_err(true, &dobs, &dc, &err);
              }
            }
          }
        }));
        Ok(EffectOutput::async_disposer(move || {
          let (spec, slot, host) = (Arc::clone(&spec), handle_slot.clone(), Arc::clone(&host));
          Box::pin(async move {
            host.disposing.store(true, Ordering::Release);
            let _ = host.dispose_tx.send(true);
            host.factory.aborted.store(true, Ordering::Release);
            spec.engine.increment_epoch();
            slot.clear();
            host.resources.close();
            delivery_task.abort();
            let _ = delivery_task.await;
            let drain_permits = u32::try_from(host.max_concurrent).unwrap_or(u32::MAX);
            let _all_permits = run_with_timeout(spec.limits.max_call_duration, host.permits.acquire_many(drain_permits)).await.ok();
            let live_instances: Vec<_> = std::mem::take(&mut *lock(&host.idle));
            let mut dispose_err = None;
            for mut live in live_instances {
              if !live.disposed {
                live.disposed = true;
                set_store_epoch_callback(&mut live.store, &live.tick_epoch, &live.deadline_tick, None);
                if matches!(live.bindings, LiveBindings::CordisPlugin(_)) {
                  if let Err(e) = live.arm_invocation(live.limits.dispose_fuel, 0) {
                    dispose_err = Some(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Dispose, None, &live.limits, e, None));
                  } else {
                    match &live.bindings {
                      LiveBindings::CordisPlugin(plugin_bindings) => match run_with_timeout(live.limits.max_call_duration, plugin_bindings.cordis_plugin_guest().call_dispose(&mut live.store)).await {
                        Ok(Ok(())) => {
                          live.store.data_mut().flush_stdio();
                        }
                        Ok(Err(e)) => {
                          let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                          dispose_err = Some(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Dispose, None, &live.limits, e, ex));
                        }
                        Err(timeout) => {
                          dispose_err = Some(
                            WasmHostError::CallTimedOut { timeout }
                              .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Dispose).with_trap(WasmTrapKind::CallTimedOut { timeout })),
                          );
                        }
                      },
                      #[cfg(feature = "wasi-http")]
                      LiveBindings::WasiHttpProxy(_) => {}
                    }
                  }
                }
              }
              drop(live);
            }
            host.resources.drain_all();
            record_wasm_ledger_event(&spec.ledger, "wasm.unload", &spec.plugin_name, spec.digest, spec.signer);
            host.disposed.store(true, Ordering::Release);
            if let Some(err) = dispose_err {
              return Err(CoreError::from(err));
            }
            Ok(())
          })
        }))
      })
    }))
    .with_name(component_name)
    .with_inject(inject)
  }
}
