mod manifest;
mod policy;
use crate::{MAX_MANIFEST_FILE_BYTES, ensure, include::merge_component_inject};
use cordis_core::{Component as CoreComponent, CoreError, Inject, lock::lock};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_package_wasm::{VerifiedWasmBundle, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile};
use cordis_spec::value::ConfigValue;
#[cfg(all(feature = "runtime", feature = "template", not(target_arch = "wasm32")))]
pub use manifest::parse_template_intercept;
pub use manifest::{
  builtin_config_schema, config_value_to_wire, decl_wasm_manifest_schema, load_wasm_manifest_file, parse_decl_wasi_http_routes, parse_decl_wasi_messaging_topics, parse_decl_wasm_manifest,
  parse_fs_intercept, parse_logger_intercept, validate_decl_wasi_messaging_topics, validate_decl_wasm_config,
};
pub(crate) use manifest::{walk_config_objects, walk_wasm_decls};
pub use policy::resolve_worker_wasm_capabilities;
pub(crate) use policy::{
  BootWasmPolicy, ManifestCheckMode, build_cli_wasm_inserts, load_cli_wasm_dependencies, load_manifest_wasm_dependencies, prepare_boot_wasm_policy, prepare_wasm_decl_with_verified,
  read_confined_provenance_async, read_confined_tuf_bundle_async, verify_wasm_bundle_envelope,
};
#[cfg(feature = "hmr")]
pub(crate) use policy::{resolve_wasm_manifest_from_preread, validate_manifest_policy};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeWasiHttpRoute {
  pub method: String,
  pub path: String,
  pub max_body_bytes: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeWasiMessagingTopic {
  pub topic: String,
  pub queue_group: Option<String>,
}
#[derive(Clone)]
pub struct WasmDeclReloadContext {
  pub decl: ConfigValue,
  pub preloaded_manifest: Option<WasmPluginManifest>,
  pub decl_inject: Inject,
  pub base_dir: Option<PathBuf>,
  pub manifest_dir: Option<PathBuf>,
  pub http_routes: Vec<DeclarativeWasiHttpRoute>,
  pub messaging_topics: Vec<DeclarativeWasiMessagingTopic>,
  pub cli_inject: Arc<[String]>,
  pub ignore_decl_id: bool,
}
#[derive(Clone)]
pub struct ActiveWasmPlugin {
  pub path: PathBuf,
  pub component: CoreComponent,
  pub manifest: Arc<WasmPluginManifest>,
  pub observer: WasmPluginObserver,
  pub digest: Blake3Hash,
  pub signer_key_id: Option<Blake3Hash>,
  pub reload_context: Option<WasmDeclReloadContext>,
}
#[derive(Default)]
struct TableInner {
  by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
  by_fiber: HashMap<u64, PathBuf>,
  ledger: IntegrityLedger,
}
#[derive(Clone, Default)]
pub struct WasmPluginTable {
  inner: Arc<Mutex<TableInner>>,
}
#[derive(Debug, Clone, Default)]
pub(crate) struct WasmManifestRegistry {
  by_decl_id: HashMap<String, WasmPluginManifest>,
  by_stem: HashMap<String, WasmPluginManifest>,
  pub(super) manifest_dirs: HashMap<String, PathBuf>,
  synthetic_cli_ids: HashSet<String>,
}
impl WasmManifestRegistry {
  pub(crate) fn from_map(map: HashMap<String, WasmPluginManifest>) -> Self {
    Self { by_decl_id: HashMap::new(), by_stem: map, manifest_dirs: HashMap::new(), synthetic_cli_ids: HashSet::new() }
  }
  fn is_synthetic_cli_id(&self, id: &str) -> bool {
    self.synthetic_cli_ids.contains(id)
  }
  fn resolve(&self, decl_id: Option<&str>, name: &str) -> Option<&WasmPluginManifest> {
    let id = decl_id.map(str::trim).filter(|s| !s.is_empty());
    id.and_then(|k| self.by_decl_id.get(k))
      .or_else(|| id.filter(|k| !self.synthetic_cli_ids.contains(*k)).and_then(|k| self.by_stem.get(k)))
      .or_else(|| wasm_stem(name).and_then(|st| self.by_stem.get(st)))
  }
  fn resolve_dir(&self, decl_id: Option<&str>, name: &str) -> Option<&Path> {
    let id = decl_id.map(str::trim).filter(|s| !s.is_empty());
    id.and_then(|k| self.manifest_dirs.get(k)).or_else(|| wasm_stem(name).and_then(|st| self.manifest_dirs.get(st))).map(PathBuf::as_path)
  }
  pub(crate) fn all_manifests(&self) -> impl Iterator<Item = (&str, &WasmPluginManifest)> {
    self.by_decl_id.iter().chain(self.by_stem.iter()).map(|(k, v)| (k.as_str(), v))
  }
  fn to_flat_map(&self) -> HashMap<String, WasmPluginManifest> {
    self.all_manifests().map(|(k, v)| (k.to_owned(), v.clone())).collect()
  }
}
#[derive(Clone)]
pub struct WasmSpawnerState {
  pub loader: Arc<tokio::sync::OnceCell<WasmPluginLoader>>,
  profile: WasmResourceProfile,
  pub plugins: WasmPluginTable,
  pub base_dir: Option<PathBuf>,
  pub(crate) manifest_registry: Arc<WasmManifestRegistry>,
  pub cli_inject: Arc<[String]>,
  pub active_revision: Arc<AtomicU64>,
  pub prevalidated: PrevalidatedWasmMap,
  pub verified_boot: VerifiedBootWasmMap,
  pub otlp_exporter: Option<cordis_package_wasm::OtlpExporterHandle>,
}
fn wasm_stem(spec: &str) -> Option<&str> {
  Path::new(cordis_package_wasm::manifest::sidecar_io::normalize_wasm_specifier(spec)).file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty())
}
pub(crate) fn decl_name(decl: &ConfigValue) -> &str {
  decl.get("name").and_then(ConfigValue::as_str).unwrap_or("")
}
pub(crate) fn cerr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(m.to_string())
}
pub fn load_confined_sidecar_manifest(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  cordis_package_wasm::manifest::sidecar_io::load_confined_sidecar_manifest_with_max(wasm_path, base_dir, MAX_MANIFEST_FILE_BYTES)
}
impl TableInner {
  fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
    let false = self.by_path.get_mut(path).is_some_and(|(_, r)| (*r > 1).then(|| *r -= 1).is_some()) else { return None };
    let (p, _) = self.by_path.remove(path)?;
    _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
    Some(p)
  }
}
impl WasmPluginTable {
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.inner).ledger.verify()
  }
  pub fn all(&self) -> Vec<ActiveWasmPlugin> {
    lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
  }
  pub(crate) fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.inner).ledger.clone()
  }
  pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
    lock(&self.inner).by_path.get(path).map(|(p, _)| p.clone()).or_else(|| lock(&self.inner).by_path.get(&std::fs::canonicalize(path).ok()?).map(|(p, _)| p.clone()))
  }
  fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
    let mut st = lock(&self.inner);
    let p = st.by_fiber.remove(&fiber_id)?;
    st.evict(&p)
  }
  fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
    let (mut st, path) = (lock(&self.inner), plugin.path.clone());
    _ = st.ledger.append_postcard("include.wasm.load", &(path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id));
    if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
      let false = (prev == path && st.by_path.get_mut(&path).map(|(slot, _)| *slot = plugin.clone()).is_some()) else { return };
      st.evict(&prev);
    }
    st.by_path.entry(path).and_modify(|(slot, refs)| (*slot, *refs) = (plugin.clone(), *refs + 1)).or_insert((plugin, 1));
  }
}
type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Vec<String>, Option<String>, String), (u64, PathBuf, WasmPluginManifest)>>>;
type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, VerifiedWasmBundle>>>;
impl WasmSpawnerState {
  #[allow(clippy::needless_pass_by_value)]
  pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
    Self::with_registry(loader, base_dir, Arc::new(WasmManifestRegistry::from_map((*preloaded_manifests).clone())))
  }
  pub(crate) fn with_registry(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, manifest_registry: Arc<WasmManifestRegistry>) -> Self {
    Self {
      loader: Arc::new(loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from)),
      profile: WasmResourceProfile::Minimal,
      plugins: WasmPluginTable::default(),
      base_dir,
      manifest_registry,
      cli_inject: Arc::from([]),
      active_revision: Arc::new(AtomicU64::new(0)),
      prevalidated: Default::default(),
      verified_boot: Default::default(),
      otlp_exporter: None,
    }
  }
  pub(crate) fn with_boot_state(mut self, cli_inject: Vec<String>, verified: HashMap<PathBuf, VerifiedWasmBundle>) -> Self {
    (self.cli_inject, *lock(&self.verified_boot)) = (Arc::from(cli_inject), verified);
    self
  }
  pub(crate) fn with_otlp_exporter(mut self, exporter: Option<cordis_package_wasm::OtlpExporterHandle>) -> Self {
    self.otlp_exporter = exporter;
    self
  }
  pub async fn ensure_loader_async(&self) -> Result<WasmPluginLoader, CoreError> {
    let profile = self.profile;
    self
      .loader
      .get_or_try_init(|| async move {
        crate::blocking(move || WasmPluginLoader::with_profile(profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}"))), |e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}"))).await
      })
      .await
      .cloned()
  }
  pub(crate) fn verified_manifests(&self) -> HashMap<PathBuf, Option<WasmPluginManifest>> {
    lock(&self.verified_boot).iter().map(|(p, b)| (p.clone(), b.manifest.clone())).collect()
  }
  pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
    if let Some(l) = self.loader.get() {
      return Ok(l.clone());
    }
    _ = self.loader.set(WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?);
    self.loader.get().cloned().ok_or_else(|| cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
  }
}
pub(crate) fn wrap_component_with_wasi_http_routes(inner: CoreComponent, observer: WasmPluginObserver, routes: &[DeclarativeWasiHttpRoute]) -> Result<CoreComponent, CoreError> {
  let false = routes.is_empty() else { return Ok(inner) };
  #[cfg(not(feature = "server"))]
  {
    let _ = (inner, observer);
    Err(cerr("WASI_HTTP_SERVER_DISABLED: declarative WASI HTTP routes require the `server` feature"))
  }
  #[cfg(feature = "server")]
  {
    use cordis_core::{EffectOutput, FiberOptions};
    let (inject, routes_arc) = (merge_component_inject(inner.inject_deps(), Inject::from_names([crate::runtime::WASM_HTTP_BRIDGE_SERVICE])), Arc::<[DeclarativeWasiHttpRoute]>::from(routes.to_vec()));
    Ok(
      CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
        let (inner, observer, routes_arc) = (inner.clone(), observer.clone(), Arc::clone(&routes_arc));
        Box::pin(async move {
          let child = ctx.use_component_with(inner, raw_cfg, FiberOptions::default())?;
          child.await_active().await?;
          let mount_res: Result<(), CoreError> = (|| {
            let handle = observer.latest_handle().ok_or_else(|| cerr("WASI_HTTP_HANDLE_MISSING: plugin did not produce an active handle"))?;
            ensure(handle.world() == cordis_package_wasm::WasmComponentWorld::WasiHttpProxy, || cerr("WASI_HTTP_WORLD_MISMATCH: declarative HTTP routes require a wasi:http/proxy component"))?;
            let bridge = ctx
              .get_named::<cordis_package_wasm::bridges::WasmHttpBridge>(crate::runtime::WASM_HTTP_BRIDGE_SERVICE)
              .ok_or_else(|| cerr("WASI_HTTP_BRIDGE_MISSING: @cordisjs/server is not active"))?;
            routes_arc.iter().try_for_each(|r| {
              bridge
                .mount_wasi_http_route(&ctx, &r.method, r.path.clone(), handle.clone(), r.max_body_bytes)
                .map(|_| ())
                .map_err(|e| cerr(format!("WASI_HTTP_ROUTE_MOUNT_FAILED: {} {}: {e}", r.method, r.path)))
            })
          })();
          let Ok(()) = mount_res else { return (_ = child.dispose().await, mount_res.map(|()| EffectOutput::None)).1 };
          Ok(EffectOutput::async_disposer(move || Box::pin(async move { (_ = child.dispose().await, Ok(())).1 })))
        })
      }))
      .with_name("wasm:wasi-http")
      .with_inject(inject),
    )
  }
}
pub(crate) fn wrap_component_with_wasi_messaging_topics(inner: CoreComponent, observer: WasmPluginObserver, topics: &[DeclarativeWasiMessagingTopic]) -> CoreComponent {
  let false = topics.is_empty() else { return inner };
  use cordis_core::{EffectOutput, FiberOptions};
  let (inject, topics_arc) =
    (merge_component_inject(inner.inject_deps(), Inject::from_names([crate::runtime::WASM_MESSAGING_BROKER_SERVICE])), Arc::<[DeclarativeWasiMessagingTopic]>::from(topics.to_vec()));
  CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
    let (inner, observer, topics_arc) = (inner.clone(), observer.clone(), Arc::clone(&topics_arc));
    Box::pin(async move {
      let child = ctx.use_component_with(inner, raw_cfg, FiberOptions::default())?;
      child.await_active().await?;
      let mount_res: Result<Vec<cordis_package_wasm::MessagingSubscription>, CoreError> = (|| {
        let handle = observer.latest_handle().ok_or_else(|| cerr("WASI_MESSAGING_HANDLE_MISSING: plugin did not produce an active handle"))?;
        ensure(handle.world() == cordis_package_wasm::WasmComponentWorld::WasiMessagingHandler, || {
          cerr("WASI_MESSAGING_WORLD_MISMATCH: declarative messaging_topics require a wasi:messaging/incoming-handler component")
        })?;
        let backend = ctx
          .get_named::<cordis_package_wasm::MemoryMessagingBackend>(crate::runtime::WASM_MESSAGING_BROKER_SERVICE)
          .ok_or_else(|| cerr("WASI_MESSAGING_BROKER_MISSING: messaging broker service is not active"))?;
        topics_arc
          .iter()
          .map(|entry| match &entry.queue_group {
            Some(group) => backend.subscribe_plugin_in_group(entry.topic.clone(), group.clone(), handle.clone()).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}"))),
            None => Ok(backend.subscribe_plugin(entry.topic.clone(), handle.clone())),
          })
          .collect()
      })();
      let subs = match mount_res {
        Ok(subs) => subs,
        Err(err) => {
          _ = child.dispose().await;
          return Err(err);
        }
      };
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          drop(subs);
          _ = child.dispose().await;
          Ok(())
        })
      }))
    })
  }))
  .with_name("wasm:wasi-messaging")
  .with_inject(inject)
}
pub(crate) async fn spawn_wasm_inner_fiber(
  inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, group_path: &[String], decl_inject: Inject, wasm: &WasmSpawnerState,
) -> Result<cordis_core::Fiber, CoreError> {
  use cordis_core::{EffectOutput, FiberOptions};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginAbiVersion, WasmPluginConfig, WasmSource};
  let loader = wasm.ensure_loader_async().await?;
  let expected_rev = wasm.active_revision.load(Ordering::Acquire);
  let key = (group_path.to_vec(), decl.spec_id().map(str::to_owned), name.to_owned());
  let cached = lock(&wasm.prevalidated).remove(&key).and_then(|(rev, path, manifest)| (rev == expected_rev).then_some((path, manifest)));
  let (path, manifest) = match cached {
    Some(pre) => pre,
    None => {
      let (decl_b, name_b, base_dir_b, loader_b, registry_b, cli_inject_b, verified_manifests) =
        (decl.clone(), name.to_owned(), wasm.base_dir.clone(), loader.clone(), Arc::clone(&wasm.manifest_registry), Arc::clone(&wasm.cli_inject), wasm.verified_manifests());
      crate::blocking(
        move || {
          prepare_wasm_decl_with_verified(&decl_b, &name_b, (base_dir_b.as_deref(), None), Some(&loader_b), &registry_b, &verified_manifests, &cli_inject_b).map_err(|(c, m)| cerr(format!("{c}: {m}")))
        },
        |e| cerr(format!("WASM_PREPARE_JOIN_ERROR: {e}")),
      )
      .await?
    }
  };
  let pre_verified =
    Mutex::new((!manifest.name.trim().is_empty()).then(|| lock(&wasm.verified_boot).get(&path).and_then(|b| (!b.wasm_bytes.is_empty()).then(|| (b.wasm_bytes.clone(), b.envelope.clone())))).flatten());
  let manifest = Arc::new(manifest);
  let preloaded_manifest = wasm.manifest_registry.resolve(decl.spec_id(), name).cloned();
  let manifest_dir = wasm
    .manifest_registry
    .resolve_dir(decl.spec_id(), name)
    .map(Path::to_path_buf)
    .or_else(|| path.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf))
    .or_else(|| wasm.base_dir.clone());
  let ignore_decl_id = decl.spec_id().is_some_and(|id| wasm.manifest_registry.is_synthetic_cli_id(id));
  let wrapper_inject = decl_inject.clone();
  struct SharedWasmSpawnState {
    path: PathBuf,
    manifest: Arc<WasmPluginManifest>,
    manifest_dir: Option<PathBuf>,
    loader: WasmPluginLoader,
    table: WasmPluginTable,
    preloaded_manifest: Option<WasmPluginManifest>,
    decl_inject: Inject,
    base_dir: Option<PathBuf>,
    pre_verified: Mutex<Option<(Vec<u8>, cordis_package_wasm::WasmSignedEnvelope)>>,
    cli_inject: Arc<[String]>,
    ignore_decl_id: bool,
    otlp_exporter: Option<cordis_package_wasm::OtlpExporterHandle>,
  }
  let shared = Arc::new(SharedWasmSpawnState {
    path,
    manifest,
    manifest_dir,
    loader,
    table: wasm.plugins.clone(),
    preloaded_manifest,
    decl_inject,
    base_dir: wasm.base_dir.clone(),
    pre_verified,
    cli_inject: Arc::clone(&wasm.cli_inject),
    ignore_decl_id,
    otlp_exporter: wasm.otlp_exporter.clone(),
  });
  let wrapper = CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
    let shared = Arc::clone(&shared);
    Box::pin(async move {
      let SharedWasmSpawnState { path, manifest, manifest_dir, loader, table, preloaded_manifest, decl_inject, base_dir, pre_verified, cli_inject, ignore_decl_id, otlp_exporter } = &*shared;
      let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
      let false = matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) else { return Ok(EffectOutput::None) };
      let cur_routes = parse_decl_wasi_http_routes(&cur)?;
      let cur_messaging_topics = parse_decl_wasi_messaging_topics(&cur)?;
      validate_decl_wasi_messaging_topics(&cur_messaging_topics, manifest)?;
      let plugin_loader = if manifest.dependencies.is_empty() {
        loader.clone()
      } else {
        let deps_spec = manifest.dependencies.clone();
        let mdir = manifest_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        let load_prov = loader.provenance_policy().is_some();
        let load_tuf = loader.tuf_policy().is_some();
        let max_dep_bytes = loader.resolve_manifest_limits(manifest).map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?.max_wasm_module_bytes;
        let loaded_deps = crate::blocking(
          move || load_manifest_wasm_dependencies(&deps_spec, &mdir, max_dep_bytes, load_prov, load_tuf).map_err(|e| cerr(format!("WASM_DEPENDENCY_LOAD_FAILED: {e}"))),
          |e| cerr(format!("WASM_DEPENDENCY_JOIN_ERROR: {e}")),
        )
        .await?;
        loader.clone().with_dependencies(loaded_deps)
      };
      let taken_pre_verified = lock(pre_verified).take();
      let (source, envelope, provenance, tuf_metadata) = match taken_pre_verified {
        Some((bytes, env)) => {
          if let Some(expected_md) = env.body.manifest_digest {
            ensure(expected_md == cordis_package_wasm::manifest_canonical_digest(manifest), || {
              cerr(format!(
                "INVALID_WASM_MANIFEST: resolved manifest for `{}` diverges from signed sidecar bound by detached signature {} (manifest_digest mismatch)",
                manifest.name,
                cordis_package_wasm::wasm_signature_sidecar_path(path).display()
              ))
            })?;
          }
          let provenance = if plugin_loader.provenance_policy().is_some() {
            read_confined_provenance_async(path.clone(), base_dir.clone()).await.map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?
          } else {
            None
          };
          let tuf_metadata = if plugin_loader.tuf_policy().is_some() { read_confined_tuf_bundle_async(path.clone()).await.map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))? } else { None };
          (WasmSource::bytes(manifest.name.clone(), bytes), manifest.signature.is_none().then_some(env), provenance, tuf_metadata)
        }
        None => (WasmSource::File(path.clone()), None, None, None),
      };
      let compiled = plugin_loader
        .compile(source, CompileOptions { envelope, manifest: Some((**manifest).clone()), provenance, tuf_metadata, ..Default::default() })
        .await
        .map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?
        .ok_or_else(|| cerr("WASM_COMPILE_FAILED: unexpected cache skip"))?;
      let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
      let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
        (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_value(&config_value_to_wire(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
        _ => WasmPluginConfig::empty(),
      };
      let mut observer = WasmPluginObserver::new();
      if let Some(exporter) = otlp_exporter {
        observer = observer.with_otlp_exporter(exporter);
      }
      let raw_component = plugin_loader
        .into_component(compiled, ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..Default::default() })
        .map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?;
      let child_inject = merge_component_inject(raw_component.inject_deps(), decl_inject.clone());
      let component = wrap_component_with_wasi_http_routes(raw_component.with_inject(child_inject), observer.clone(), &cur_routes)?;
      let component = wrap_component_with_wasi_messaging_topics(component, observer.clone(), &cur_messaging_topics);
      let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
      match child.settle().await {
        cordis_core::FiberSnapshot::Active | cordis_core::FiberSnapshot::Pending { .. } => {}
        cordis_core::FiberSnapshot::Failed { reason } => return Err(cerr(reason)),
        cordis_core::FiberSnapshot::Disposed => return Err(CoreError::Disposed),
        _ => return Err(CoreError::NotRunning),
      }
      let (fid, tbl) = (ctx.fiber().id(), table.clone());
      let reload_context = Some(WasmDeclReloadContext {
        decl: Arc::unwrap_or_clone(cur),
        preloaded_manifest: preloaded_manifest.clone(),
        decl_inject: decl_inject.clone(),
        base_dir: base_dir.clone(),
        manifest_dir: manifest_dir.clone(),
        http_routes: cur_routes,
        messaging_topics: cur_messaging_topics,
        cli_inject: Arc::clone(cli_inject),
        ignore_decl_id: *ignore_decl_id,
      });
      table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
      Ok(EffectOutput::async_disposer(move || Box::pin(async move { (_ = (child.dispose().await, tbl.remove_by_fiber(fid)), Ok(())).1 })))
    })
  }))
  .with_name(format!("wasm:{name}"))
  .with_inject(wrapper_inject);
  inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
}
