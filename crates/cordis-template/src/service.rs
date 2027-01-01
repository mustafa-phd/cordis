mod render;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server;
pub use self::render::{
  RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, TemplateStream, VmBudget, render_stream, render_to_string, render_to_string_async,
  render_via_ssr_document_stream_async,
};
use self::render::{can_bypass_ssr, can_bypass_ssr_for_chunk, check_render_ready, eval_entry_to_chunk, notify_render_err, render_raw_via_ssr_sync};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use self::server::{mount_template_route, mount_template_stream_route};
#[cfg(not(target_arch = "wasm32"))]
use crate::error::{SourceSpan, VmErrorKind};
use crate::{
  cache::{CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, ResolvedCache, ResolvedEntry, ResolvedGraph, ScopedComponents, TemplateCache, normalize_path, resolve_scoped_path},
  error::TemplateError,
  ir::{AsyncSlotProducer, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_SOURCE_BYTES, HostEntry, HostRegistry, TemplateCompiler, VmLimits},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use cordis_core::{CallableService, Component, Context as CordisContext, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{RenderHead, RenderOptions, ResponseMeta, TemplateChunkFlags, TemplateValue};
use serde::{Deserialize, Serialize};
use std::{
  collections::HashMap,
  num::{NonZeroU64, NonZeroUsize},
  path::{Path, PathBuf},
  sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
  time::Duration,
};
pub const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const DEFAULT_MAX_CONCURRENT_RENDERS: usize = 32;
pub const DEFAULT_RENDER_PERMIT_TIMEOUT: Duration = Duration::from_millis(250);
static EMPTY_HOSTS: std::sync::LazyLock<Arc<HostRegistry>> = std::sync::LazyLock::new(|| Arc::new(HostRegistry::new()));
#[derive(Clone, Deserialize)]
#[serde(try_from = "TemplateConfigRaw")]
pub struct TemplateConfig {
  pub limits: VmLimits,
  pub render_options: RenderOptions,
  pub max_artifacts: usize,
  pub max_source_bytes: usize,
  pub max_scoped_per_shard: usize,
  pub max_concurrent_renders: usize,
  pub render_permit_timeout: Duration,
  pub auto_detect_bots: bool,
}
impl Default for TemplateConfig {
  fn default() -> Self {
    let (limits, render_options, max_artifacts, max_source_bytes) = (VmLimits::default(), RenderOptions::default(), DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_SOURCE_BYTES);
    let (max_scoped_per_shard, max_concurrent_renders, render_permit_timeout, auto_detect_bots) = (256, DEFAULT_MAX_CONCURRENT_RENDERS, DEFAULT_RENDER_PERMIT_TIMEOUT, true);
    Self { limits, render_options, max_artifacts, max_source_bytes, max_scoped_per_shard, max_concurrent_renders, render_permit_timeout, auto_detect_bots }
  }
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RenderOptionsRaw {
  nonce_policy: Option<String>,
  error_mode: Option<String>,
  streaming_mode: Option<String>,
  boundary_timeout_ms: Option<u64>,
  render_timeout_ms: Option<u64>,
  max_output_bytes: Option<usize>,
  max_suspense_boundaries: Option<usize>,
  emit_link_headers: Option<bool>,
  bootstrap_scripts: Option<Vec<String>>,
  bootstrap_modules: Option<Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TemplateConfigRaw {
  max_fuel: Option<u64>,
  max_depth: Option<usize>,
  max_loop_iterations: Option<usize>,
  max_allocations: Option<usize>,
  max_artifacts: Option<usize>,
  max_source_bytes: Option<usize>,
  max_scoped_per_shard: Option<usize>,
  max_concurrent_renders: Option<usize>,
  render_permit_timeout_ms: Option<u64>,
  auto_detect_bots: Option<bool>,
  render_options: Option<RenderOptionsRaw>,
}
impl TryFrom<TemplateConfigRaw> for TemplateConfig {
  type Error = String;
  fn try_from(d: TemplateConfigRaw) -> Result<Self, Self::Error> {
    fn de_enum<T: serde::de::DeserializeOwned>(raw: Option<String>, field: &str, def: T) -> Result<T, String> {
      raw.map_or(Ok(def), |s| {
        let t = s.trim().to_ascii_lowercase();
        T::deserialize(serde::de::IntoDeserializer::<serde::de::value::Error>::into_deserializer(t.as_str())).map_err(|e| format!("invalid `render_options.{field}` `{t}`: {e}"))
      })
    }
    let nz = |raw: Option<usize>, name: &str| raw.map(|x| NonZeroUsize::new(x).map(NonZeroUsize::get).ok_or_else(|| format!("`{name}` must be >= 1"))).transpose();
    let mut cfg = Self::default();
    let (l, o) = (&mut cfg.limits, &mut cfg.render_options);
    if let Some(x) = d.max_fuel {
      l.max_fuel = NonZeroU64::new(x).ok_or_else(|| "`max_fuel` must be >= 1".to_owned())?.get();
    }
    for (dst, raw, name) in [
      (&mut l.max_depth, d.max_depth, "max_depth"),
      (&mut l.max_loop_iterations, d.max_loop_iterations, "max_loop_iterations"),
      (&mut l.max_allocations, d.max_allocations, "max_allocations"),
      (&mut cfg.max_artifacts, d.max_artifacts, "max_artifacts"),
      (&mut cfg.max_source_bytes, d.max_source_bytes, "max_source_bytes"),
      (&mut cfg.max_scoped_per_shard, d.max_scoped_per_shard, "max_scoped_per_shard"),
      (&mut cfg.max_concurrent_renders, d.max_concurrent_renders, "max_concurrent_renders"),
    ] {
      if let Some(v) = nz(raw, name)? {
        *dst = v;
      }
    }
    (cfg.render_permit_timeout, cfg.auto_detect_bots) = (d.render_permit_timeout_ms.map_or(cfg.render_permit_timeout, Duration::from_millis), d.auto_detect_bots.unwrap_or(cfg.auto_detect_bots));
    if let Some(ro) = d.render_options {
      let opt_ms = |raw: Option<u64>, def| raw.map_or(def, |ms| (ms > 0).then(|| Duration::from_millis(ms)));
      o.nonce_policy = de_enum(ro.nonce_policy, "nonce_policy", o.nonce_policy)?;
      o.error_mode = de_enum(ro.error_mode, "error_mode", o.error_mode)?;
      o.streaming_mode = de_enum(ro.streaming_mode, "streaming_mode", o.streaming_mode)?;
      (o.boundary_timeout, o.render_timeout) = (opt_ms(ro.boundary_timeout_ms, o.boundary_timeout), opt_ms(ro.render_timeout_ms, o.render_timeout));
      o.max_output_bytes = nz(ro.max_output_bytes, "render_options.max_output_bytes")?.or(o.max_output_bytes);
      o.max_suspense_boundaries = nz(ro.max_suspense_boundaries, "render_options.max_suspense_boundaries")?.or(o.max_suspense_boundaries);
      (o.emit_link_headers, o.bootstrap_scripts, o.bootstrap_modules) = (
        ro.emit_link_headers.unwrap_or(o.emit_link_headers),
        ro.bootstrap_scripts.unwrap_or_default().into_iter().map(Into::into).collect(),
        ro.bootstrap_modules.unwrap_or_default().into_iter().map(Into::into).collect(),
      );
    }
    Ok(cfg)
  }
}
pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let (u1, u0, sa) = (|| SchemaType::integer_range(Some(1), None), || SchemaType::integer_range(Some(0), None), || SchemaType::array(SchemaType::string()).build());
    let ro = [
      ("nonce_policy", SchemaType::one_of(["per_request", "per-request", "perrequest", "disabled", "none"]), "CSP nonce policy for rendered responses"),
      ("error_mode", SchemaType::one_of(["fallback", "strict"]), "Error handling mode for template rendering"),
      ("streaming_mode", SchemaType::one_of(["out_of_order", "out-of-order", "outoforder", "in_order", "in-order", "inorder"]), "Streaming suspense flush order"),
      ("boundary_timeout_ms", u0(), "Suspense boundary timeout in milliseconds (0 disables)"),
      ("render_timeout_ms", u0(), "Overall render timeout in milliseconds (0 disables)"),
      ("max_output_bytes", u1(), "Maximum rendered HTML output size in bytes"),
      ("max_suspense_boundaries", u1(), "Maximum suspense boundaries per render"),
      ("emit_link_headers", SchemaType::boolean(), "Emit HTTP Link preload headers for rendered assets"),
      ("bootstrap_scripts", sa(), "Classic bootstrap script URLs injected before </body>"),
      ("bootstrap_modules", sa(), "ES module bootstrap script URLs injected before </body>"),
    ]
    .into_iter()
    .fold(SchemaType::object(), |b, (k, ty, d)| b.field(k, ty, false).with_description(d))
    .build();
    [
      ("max_fuel", "Maximum VM execution fuel per render"),
      ("max_depth", "Maximum template nesting/call depth"),
      ("max_loop_iterations", "Maximum loop iterations per render"),
      ("max_allocations", "Maximum heap allocations per render"),
      ("max_artifacts", "Maximum compiled templates retained in cache"),
      ("max_source_bytes", "Maximum template source file size in bytes"),
      ("max_scoped_per_shard", "Maximum scoped compiled templates per cache shard"),
      ("max_concurrent_renders", "Maximum concurrent template renders"),
    ]
    .into_iter()
    .map(|(k, d)| (k, u1(), d))
    .chain([
      ("render_options", ro, "SSR rendering options"),
      ("render_permit_timeout_ms", u0(), "Maximum wait time in milliseconds for a render permit (0 fails fast)"),
      ("auto_detect_bots", SchemaType::boolean(), "Automatically switch streaming routes to in-order HTML for crawler/bot User-Agents"),
    ])
    .fold(SchemaType::object(), |b, (k, ty, d)| b.field(k, ty, false).with_description(d))
    .build()
  });
  &SCHEMA
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
  pub namespace: Option<String>,
}
impl TemplateInterceptMeta {
  pub fn intersect(&self, other: &Self) -> Self {
    let denied = || Self { namespace: Some(String::new()) };
    match (self.namespace.as_deref(), other.namespace.as_deref()) {
      (None, None) => Self { namespace: None },
      (Some(a), None) | (None, Some(a)) => normalize_namespace_str(a).map_or_else(denied, |ns| Self { namespace: Some(ns) }),
      (Some(a), Some(b)) => match (normalize_namespace_str(a), normalize_namespace_str(b)) {
        (Some(na), Some(nb)) if Path::new(&nb).starts_with(Path::new(&na)) => Self { namespace: Some(nb) },
        (Some(na), Some(nb)) if Path::new(&na).starts_with(Path::new(&nb)) => Self { namespace: Some(na) },
        _ => denied(),
      },
    }
  }
}
fn normalize_namespace_str(raw: &str) -> Option<String> {
  let ns = raw.trim();
  (!ns.is_empty() && !ns.starts_with(['/', '\\']) && !ns.contains(['\0', '\\']) && !Path::new(ns).is_absolute() && !ns.split('/').any(|seg| seg == "..")).then_some(())?;
  let norm = normalize_path(Path::new(ns));
  norm.to_str().filter(|s| !s.is_empty()).map(str::to_owned)
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
  pub path: String,
  pub props: HashMap<String, TemplateValue>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
  pub digest: Blake3Hash,
  pub html: String,
  #[serde(default)]
  pub nonce: Option<String>,
  #[serde(default)]
  pub link_headers: Vec<String>,
}
#[cfg(not(target_arch = "wasm32"))]
struct PermitPool(Arc<tokio::sync::Semaphore>);
#[cfg(target_arch = "wasm32")]
struct PermitPool;
impl PermitPool {
  fn new(max: usize) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self(Arc::new(tokio::sync::Semaphore::new(max)))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = max;
      Self
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn try_acquire(&self) -> Result<tokio::sync::SemaphorePermit<'_>, TemplateError> {
    self.0.try_acquire().map_err(|_| TemplateError::Overloaded)
  }
  #[cfg(target_arch = "wasm32")]
  fn try_acquire(&self) -> Result<(), TemplateError> {
    Ok(())
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn try_acquire_owned(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    Arc::clone(&self.0).try_acquire_owned().map_err(|_| TemplateError::Overloaded)
  }
}
pub struct TemplateService {
  resolved: Arc<ResolvedCache>,
  render_permits: PermitPool,
  cfg: TemplateConfig,
  hosts: ArcSwap<HostRegistry>,
  scoped_hosts: ArcSwap<HashMap<String, Arc<HostRegistry>>>,
  cache: Arc<RwLock<TemplateCache>>,
  compiler: TemplateCompiler,
  has_async_slots: AtomicBool,
  async_slots: ArcSwap<HashMap<String, AsyncSlotProducer>>,
  render_head: ArcSwapOption<Scoped<RenderHead>>,
  slot_resolver: ArcSwapOption<TemplateSlotResolverService>,
}
impl Default for TemplateService {
  fn default() -> Self {
    Self::new()
  }
}
impl TemplateService {
  pub fn new() -> Self {
    Self::with_config(TemplateConfig::default())
  }
  pub fn with_config(mut cfg: TemplateConfig) -> Self {
    cfg.max_concurrent_renders = cfg.max_concurrent_renders.max(1);
    let compiler = TemplateCompiler { limits: cfg.limits, max_source_bytes: cfg.max_source_bytes };
    let (cache, resolved) = TemplateCache::configured(cfg.max_artifacts, cfg.max_scoped_per_shard, compiler);
    let (hosts, scoped_hosts, async_slots, has_async_slots) =
      (ArcSwap::from_pointee(HostRegistry::new()), ArcSwap::from_pointee(HashMap::new()), ArcSwap::from_pointee(HashMap::new()), AtomicBool::new(false));
    let (cache, render_head, slot_resolver) = (Arc::new(RwLock::new(cache)), ArcSwapOption::empty(), ArcSwapOption::empty());
    let render_permits = PermitPool::new(cfg.max_concurrent_renders);
    Self { cache, resolved, hosts, scoped_hosts, async_slots, has_async_slots, render_head, slot_resolver, compiler, cfg, render_permits }
  }
  pub fn bind_context(&self, ctx: &CordisContext) {
    ctx.get_named::<RenderHead>("std:ssr").inspect(|h| self.render_head.store(Some(Arc::new(h.clone()))));
    ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER).inspect(|r| self.slot_resolver.store(Some(Arc::new((**r).clone()))));
  }
  pub fn set_slot_resolver(&self, resolver: Option<TemplateSlotResolverService>) {
    self.slot_resolver.store(resolver.map(Arc::new));
  }
  pub fn has_async_slots(&self) -> bool {
    self.has_async_slots.load(AtomicOrdering::Acquire)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn resolve_render_head(&self, ctx: Option<&CordisContext>) -> Option<Scoped<RenderHead>> {
    ctx.and_then(|c| c.get_named::<RenderHead>("std:ssr")).or_else(|| self.render_head.load().as_deref().cloned())
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn resolve_slot_resolver(&self, ctx: Option<&CordisContext>) -> Option<TemplateSlotResolverService> {
    ctx.and_then(|c| c.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER)).map(|s| (*s).clone()).or_else(|| self.slot_resolver.load().as_deref().cloned())
  }
  pub fn auto_detect_bots(&self) -> bool {
    self.cfg.auto_detect_bots
  }
  pub fn max_source_bytes(&self) -> usize {
    self.compiler.max_source_bytes
  }
  pub fn max_concurrent_renders(&self) -> usize {
    self.cfg.max_concurrent_renders
  }
  pub fn render_permit_timeout(&self) -> Duration {
    self.cfg.render_permit_timeout
  }
  pub fn render_timeout(&self) -> Option<Duration> {
    self.cfg.render_options.render_timeout
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn try_acquire_render_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    self.render_permits.try_acquire_owned()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn acquire_render_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    if let Ok(permit) = self.try_acquire_render_permit() {
      return Ok(permit);
    }
    if self.cfg.render_permit_timeout.is_zero() {
      return Err(TemplateError::Overloaded);
    }
    tokio::time::timeout(self.cfg.render_permit_timeout, Arc::clone(&self.render_permits.0).acquire_owned()).await.ok().and_then(Result::ok).ok_or(TemplateError::Overloaded)
  }
  pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
    Arc::clone(&self.cache)
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    lock::read(&self.cache).get_by_path(p)
  }
  pub fn register_template(&self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    TemplateCache::update_locked(&self.cache, &self.compiler, path.as_ref(), source)
  }
  fn rcu_update<V: Clone>(map: &ArcSwap<HashMap<String, V>>, f: impl Fn(&mut HashMap<String, V>) -> bool) -> bool {
    let changed = AtomicBool::new(false);
    map.rcu(|cur| {
      let mut next = (**cur).clone();
      changed.store(f(&mut next), AtomicOrdering::Relaxed);
      next
    });
    changed.load(AtomicOrdering::Relaxed)
  }
  fn rcu_insert<V: Clone>(map: &ArcSwap<HashMap<String, V>>, name: &str, val: &V) {
    Self::rcu_update(map, |next| {
      next.insert(name.to_owned(), val.clone());
      true
    });
  }
  pub fn register_host_fn<F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    Self::rcu_insert(&self.hosts, &name.into(), &HostEntry::Slice(Arc::new(f)));
  }
  pub fn register_host_fn_ref<F: Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    Self::rcu_insert(&self.hosts, &name.into(), &HostEntry::Ref(Arc::new(f)));
  }
  pub fn has_host_fn(&self, name: &str) -> bool {
    self.hosts.load().contains_key(name)
  }
  fn postcard_host_entry<F: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>(max_payload_bytes: usize, f: F) -> HostEntry {
    HostEntry::Postcard { func: Arc::new(f), max_payload_bytes: max_payload_bytes.clamp(1, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES) }
  }
  pub fn try_register_postcard_host_fn<F: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>(&self, name: impl Into<String>, max_payload_bytes: usize, f: F) -> Result<(), String> {
    let (name, entry) = (name.into(), Self::postcard_host_entry(max_payload_bytes, f));
    Self::rcu_update(&self.hosts, |next| !next.contains_key(&name) && (next.insert(name.clone(), entry.clone()), true).1)
      .then_some(())
      .ok_or_else(|| format!("template helper `{name}` is already registered"))
  }
  pub fn unregister_host_fn(&self, name: &str) -> bool {
    Self::rcu_update(&self.hosts, |next| next.remove(name).is_some())
  }
  pub fn normalize_namespace(raw: &str) -> Option<String> {
    normalize_namespace_str(raw)
  }
  pub fn has_scoped_host_fn(&self, namespace: &str, name: &str) -> bool {
    let Some(ns) = normalize_namespace_str(namespace) else { return false };
    self.scoped_hosts.load().get(&ns).is_some_and(|reg| reg.contains_key(name))
  }
  pub fn try_register_scoped_postcard_host_fn<F: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>(
    &self, namespace: &str, name: impl Into<String>, max_payload_bytes: usize, f: F,
  ) -> Result<(), String> {
    let ns = normalize_namespace_str(namespace).ok_or_else(|| format!("invalid template namespace `{namespace}`"))?;
    let (name, entry) = (name.into(), Self::postcard_host_entry(max_payload_bytes, f));
    Self::rcu_update(&self.scoped_hosts, |next| {
      if next.get(&ns).is_some_and(|reg| reg.contains_key(&name)) {
        return false;
      }
      let mut reg = next.get(&ns).map_or_else(HostRegistry::new, |cur| (**cur).clone());
      reg.insert(name.clone(), entry.clone());
      next.insert(ns.clone(), Arc::new(reg));
      true
    })
    .then_some(())
    .ok_or_else(|| format!("template helper `{name}` is already registered in namespace `{ns}`"))
  }
  pub fn unregister_scoped_host_fn(&self, namespace: &str, name: &str) -> bool {
    let Some(ns) = normalize_namespace_str(namespace) else { return false };
    Self::rcu_update(&self.scoped_hosts, |next| {
      let Some(cur) = next.get(&ns).filter(|reg| reg.contains_key(name)) else { return false };
      let mut reg = (**cur).clone();
      reg.remove(name);
      if reg.is_empty() {
        next.remove(&ns);
      } else {
        next.insert(ns.clone(), Arc::new(reg));
      }
      true
    })
  }
  fn load_scoped_hosts(&self, namespace: Option<&Path>) -> Option<Arc<HostRegistry>> {
    let ns = namespace.and_then(Path::to_str)?;
    self.scoped_hosts.load().get(ns).cloned()
  }
  pub fn register_async_slot<F, Fut>(&self, name: impl Into<String>, producer: F)
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    let producer: AsyncSlotProducer = Arc::new(move || Box::pin(producer()));
    Self::rcu_insert(&self.async_slots, &name.into(), &producer);
    self.has_async_slots.store(true, AtomicOrdering::Release);
  }
  fn request_opts(&self) -> Result<RenderOptions, TemplateError> {
    self.cfg.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))
  }
  fn request_opts_with_nonce(&self, nonce: Option<String>) -> RenderOptions {
    RenderOptions { response: ResponseMeta::new(), nonce, ..self.cfg.render_options.clone() }
  }
  #[inline]
  fn eval_entry_with_limits(
    &self, (entry, namespace): (&ResolvedEntry, Option<&Path>), props: &HashMap<String, TemplateValue>, limits: VmLimits, cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions, nonce: Option<&str>,
  ) -> Result<(String, TemplateChunkFlags), TemplateError> {
    let hosts_guard = entry.has_host_call.then(|| self.hosts.load());
    let scoped_hosts_arc = entry.has_host_call.then(|| self.load_scoped_hosts(namespace)).flatten();
    let hosts = hosts_guard.as_deref().map_or(&*EMPTY_HOSTS, |g| g);
    eval_entry_to_chunk(entry, (hosts, scoped_hosts_arc.as_deref()), props, limits, cancel, opts, nonce)
  }
  #[inline]
  fn render_buffered(
    &self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>, acquire_permit: bool,
  ) -> Result<TemplateResponse, TemplateError> {
    check_render_ready(cancel, None)?;
    let _permit = acquire_permit.then(|| self.render_permits.try_acquire()).transpose()?;
    TemplateCache::with_resolved_entry(&self.cache, &self.resolved, path, namespace, |entry| {
      if can_bypass_ssr(&self.cfg.render_options, true) {
        let nonce = self.cfg.render_options.try_resolve_nonce().map_err(|e| TemplateError::Render(e.to_string()))?;
        let (html, flags) = self.eval_entry_with_limits((entry, namespace), props, self.cfg.limits, cancel, &self.cfg.render_options, nonce.as_deref())?;
        if can_bypass_ssr_for_chunk(&self.cfg.render_options, true, flags) {
          return Ok(TemplateResponse { digest: entry.tpl.hash, html, nonce, link_headers: Vec::new() });
        }
        let opts = self.request_opts_with_nonce(nonce);
        let html = render_raw_via_ssr_sync(html, flags, &opts)?;
        let link_headers = opts.response.header_values("link");
        return Ok(TemplateResponse { digest: entry.tpl.hash, html, nonce: opts.nonce, link_headers });
      }
      let opts = self.request_opts()?;
      let nonce = opts.validate_nonce().map_err(|e| notify_render_err(&opts, &e))?;
      let (html, flags) = self.eval_entry_with_limits((entry, namespace), props, self.cfg.limits, cancel, &opts, nonce)?;
      let html = render_raw_via_ssr_sync(html, flags, &opts)?;
      let link_headers = opts.response.header_values("link");
      Ok(TemplateResponse { digest: entry.tpl.hash, html, nonce: opts.nonce, link_headers })
    })
  }
  pub fn render_context(&self) -> Result<RenderContext, TemplateError> {
    Ok(self.build_render_context(&TemplateCache::resolve_all_components_cached(&self.cache, &self.resolved), self.hosts.load_full(), None, None, self.request_opts()?))
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> Result<RenderContext, TemplateError> {
    let path = path.as_ref();
    if let Ok(entry) = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path, None) {
      return Ok(self.build_render_context(&entry.graph, self.hosts.load_full(), None, entry.exec_hints().0.cloned(), self.request_opts()?));
    }
    Ok(RenderContext::from_resolved(
      Arc::new(ComponentLibrary::new()),
      self.hosts.load_full(),
      None,
      self.cfg.limits,
      self.request_opts()?,
      Some(Arc::new(ScopedComponents::from(Arc::<Path>::from(normalize_path(path))))),
      None,
    ))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, None, true)
  }
  pub fn render_with_cancel(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, cancel.into().as_ref(), true)
  }
  fn call_scoped(scope: &Scoped<Self>, input: &TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>, acquire_permit: bool) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.into().as_ref(), acquire_permit)
  }
  pub fn call_with_cancel(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    Self::call_scoped(scope, &input, cancel, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn call_with_permit_and_cancel(
    scope: &Scoped<Self>, input: TemplateRequest, _permit: tokio::sync::OwnedSemaphorePermit, cancel: impl Into<Option<Arc<AtomicBool>>>,
  ) -> Result<TemplateResponse, TemplateError> {
    Self::call_scoped(scope, &input, cancel, false)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn resolve_async_hooks(&self, ctx: Option<&CordisContext>) -> AsyncHooks {
    let (head, slot_resolver) = (self.resolve_render_head(ctx), self.resolve_slot_resolver(ctx));
    let slots_active = self.has_async_slots() || slot_resolver.as_ref().is_some_and(TemplateSlotResolverService::has_providers);
    let head_active = head.as_deref().is_some_and(RenderHead::has_active_hooks);
    AsyncHooks { head, slot_resolver, slots_active, head_active }
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn resolve_mounted_hooks(&self, cached_head: Option<&Scoped<RenderHead>>, cached_resolver: Option<&TemplateSlotResolverService>) -> AsyncHooks {
    let head = cached_head.cloned().or_else(|| self.render_head.load().as_deref().cloned());
    let slot_resolver = cached_resolver.cloned().or_else(|| self.slot_resolver.load().as_deref().cloned());
    let slots_active = self.has_async_slots() || slot_resolver.as_ref().is_some_and(TemplateSlotResolverService::has_providers);
    let head_active = head.as_deref().is_some_and(RenderHead::has_active_hooks);
    AsyncHooks { head, slot_resolver, slots_active, head_active }
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn spawn_resolve_and_eval_with_scope<T: Send + 'static, G>(
    svc: Scoped<Self>, resolved: Arc<(PathBuf, Option<PathBuf>)>, render_opts: RenderOptions, slot_resolver: Option<TemplateSlotResolverService>, cancel: Option<Arc<AtomicBool>>,
    enter_blocking: impl FnOnce() -> G + Send + 'static, render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
  ) -> Result<(T, RenderContext), TemplateError> {
    tokio::task::spawn_blocking(move || {
      let _scope = enter_blocking();
      let (tpl, mut rc) = svc.resolve_with_context(&resolved.0, resolved.1.as_deref(), render_opts)?;
      rc.set_slot_resolver(slot_resolver);
      rc.set_cancel_flag(cancel);
      Ok((render(&tpl, &rc)?, rc))
    })
    .await
    .map_err(|_| TemplateError::Render("template render task failed".into()))?
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn drive_async_buffered<G>(
    scope: &Scoped<Self>, target: BufferedTarget<'_>, hooks: AsyncHooks, dl: RenderDeadline<'_>, enter_blocking: impl FnOnce() -> G + Send + 'static,
  ) -> Result<(Blake3Hash, String, RenderOptions), TemplateError> {
    use self::render::{eval_ctx_segments, finish_html_with_head, resolve_async_segments_body};
    let BufferedTarget { resolved, head_path, props, opts } = target;
    let AsyncHooks { head, slot_resolver, slots_active, head_active } = hooks;
    let RenderDeadline { deadline, cancel, abort, enforce_ssr_deadline } = dl;
    let rem = || deadline.map(|d| d.saturating_duration_since(tokio::time::Instant::now()));
    let page_title = extract_page_title(&props, head_active);
    let active_resolver = slots_active.then_some(slot_resolver).flatten();
    async fn run_ssr<T>(
      enforce: bool, deadline: Option<tokio::time::Instant>, error_mode: cordis_ssr::ErrorMode, cancel: Option<&Arc<AtomicBool>>, abort: Option<&cordis_ssr::AbortController>,
      fut: impl Future<Output = Result<T, TemplateError>>,
    ) -> Result<T, TemplateError> {
      if enforce
        && error_mode != cordis_ssr::ErrorMode::Fallback
        && let Some(d) = deadline
      {
        tokio::time::timeout_at(d, fut).await.map_err(|_| timeout_err(cancel, abort))?
      } else {
        fut.await
      }
    }
    fn timeout_err(cancel: Option<&Arc<AtomicBool>>, abort: Option<&cordis_ssr::AbortController>) -> TemplateError {
      if let Some(c) = cancel {
        c.store(true, AtomicOrdering::Release);
      }
      if let Some(a) = abort {
        a.abort();
        TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())
      } else {
        TemplateError::Render("template render timed out".into())
      }
    }
    let (render_opts, head_opts) = if head_active { (opts.clone(), Some(opts)) } else { (opts, None) };
    let render_fut = {
      let (svc, cancel_cl) = (scope.clone(), cancel.clone());
      let cancel_ref = cancel.as_ref();
      async move {
        let eval_fut = Self::spawn_resolve_and_eval_with_scope(svc, resolved, render_opts, active_resolver, cancel_cl, enter_blocking, move |tpl, rc| {
          Ok((tpl.hash, eval_ctx_segments(tpl, &props, rc, slots_active)?))
        });
        let ((digest, seg_buf), mut rc) = match deadline {
          Some(d) => tokio::time::timeout_at(d, eval_fut).await.map_err(|_| timeout_err(cancel_ref, abort))??,
          None => eval_fut.await?,
        };
        rc.options.render_timeout = rem();
        let (body_html, body_flags, ssr_done) = run_ssr(enforce_ssr_deadline, deadline, rc.options.error_mode, cancel_ref, abort, resolve_async_segments_body(seg_buf, &rc)).await?;
        Ok::<_, TemplateError>((digest, body_html, body_flags, ssr_done, rc.options))
      }
    };
    let ((digest, body_html, body_flags, ssr_done, mut final_opts), nodes) = match head_opts {
      Some(ref h_opts) => {
        let head_fut = run_ssr(enforce_ssr_deadline, deadline, h_opts.error_mode, cancel.as_ref(), abort, collect_head_nodes(head_path, head.as_ref(), page_title, h_opts, cancel.as_ref()));
        futures_util::future::try_join(render_fut, head_fut).await?
      }
      None => (render_fut.await?, Vec::new()),
    };
    final_opts.render_timeout = rem();
    let html =
      run_ssr(enforce_ssr_deadline, deadline, final_opts.error_mode, cancel.as_ref(), abort, finish_html_with_head(body_html, body_flags, ssr_done, nodes, &final_opts, cancel.as_ref())).await?;
    Ok((digest, html, final_opts))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn render_scoped_with_permit_and_cancel_with_scope<G>(
    scope: &Scoped<Self>, ctx: Option<&CordisContext>, input: TemplateRequest, permit: tokio::sync::OwnedSemaphorePermit, cancel: Arc<AtomicBool>, enter_blocking: impl FnOnce() -> G + Send + 'static,
  ) -> Result<TemplateResponse, TemplateError> {
    let resolved = Arc::new(resolve_scoped_entry(scope, &input.path)?);
    let hooks = scope.resolve_async_hooks(ctx);
    if !hooks.slots_active && !hooks.head_active {
      let (svc, cancel_cl) = (scope.clone(), Arc::clone(&cancel));
      return tokio::task::spawn_blocking(move || {
        let _scope = enter_blocking();
        Self::call_with_permit_and_cancel(&svc, input, permit, cancel_cl)
      })
      .await
      .map_err(|_| TemplateError::Render("template render task failed".into()))?;
    }
    let opts = scope.request_opts()?;
    let deadline = opts.render_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d));
    let (digest, html, final_opts) = Self::drive_async_buffered(
      scope,
      BufferedTarget { resolved, head_path: &input.path, props: input.props, opts },
      hooks,
      RenderDeadline { deadline, cancel: Some(cancel), abort: None, enforce_ssr_deadline: false },
      enter_blocking,
    )
    .await?;
    drop(permit);
    let link_headers = final_opts.response.header_values("link");
    Ok(TemplateResponse { digest, html, nonce: final_opts.nonce, link_headers })
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    #[cfg(not(target_arch = "wasm32"))]
    let permit = self.try_acquire_render_permit()?;
    let entry = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path.as_ref(), None)?;
    let stream = render_stream(&entry.tpl, props, &self.entry_render_context(&entry, None, self.request_opts()?))?;
    #[cfg(not(target_arch = "wasm32"))]
    let stream = stream.with_permit(permit);
    Ok(stream)
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn try_render_inline(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>) -> Result<Option<InlineRender>, TemplateError> {
    let Some(entry) = self.resolved.get_in_shard(norm_path, shard_idx, namespace).filter(|e| e.exec_hints().1) else {
      return Ok(None);
    };
    let inline_limits = VmLimits { max_fuel: self.cfg.limits.max_fuel.min(1024), max_allocations: self.cfg.limits.max_allocations.min(32 * 1024), ..self.cfg.limits };
    let is_inline_limit = |e: &TemplateError| match e {
      TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit }, .. } => *limit < self.cfg.limits.max_fuel,
      TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit }, .. } => *limit < self.cfg.limits.max_allocations,
      _ => false,
    };
    if can_bypass_ssr(&self.cfg.render_options, true) {
      let nonce = self.cfg.render_options.try_resolve_nonce().map_err(|e| TemplateError::Render(e.to_string()))?;
      let (html, flags) = match self.eval_entry_with_limits((&entry, namespace), props, inline_limits, None, &self.cfg.render_options, nonce.as_deref()) {
        Ok(res) => res,
        Err(e) if is_inline_limit(&e) => return Ok(None),
        Err(e) => return Err(e),
      };
      if can_bypass_ssr_for_chunk(&self.cfg.render_options, true, flags) {
        return Ok(Some((html, nonce, Vec::new())));
      }
      let opts = self.request_opts_with_nonce(nonce);
      let html = render_raw_via_ssr_sync(html, flags, &opts)?;
      let link_headers = opts.response.header_values("link");
      return Ok(Some((html, opts.nonce, link_headers)));
    }
    check_render_ready(None, Some(&self.cfg.render_options))?;
    let opts = self.request_opts()?;
    let nonce = opts.validate_nonce().map_err(|e| notify_render_err(&opts, &e))?;
    let (html, flags) = match self.eval_entry_with_limits((&entry, namespace), props, inline_limits, None, &opts, nonce) {
      Ok(res) => res,
      Err(e) if is_inline_limit(&e) => return Ok(None),
      Err(e) => return Err(e),
    };
    let html = render_raw_via_ssr_sync(html, flags, &opts)?;
    let link_headers = opts.response.header_values("link");
    Ok(Some((html, opts.nonce, link_headers)))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn resolve_with_context(&self, path: &Path, namespace: Option<&Path>, opts: RenderOptions) -> Result<(Arc<CompiledTemplate>, RenderContext), TemplateError> {
    let entry = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path, namespace)?;
    Ok((Arc::clone(&entry.tpl), self.entry_render_context(&entry, namespace, opts)))
  }
  fn entry_render_context(&self, entry: &ResolvedEntry, namespace: Option<&Path>, opts: RenderOptions) -> RenderContext {
    let hosts = if entry.has_host_call { self.hosts.load_full() } else { Arc::clone(&EMPTY_HOSTS) };
    let scoped_hosts = if entry.has_host_call { self.load_scoped_hosts(namespace) } else { None };
    self.build_render_context(&entry.graph, hosts, scoped_hosts, entry.exec_hints().0.cloned(), opts)
  }
  fn build_render_context(
    &self, graph: &ResolvedGraph, hosts: Arc<HostRegistry>, scoped_hosts: Option<Arc<HostRegistry>>, plan: Option<Arc<crate::cache::ResolvedPlan>>, opts: RenderOptions,
  ) -> RenderContext {
    let mut rc = RenderContext::from_resolved(Arc::from(graph), hosts, scoped_hosts, self.cfg.limits, opts, Some(Arc::clone(&graph.scoped)), plan);
    self.has_async_slots.load(AtomicOrdering::Acquire).then(|| rc.async_slots = (**self.async_slots.load()).clone());
    if let Some(r) = self.slot_resolver.load().as_deref().filter(|r| r.has_providers()) {
      rc.set_slot_resolver(Some(r.clone()));
    }
    rc
  }
}
impl Service for TemplateService {
  const NAME: &'static str = TEMPLATE_SERVICE_NAME;
  type Metadata = TemplateInterceptMeta;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(TemplateInterceptMeta::default(), |acc, layer| acc.intersect(layer))
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
type InlineRender = (String, Option<String>, Vec<String>);
#[cfg(not(target_arch = "wasm32"))]
struct AsyncHooks {
  head: Option<Scoped<RenderHead>>,
  slot_resolver: Option<TemplateSlotResolverService>,
  slots_active: bool,
  head_active: bool,
}
#[cfg(not(target_arch = "wasm32"))]
struct BufferedTarget<'a> {
  resolved: Arc<(PathBuf, Option<PathBuf>)>,
  head_path: &'a str,
  props: HashMap<String, TemplateValue>,
  opts: RenderOptions,
}
#[cfg(not(target_arch = "wasm32"))]
struct RenderDeadline<'a> {
  deadline: Option<tokio::time::Instant>,
  cancel: Option<Arc<AtomicBool>>,
  abort: Option<&'a cordis_ssr::AbortController>,
  enforce_ssr_deadline: bool,
}
#[cfg(not(target_arch = "wasm32"))]
fn extract_page_title(props: &HashMap<String, TemplateValue>, head_active: bool) -> Option<String> {
  head_active.then(|| props.get("title").and_then(|v| if let TemplateValue::String(s) = v { Some(s.clone()) } else { None }).unwrap_or_default())
}
#[cfg(not(target_arch = "wasm32"))]
async fn collect_head_nodes(
  path: &str, head: Option<&Scoped<RenderHead>>, page_title: Option<String>, opts: &RenderOptions, cancel: Option<&Arc<AtomicBool>>,
) -> Result<Vec<cordis_ssr::Html>, TemplateError> {
  check_render_ready(cancel, None)?;
  let Some((h_svc, title)) = head.zip(page_title) else { return Ok(Vec::new()) };
  let page = cordis_ssr::PageInfo::new(path.to_owned(), title).with_response_meta(opts.response.clone());
  render::await_cancellable(h_svc.collect_async_with_options(&page, opts), cancel, None).await
}
fn resolve_scoped_entry(scope: &Scoped<TemplateService>, raw_path: &str) -> Result<(PathBuf, Option<PathBuf>), TemplateError> {
  let Some(ref ns) = scope.resolve_intercept().namespace else { return Ok((normalize_path(Path::new(raw_path)), None)) };
  let ns_path = PathBuf::from(normalize_namespace_str(ns).ok_or_else(|| TemplateError::Cache(format!("invalid template namespace `{ns}`")))?);
  resolve_scoped_path(raw_path, ns, ns_path)
}
impl CallableService for TemplateService {
  type Input = TemplateRequest;
  type Output = Result<TemplateResponse, TemplateError>;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    Self::call_with_cancel(scope, input, None)
  }
}
pub fn template_component() -> Component {
  template_component_with_config(TemplateConfig::default())
}
pub fn template_component_with_config(config: TemplateConfig) -> Component {
  Component::new(move |ctx: CordisContext| -> Result<EffectOutput, CoreError> {
    let svc = Arc::new(TemplateService::with_config(config.clone()));
    svc.bind_context(&ctx);
    Ok(EffectOutput::children(vec![ctx.provide(svc)?]))
  })
  .with_name(TEMPLATE_SERVICE_NAME)
  .with_provide([TEMPLATE_SERVICE_NAME])
}
