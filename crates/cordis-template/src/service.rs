use std::{
  collections::HashMap,
  path::{Component as PathComp, Path, PathBuf},
  sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
  time::Duration,
};

use arc_swap::{ArcSwap, ArcSwapOption};
use cordis_core::{CallableService, Component, Context as CordisContext, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{ErrorMode, NoncePolicy, RenderHead, RenderOptions, StreamingMode, TemplateValue};
use serde::{Deserialize, Serialize};

use crate::{
  cache::{
    CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_SCOPED_PER_SHARD, ResolvedCache, ResolvedEntry, ResolvedGraph, ScopedComponents, TemplateCache, check_confined_rel, normalize_path,
    normalize_path_cow,
  },
  compiler::TemplateCompiler,
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{AsyncSlotProducer, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_MAX_SOURCE_BYTES, HostEntry, HostRegistry, VmLimits},
  render::{EvalCtx, RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, TemplateSlotResolverService, TemplateStream, eval_to_string, has_bootstrap, render_raw_via_ssr_sync, render_stream},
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
    let (max_scoped_per_shard, max_concurrent_renders, render_permit_timeout, auto_detect_bots) = (DEFAULT_MAX_SCOPED_PER_SHARD, DEFAULT_MAX_CONCURRENT_RENDERS, DEFAULT_RENDER_PERMIT_TIMEOUT, true);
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

const NONCE_POLICIES: &[(&str, NoncePolicy)] =
  &[("per_request", NoncePolicy::PerRequest), ("per-request", NoncePolicy::PerRequest), ("perrequest", NoncePolicy::PerRequest), ("disabled", NoncePolicy::Disabled), ("none", NoncePolicy::Disabled)];
const ERROR_MODES: &[(&str, ErrorMode)] = &[("fallback", ErrorMode::Fallback), ("strict", ErrorMode::Strict)];
const STREAMING_MODES: &[(&str, StreamingMode)] = &[
  ("out_of_order", StreamingMode::OutOfOrder),
  ("out-of-order", StreamingMode::OutOfOrder),
  ("outoforder", StreamingMode::OutOfOrder),
  ("in_order", StreamingMode::InOrder),
  ("in-order", StreamingMode::InOrder),
  ("inorder", StreamingMode::InOrder),
];

impl TryFrom<TemplateConfigRaw> for TemplateConfig {
  type Error = String;
  fn try_from(d: TemplateConfigRaw) -> Result<Self, Self::Error> {
    fn pos<T: PartialEq + From<u8>>(v: Option<T>, def: T, name: &str) -> Result<T, String> {
      v.map_or(Ok(def), |x| if x == T::from(0) { Err(format!("`{name}` must be >= 1")) } else { Ok(x) })
    }
    fn parse_enum<T: Copy>(raw: Option<String>, field: &str, expect: &str, table: &[(&str, T)], def: T) -> Result<T, String> {
      let Some(s) = raw else { return Ok(def) };
      let t = s.trim();
      table.iter().find_map(|&(k, v)| t.eq_ignore_ascii_case(k).then_some(v)).ok_or_else(|| format!("invalid `render_options.{field}` `{}` (expected {expect})", t.to_ascii_lowercase()))
    }
    let mut cfg = Self::default();
    let (l, o) = (&mut cfg.limits, &mut cfg.render_options);
    l.max_fuel = pos(d.max_fuel, l.max_fuel, "max_fuel")?;
    for (dst, raw, name) in [
      (&mut l.max_depth, d.max_depth, "max_depth"),
      (&mut l.max_loop_iterations, d.max_loop_iterations, "max_loop_iterations"),
      (&mut l.max_allocations, d.max_allocations, "max_allocations"),
      (&mut cfg.max_artifacts, d.max_artifacts, "max_artifacts"),
      (&mut cfg.max_source_bytes, d.max_source_bytes, "max_source_bytes"),
      (&mut cfg.max_scoped_per_shard, d.max_scoped_per_shard, "max_scoped_per_shard"),
      (&mut cfg.max_concurrent_renders, d.max_concurrent_renders, "max_concurrent_renders"),
    ] {
      *dst = pos(raw, *dst, name)?;
    }
    (cfg.render_permit_timeout, cfg.auto_detect_bots) = (d.render_permit_timeout_ms.map_or(cfg.render_permit_timeout, Duration::from_millis), d.auto_detect_bots.unwrap_or(cfg.auto_detect_bots));
    if let Some(ro) = d.render_options {
      let opt_ms = |raw: Option<u64>, def| raw.map_or(def, |ms| (ms > 0).then(|| Duration::from_millis(ms)));
      let opt_pos = |raw: Option<usize>, def, name| raw.map(|v| pos(Some(v), v, name)).transpose().map(|v| v.or(def));
      o.nonce_policy = parse_enum(ro.nonce_policy, "nonce_policy", "`per_request` or `disabled`", NONCE_POLICIES, o.nonce_policy)?;
      o.error_mode = parse_enum(ro.error_mode, "error_mode", "`fallback` or `strict`", ERROR_MODES, o.error_mode)?;
      o.streaming_mode = parse_enum(ro.streaming_mode, "streaming_mode", "`out_of_order` or `in_order`", STREAMING_MODES, o.streaming_mode)?;
      (o.boundary_timeout, o.render_timeout) = (opt_ms(ro.boundary_timeout_ms, o.boundary_timeout), opt_ms(ro.render_timeout_ms, o.render_timeout));
      o.max_output_bytes = opt_pos(ro.max_output_bytes, o.max_output_bytes, "render_options.max_output_bytes")?;
      o.max_suspense_boundaries = opt_pos(ro.max_suspense_boundaries, o.max_suspense_boundaries, "render_options.max_suspense_boundaries")?;
      (o.emit_link_headers, o.bootstrap_scripts, o.bootstrap_modules) =
        (ro.emit_link_headers.unwrap_or(o.emit_link_headers), ro.bootstrap_scripts.unwrap_or_default(), ro.bootstrap_modules.unwrap_or_default());
    }
    Ok(cfg)
  }
}

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let (u1, u0, sa) = (|| SchemaType::integer_range(Some(1), None), || SchemaType::integer_range(Some(0), None), || SchemaType::array(SchemaType::string()).build());
    let ro = [
      ("nonce_policy", SchemaType::one_of(NONCE_POLICIES.iter().map(|&(k, _)| k)), "CSP nonce policy for rendered responses"),
      ("error_mode", SchemaType::one_of(ERROR_MODES.iter().map(|&(k, _)| k)), "Error handling mode for template rendering"),
      ("streaming_mode", SchemaType::one_of(STREAMING_MODES.iter().map(|&(k, _)| k)), "Streaming suspense flush order"),
      ("boundary_timeout_ms", u0(), "Suspense boundary timeout in milliseconds (0 disables)"),
      ("render_timeout_ms", u0(), "Overall render timeout in milliseconds (0 disables)"),
      ("max_output_bytes", u1(), "Maximum rendered HTML output size in bytes"),
      ("max_suspense_boundaries", u1(), "Maximum suspense boundaries per render"),
      ("emit_link_headers", SchemaType::Boolean, "Emit HTTP Link preload headers for rendered assets"),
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
      ("auto_detect_bots", SchemaType::Boolean, "Automatically switch streaming routes to in-order HTML for crawler/bot User-Agents"),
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
  fn denied() -> Self {
    Self { namespace: Some(String::new()) }
  }
  pub fn intersect(&self, other: &Self) -> Self {
    match (self.namespace.as_deref(), other.namespace.as_deref()) {
      (None, None) => Self { namespace: None },
      (Some(a), None) | (None, Some(a)) => normalize_namespace_str(a).map_or_else(Self::denied, |ns| Self { namespace: Some(ns) }),
      (Some(a), Some(b)) => match (normalize_namespace_str(a), normalize_namespace_str(b)) {
        (Some(na), Some(nb)) if Path::new(&nb).starts_with(Path::new(&na)) => Self { namespace: Some(nb) },
        (Some(na), Some(nb)) if Path::new(&na).starts_with(Path::new(&nb)) => Self { namespace: Some(na) },
        _ => Self::denied(),
      },
    }
  }
}

fn normalize_namespace_str(raw: &str) -> Option<String> {
  let ns = raw.trim();
  (!ns.is_empty() && !ns.contains(['\0', '\\']) && !ns.starts_with('/') && !Path::new(ns).is_absolute() && !ns.split('/').any(|seg| seg == "..")).then_some(())?;
  let segs = Path::new(ns).components().try_fold(Vec::new(), |mut acc, c| match c {
    PathComp::CurDir => Some(acc),
    PathComp::Normal(s) => s.to_str().map(|s| (acc.push(s), acc).1),
    _ => None,
  })?;
  (!segs.is_empty()).then(|| segs.join("/"))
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
type PermitPool = Arc<tokio::sync::Semaphore>;
#[cfg(target_arch = "wasm32")]
type PermitPool = ();

pub struct TemplateService {
  resolved: Arc<ResolvedCache>,
  render_permits: PermitPool,
  cfg: TemplateConfig,
  hosts: ArcSwap<HostRegistry>,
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
    let (compiler, mut cache) = (TemplateCompiler { limits: cfg.limits, max_source_bytes: cfg.max_source_bytes }, TemplateCache::new());
    cache.set_max_artifacts(cfg.max_artifacts);
    cache.set_max_scoped(cfg.max_scoped_per_shard);
    cache.set_compiler(compiler);
    let (resolved, hosts, async_slots, has_async_slots) = (cache.resolved_cache(), ArcSwap::from_pointee(HostRegistry::new()), ArcSwap::from_pointee(HashMap::new()), AtomicBool::new(false));
    let (cache, render_head, slot_resolver) = (Arc::new(RwLock::new(cache)), ArcSwapOption::empty(), ArcSwapOption::empty());
    #[cfg(not(target_arch = "wasm32"))]
    let render_permits = Arc::new(tokio::sync::Semaphore::new(cfg.max_concurrent_renders));
    #[cfg(target_arch = "wasm32")]
    let render_permits = ();
    Self { cache, resolved, hosts, async_slots, has_async_slots, render_head, slot_resolver, compiler, cfg, render_permits }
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
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn bound_render_head(&self) -> Option<Scoped<RenderHead>> {
    self.render_head.load_full().map(|h| (*h).clone())
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn bound_slot_resolver(&self) -> Option<TemplateSlotResolverService> {
    self.slot_resolver.load_full().map(|r| (*r).clone())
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
    Arc::clone(&self.render_permits).try_acquire_owned().map_err(|_| TemplateError::Overloaded)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn acquire_render_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    if self.cfg.render_permit_timeout.is_zero() {
      self.try_acquire_render_permit()
    } else {
      tokio::time::timeout(self.cfg.render_permit_timeout, Arc::clone(&self.render_permits).acquire_owned()).await.ok().and_then(Result::ok).ok_or(TemplateError::Overloaded)
    }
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
  fn rcu_insert<V: Clone>(map: &ArcSwap<HashMap<String, V>>, name: String, val: V) {
    map.rcu(|cur| {
      let mut next = (**cur).clone();
      next.insert(name.clone(), val.clone());
      next
    });
  }
  pub fn register_host_fn<F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    Self::rcu_insert(&self.hosts, name.into(), HostEntry::Slice(Arc::new(f)));
  }
  pub fn register_host_fn_ref<F: Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    Self::rcu_insert(&self.hosts, name.into(), HostEntry::Ref(Arc::new(f)));
  }
  pub fn register_async_slot<F, Fut>(&self, name: impl Into<String>, producer: F)
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    Self::rcu_insert(&self.async_slots, name.into(), Arc::new(move || Box::pin(producer())));
    self.has_async_slots.store(true, AtomicOrdering::Release);
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub fn is_cached_inline_safe(&self, path: impl AsRef<Path>) -> Option<bool> {
    self.resolved.get(&normalize_path_cow(path.as_ref()), None).map(|entry| entry.is_inline_safe())
  }
  fn request_opts(&self) -> Result<RenderOptions, TemplateError> {
    self.cfg.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))
  }
  #[inline]
  fn eval_entry_with_limits(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>, limits: VmLimits, cancel: Option<&Arc<AtomicBool>>) -> Result<String, TemplateError> {
    let hosts_guard = entry.has_host_call.then(|| self.hosts.load());
    let (components, hosts, max_component_depth, max_output_bytes) =
      (&*entry.graph.components, hosts_guard.as_deref().map_or(&*EMPTY_HOSTS, |g| g), DEFAULT_MAX_COMPONENT_DEPTH, self.cfg.render_options.max_output_bytes);
    let (async_slots, slot_resolver, scoped_components, resolved_plan, components_overridden) = (None, None, Some(&*entry.graph.scoped), entry.plan_arc().map(Arc::as_ref), false);
    let ctx = EvalCtx { components, hosts, limits, max_component_depth, max_output_bytes, async_slots, slot_resolver, scoped_components, resolved_plan, components_overridden, cancel };
    eval_to_string(&entry.tpl, props, &ctx, &self.cfg.render_options)
  }
  #[inline]
  fn render_buffered(
    &self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>, acquire_permit: bool,
  ) -> Result<TemplateResponse, TemplateError> {
    if cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _permit = acquire_permit.then(|| self.render_permits.try_acquire().map_err(|_| TemplateError::Overloaded)).transpose()?;
    #[cfg(target_arch = "wasm32")]
    let _ = (acquire_permit, self.render_permits);
    TemplateCache::with_resolved_entry(&self.cache, &self.resolved, path, namespace, |entry| {
      let mut html = self.eval_entry_with_limits(entry, props, self.cfg.limits, cancel)?;
      let (nonce, link_headers) = if has_bootstrap(&self.cfg.render_options) {
        let opts = self.request_opts()?;
        html = render_raw_via_ssr_sync(html, &opts)?;
        (opts.nonce, opts.response.headers().into_iter().filter_map(|(k, v)| k.eq_ignore_ascii_case("link").then_some(v)).collect())
      } else {
        (None, Vec::new())
      };
      Ok(TemplateResponse { digest: entry.tpl.hash, html, nonce, link_headers })
    })
  }
  pub fn render_context(&self) -> Result<RenderContext, TemplateError> {
    self.finish_render_context(&TemplateCache::resolve_all_components_cached(&self.cache, &self.resolved), self.hosts.load_full(), None)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> Result<RenderContext, TemplateError> {
    let norm = normalize_path_cow(path.as_ref());
    if let Ok(entry) = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, &norm, None) {
      return self.finish_render_context(&entry.graph, self.hosts.load_full(), entry.plan_arc().cloned());
    }
    let scoped = Some(Arc::new(ScopedComponents::with_root(Some(Arc::from(norm.into_owned())), None)));
    Ok(RenderContext::from_resolved(Arc::new(ComponentLibrary::new()), self.hosts.load_full(), self.cfg.limits, self.request_opts()?, scoped, None))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, None, true)
  }
  pub fn render_with_cancel(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, cancel.into().as_ref(), true)
  }
  fn call_scoped(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>, acquire_permit: bool) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.into().as_ref(), acquire_permit)
  }
  pub fn call_with_cancel(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    Self::call_scoped(scope, input, cancel, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn call_with_permit_and_cancel(
    scope: &Scoped<Self>, input: TemplateRequest, _permit: tokio::sync::OwnedSemaphorePermit, cancel: impl Into<Option<Arc<AtomicBool>>>,
  ) -> Result<TemplateResponse, TemplateError> {
    Self::call_scoped(scope, input, cancel, false)
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    #[cfg(not(target_arch = "wasm32"))]
    let permit = self.try_acquire_render_permit()?;
    let entry = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path.as_ref(), None)?;
    let rc = self.entry_render_context(&entry)?;
    let stream = render_stream(&entry.tpl, props, &rc)?;
    #[cfg(not(target_arch = "wasm32"))]
    let stream = stream.with_permit(permit);
    Ok(stream)
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn try_render_inline(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>) -> Result<Option<(String, RenderOptions)>, TemplateError> {
    if has_bootstrap(&self.cfg.render_options) {
      return Ok(None);
    }
    let Some(entry) = self.resolved.get(&normalize_path_cow(path), namespace).filter(|e| e.is_inline_safe()) else { return Ok(None) };
    let inline_limits = VmLimits { max_fuel: self.cfg.limits.max_fuel.min(1024), max_allocations: self.cfg.limits.max_allocations.min(32 * 1024), ..self.cfg.limits };
    match self.eval_entry_with_limits(&entry, props, inline_limits, None) {
      Ok(html) => Ok(Some((html, self.request_opts()?))),
      Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit }, .. }) if limit < self.cfg.limits.max_fuel => Ok(None),
      Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit }, .. }) if limit < self.cfg.limits.max_allocations => Ok(None),
      Err(e) => Err(e),
    }
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn resolve_with_context(&self, path: &Path, namespace: Option<&Path>, cancel: Arc<AtomicBool>) -> Result<(Arc<CompiledTemplate>, RenderContext), TemplateError> {
    let entry = TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path, namespace)?;
    Ok((Arc::clone(&entry.tpl), self.entry_render_context(&entry)?.with_cancel_flag(cancel)))
  }
  fn entry_render_context(&self, entry: &ResolvedEntry) -> Result<RenderContext, TemplateError> {
    let hosts = if entry.has_host_call { self.hosts.load_full() } else { Arc::clone(&EMPTY_HOSTS) };
    self.finish_render_context(&entry.graph, hosts, entry.plan_arc().cloned())
  }
  fn finish_render_context(&self, graph: &ResolvedGraph, hosts: Arc<HostRegistry>, plan: Option<Arc<crate::cache::ResolvedPlan>>) -> Result<RenderContext, TemplateError> {
    let mut rc = RenderContext::from_resolved(graph.components_for_context(), hosts, self.cfg.limits, self.request_opts()?, Some(Arc::clone(&graph.scoped)), plan);
    if self.has_async_slots.load(AtomicOrdering::Acquire) {
      rc.async_slots = (**self.async_slots.load()).clone();
    }
    if let Some(resolver) = self.slot_resolver.load_full().filter(|r| r.has_providers()) {
      rc.set_slot_resolver(Some((*resolver).clone()));
    }
    Ok(rc)
  }
}

impl Service for TemplateService {
  const NAME: &'static str = TEMPLATE_SERVICE_NAME;
  type Metadata = TemplateInterceptMeta;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(TemplateInterceptMeta::default(), |acc, layer| acc.intersect(layer))
  }
}

fn resolve_scoped_path(ns: &str, raw_path: &str) -> Result<(PathBuf, PathBuf), TemplateError> {
  let ns_path = PathBuf::from(normalize_namespace_str(ns).ok_or_else(|| TemplateError::Cache(format!("invalid template namespace `{ns}`")))?);
  check_confined_rel(raw_path, &ns_path, "template path")?;
  let joined = normalize_path(&ns_path.join(raw_path));
  if Path::new(raw_path).components().any(|c| !matches!(c, PathComp::CurDir | PathComp::Normal(_))) || !joined.starts_with(&ns_path) {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
  }
  (joined != ns_path).then_some((ns_path, joined)).ok_or_else(|| TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")))
}

pub(crate) fn resolve_scoped_entry(scope: &Scoped<TemplateService>, raw_path: &str) -> Result<(PathBuf, Option<PathBuf>), TemplateError> {
  match scope.resolve_intercept().namespace {
    Some(ref ns) => resolve_scoped_path(ns, raw_path).map(|(ns_path, joined)| (joined, Some(ns_path))),
    None => Ok((normalize_path(Path::new(raw_path)), None)),
  }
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
