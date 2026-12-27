use std::collections::HashMap;
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use cordis_core::{CallableService, Component, Context as CordisContext, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{ErrorMode, NoncePolicy, RenderHead, RenderOptions, StreamingMode, TemplateValue};
use serde::{Deserialize, Serialize};

use crate::cache::{
  CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_SCOPED_PER_SHARD, ResolvedCache, ResolvedEntry, ResolvedGraph, ScopedComponents, TemplateCache, check_confined_rel, normalize_path,
  normalize_path_cow,
};
use crate::compiler::TemplateCompiler;
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{AsyncSlotProducer, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_MAX_SOURCE_BYTES, HostEntry, HostRegistry, VmLimits};
use crate::render::{EvalCtx, RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, TemplateSlotResolverService, TemplateStream, eval_to_string, has_bootstrap, render_raw_via_ssr_sync, render_stream};

pub const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const DEFAULT_MAX_CONCURRENT_RENDERS: usize = 32;
pub const DEFAULT_RENDER_PERMIT_TIMEOUT: Duration = Duration::from_millis(250);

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
    Self {
      limits: VmLimits::default(),
      render_options: RenderOptions::default(),
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      max_source_bytes: DEFAULT_MAX_SOURCE_BYTES,
      max_scoped_per_shard: DEFAULT_MAX_SCOPED_PER_SHARD,
      max_concurrent_renders: DEFAULT_MAX_CONCURRENT_RENDERS,
      render_permit_timeout: DEFAULT_RENDER_PERMIT_TIMEOUT,
      auto_detect_bots: true,
    }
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
    fn pos<T: PartialEq + From<u8>>(name: &str, val: Option<T>, default: T) -> Result<T, String> {
      val.map_or(Ok(default), |v| if v == T::from(0) { Err(format!("`{name}` must be >= 1")) } else { Ok(v) })
    }
    fn parse_enum<T: Copy>(raw: Option<String>, field: &str, expect: &str, table: &[(&str, T)], dst: &mut T) -> Result<(), String> {
      if let Some(s) = raw {
        let trimmed = s.trim();
        *dst = table.iter().find_map(|&(k, v)| trimmed.eq_ignore_ascii_case(k).then_some(v)).ok_or_else(|| {
          let low = trimmed.to_ascii_lowercase();
          format!("invalid `render_options.{field}` `{low}` (expected {expect})")
        })?;
      }
      Ok(())
    }
    let mut cfg = Self::default();
    cfg.limits = VmLimits {
      max_fuel: pos("max_fuel", d.max_fuel, cfg.limits.max_fuel)?,
      max_depth: pos("max_depth", d.max_depth, cfg.limits.max_depth)?,
      max_loop_iterations: pos("max_loop_iterations", d.max_loop_iterations, cfg.limits.max_loop_iterations)?,
      max_allocations: pos("max_allocations", d.max_allocations, cfg.limits.max_allocations)?,
    };
    cfg.max_artifacts = pos("max_artifacts", d.max_artifacts, cfg.max_artifacts)?;
    cfg.max_source_bytes = pos("max_source_bytes", d.max_source_bytes, cfg.max_source_bytes)?;
    cfg.max_scoped_per_shard = pos("max_scoped_per_shard", d.max_scoped_per_shard, cfg.max_scoped_per_shard)?;
    cfg.max_concurrent_renders = pos("max_concurrent_renders", d.max_concurrent_renders, cfg.max_concurrent_renders)?;
    cfg.render_permit_timeout = d.render_permit_timeout_ms.map_or(cfg.render_permit_timeout, Duration::from_millis);
    cfg.auto_detect_bots = d.auto_detect_bots.unwrap_or(cfg.auto_detect_bots);
    if let Some(ro) = d.render_options {
      let o = &mut cfg.render_options;
      parse_enum(
        ro.nonce_policy,
        "nonce_policy",
        "`per_request` or `disabled`",
        &[
          ("per_request", NoncePolicy::PerRequest),
          ("per-request", NoncePolicy::PerRequest),
          ("perrequest", NoncePolicy::PerRequest),
          ("disabled", NoncePolicy::Disabled),
          ("none", NoncePolicy::Disabled),
        ],
        &mut o.nonce_policy,
      )?;
      parse_enum(ro.error_mode, "error_mode", "`fallback` or `strict`", &[("fallback", ErrorMode::Fallback), ("strict", ErrorMode::Strict)], &mut o.error_mode)?;
      parse_enum(
        ro.streaming_mode,
        "streaming_mode",
        "`out_of_order` or `in_order`",
        &[
          ("out_of_order", StreamingMode::OutOfOrder),
          ("out-of-order", StreamingMode::OutOfOrder),
          ("outoforder", StreamingMode::OutOfOrder),
          ("in_order", StreamingMode::InOrder),
          ("in-order", StreamingMode::InOrder),
          ("inorder", StreamingMode::InOrder),
        ],
        &mut o.streaming_mode,
      )?;
      o.boundary_timeout = ro.boundary_timeout_ms.map_or(o.boundary_timeout, |ms| (ms > 0).then(|| Duration::from_millis(ms)));
      o.render_timeout = ro.render_timeout_ms.map_or(o.render_timeout, |ms| (ms > 0).then(|| Duration::from_millis(ms)));
      if let Some(v) = ro.max_output_bytes {
        o.max_output_bytes = Some(pos("render_options.max_output_bytes", Some(v), v)?);
      }
      if let Some(v) = ro.max_suspense_boundaries {
        o.max_suspense_boundaries = Some(pos("render_options.max_suspense_boundaries", Some(v), v)?);
      }
      o.emit_link_headers = ro.emit_link_headers.unwrap_or(o.emit_link_headers);
      if let Some(scripts) = ro.bootstrap_scripts {
        o.bootstrap_scripts = scripts;
      }
      if let Some(modules) = ro.bootstrap_modules {
        o.bootstrap_modules = modules;
      }
    }
    Ok(cfg)
  }
}

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let (u1, u0, en, sa) = (
      || SchemaType::integer_range(Some(1), None),
      || SchemaType::integer_range(Some(0), None),
      |vs: &[&str]| SchemaType::one_of(vs.iter().copied()),
      || SchemaType::array(SchemaType::string()).build(),
    );
    let ro = [
      ("nonce_policy", en(&["per_request", "per-request", "perrequest", "disabled", "none"]), "CSP nonce policy for rendered responses"),
      ("error_mode", en(&["fallback", "strict"]), "Error handling mode for template rendering"),
      ("streaming_mode", en(&["out_of_order", "out-of-order", "outoforder", "in_order", "in-order", "inorder"]), "Streaming suspense flush order"),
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
    .fold(SchemaType::object().field("render_options", ro, false).with_description("SSR rendering options"), |b, (k, d)| b.field(k, u1(), false).with_description(d))
    .field("render_permit_timeout_ms", u0(), false)
    .with_description("Maximum wait time in milliseconds for a render permit (0 fails fast)")
    .field("auto_detect_bots", SchemaType::Boolean, false)
    .with_description("Automatically switch streaming routes to in-order HTML for crawler/bot User-Agents")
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
  if ns.is_empty() || ns.contains(['\0', '\\']) || ns.starts_with('/') || Path::new(ns).is_absolute() || ns.split('/').any(|seg| seg == "..") {
    return None;
  }
  let segs = Path::new(ns)
    .components()
    .filter_map(|c| match c {
      PathComp::CurDir => None,
      PathComp::Normal(s) => Some(s.to_str()),
      _ => Some(None),
    })
    .collect::<Option<Vec<_>>>()?;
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

pub struct TemplateService {
  resolved: Arc<ResolvedCache>,
  #[cfg(not(target_arch = "wasm32"))]
  render_permits: Arc<tokio::sync::Semaphore>,
  limits: VmLimits,
  render_options: RenderOptions,
  hosts: ArcSwap<HostRegistry>,
  cache: Arc<RwLock<TemplateCache>>,
  compiler: TemplateCompiler,
  max_concurrent_renders: usize,
  render_permit_timeout: Duration,
  auto_detect_bots: bool,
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
  pub fn with_config(cfg: TemplateConfig) -> Self {
    let compiler = TemplateCompiler { limits: cfg.limits, max_source_bytes: cfg.max_source_bytes };
    let mut cache = TemplateCache::new();
    cache.set_max_artifacts(cfg.max_artifacts);
    cache.set_max_scoped(cfg.max_scoped_per_shard);
    cache.set_compiler(compiler);
    let resolved = cache.resolved_cache();
    let max_concurrent_renders = cfg.max_concurrent_renders.max(1);
    Self {
      cache: Arc::new(RwLock::new(cache)),
      resolved,
      hosts: ArcSwap::from_pointee(HostRegistry::new()),
      async_slots: ArcSwap::from_pointee(HashMap::new()),
      has_async_slots: AtomicBool::new(false),
      render_head: ArcSwapOption::empty(),
      slot_resolver: ArcSwapOption::empty(),
      compiler,
      limits: cfg.limits,
      render_options: cfg.render_options,
      max_concurrent_renders,
      render_permit_timeout: cfg.render_permit_timeout,
      auto_detect_bots: cfg.auto_detect_bots,
      #[cfg(not(target_arch = "wasm32"))]
      render_permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent_renders)),
    }
  }
  pub fn bind_context(&self, ctx: &CordisContext) {
    if let Some(head) = ctx.get_named::<RenderHead>("std:ssr") {
      self.render_head.store(Some(Arc::new(head)));
    }
    if let Some(resolver) = ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER) {
      self.slot_resolver.store(Some(Arc::new((*resolver).clone())));
    }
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
    self.auto_detect_bots
  }
  pub fn max_source_bytes(&self) -> usize {
    self.compiler.max_source_bytes
  }
  pub fn max_concurrent_renders(&self) -> usize {
    self.max_concurrent_renders
  }
  pub fn render_permit_timeout(&self) -> Duration {
    self.render_permit_timeout
  }
  pub fn render_timeout(&self) -> Option<Duration> {
    self.render_options.render_timeout
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn try_acquire_render_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    Arc::clone(&self.render_permits).try_acquire_owned().map_err(|_| TemplateError::Overloaded)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn acquire_render_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, TemplateError> {
    if self.render_permit_timeout.is_zero() {
      self.try_acquire_render_permit()
    } else {
      tokio::time::timeout(self.render_permit_timeout, Arc::clone(&self.render_permits).acquire_owned()).await.ok().and_then(Result::ok).ok_or(TemplateError::Overloaded)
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
  fn insert_host_entry(&self, name: String, entry: HostEntry) {
    self.hosts.rcu(|cur| {
      let mut next = (**cur).clone();
      next.insert(name.clone(), entry.clone());
      next
    });
  }
  pub fn register_host_fn<F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    self.insert_host_entry(name.into(), HostEntry::Slice(Arc::new(f)));
  }
  pub fn register_host_fn_ref<F: Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    self.insert_host_entry(name.into(), HostEntry::Ref(Arc::new(f)));
  }
  pub fn register_async_slot<F, Fut>(&self, name: impl Into<String>, producer: F)
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    let (name, prod): (String, AsyncSlotProducer) = (name.into(), Arc::new(move || Box::pin(producer())));
    self.async_slots.rcu(|cur| {
      let mut next = (**cur).clone();
      next.insert(name.clone(), Arc::clone(&prod));
      next
    });
    self.has_async_slots.store(true, AtomicOrdering::Release);
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub fn is_cached_inline_safe(&self, path: impl AsRef<Path>) -> Option<bool> {
    self.resolved.get(&normalize_path_cow(path.as_ref()), None).map(|entry| entry.is_inline_safe())
  }
  fn eval_entry_with_limits(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>, limits: VmLimits, cancel: Option<&Arc<AtomicBool>>) -> Result<String, TemplateError> {
    static EMPTY_HOSTS: std::sync::LazyLock<HostRegistry> = std::sync::LazyLock::new(HostRegistry::new);
    let (tpl, graph, has_host_call) = entry.parts();
    let (components, scoped) = graph.parts();
    let plan = entry.plan_arc().map(Arc::as_ref);
    let max_out = self.render_options.max_output_bytes;
    if has_host_call {
      let hosts = self.hosts.load();
      eval_to_string(tpl, props, EvalCtx::new(components, &hosts, limits, DEFAULT_MAX_COMPONENT_DEPTH, max_out, Some(scoped), plan, cancel), &self.render_options)
    } else {
      eval_to_string(tpl, props, EvalCtx::new(components, &EMPTY_HOSTS, limits, DEFAULT_MAX_COMPONENT_DEPTH, max_out, Some(scoped), plan, cancel), &self.render_options)
    }
  }
  fn render_buffered(
    &self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>, acquire_permit: bool,
  ) -> Result<TemplateResponse, TemplateError> {
    if cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _permit = acquire_permit.then(|| self.render_permits.try_acquire().map_err(|_| TemplateError::Overloaded)).transpose()?;
    #[cfg(target_arch = "wasm32")]
    let _ = acquire_permit;
    TemplateCache::with_resolved_entry(&self.cache, &self.resolved, path, namespace, |entry| {
      let mut html = self.eval_entry_with_limits(entry, props, self.limits, cancel)?;
      let (mut nonce, mut link_headers) = (None, Vec::new());
      if has_bootstrap(&self.render_options) {
        let opts = self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?;
        html = render_raw_via_ssr_sync(html, &opts)?;
        nonce = opts.nonce;
        link_headers = opts.response.headers().into_iter().filter_map(|(k, v)| k.eq_ignore_ascii_case("link").then_some(v)).collect();
      }
      Ok(TemplateResponse { digest: entry.parts().0.hash, html, nonce, link_headers })
    })
  }
  pub fn render_context(&self) -> Result<RenderContext, TemplateError> {
    self.finish_render_context(&TemplateCache::resolve_all_components_cached(&self.cache, &self.resolved), self.hosts.load_full(), None)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> Result<RenderContext, TemplateError> {
    let norm = normalize_path_cow(path.as_ref());
    if let Ok(entry) = self.resolve_for_render(&norm, None) {
      return self.build_render_context_for_entry_inner(&entry, true);
    }
    let opts = self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?;
    Ok(RenderContext::from_resolved(
      Arc::new(ComponentLibrary::new()),
      self.hosts.load_full(),
      self.limits,
      opts,
      Some(Arc::new(ScopedComponents::with_root(Some(Arc::from(norm.into_owned())), None))),
      None,
    ))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, None, true)
  }
  pub fn render_with_cancel(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, cancel.into().as_ref(), true)
  }
  pub fn call_with_cancel(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.into().as_ref(), true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn call_with_permit_and_cancel(
    scope: &Scoped<Self>, input: TemplateRequest, _permit: tokio::sync::OwnedSemaphorePermit, cancel: impl Into<Option<Arc<AtomicBool>>>,
  ) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.into().as_ref(), false)
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    #[cfg(not(target_arch = "wasm32"))]
    let permit = self.try_acquire_render_permit()?;
    let entry = self.resolve_for_render(path.as_ref(), None)?;
    let rc = self.build_render_context_for_entry_inner(&entry, false)?;
    let stream = render_stream(entry.parts().0, props, &rc)?;
    #[cfg(not(target_arch = "wasm32"))]
    let stream = stream.with_permit(permit);
    Ok(stream)
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn try_render_inline(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>) -> Result<Option<(String, RenderOptions)>, TemplateError> {
    if has_bootstrap(&self.render_options) {
      return Ok(None);
    }
    let Some(entry) = self.resolved.get(&normalize_path_cow(path), namespace) else { return Ok(None) };
    if !entry.is_inline_safe() {
      return Ok(None);
    }
    let inline_limits = VmLimits { max_fuel: self.limits.max_fuel.min(1024), max_allocations: self.limits.max_allocations.min(32 * 1024), ..self.limits };
    match self.eval_entry_with_limits(&entry, props, inline_limits, None) {
      Ok(html) => Ok(Some((html, self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?))),
      Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit }, .. }) if limit < self.limits.max_fuel => Ok(None),
      Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit }, .. }) if limit < self.limits.max_allocations => Ok(None),
      Err(e) => Err(e),
    }
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn resolve_with_context(&self, path: &Path, namespace: Option<&Path>, cancel: Arc<AtomicBool>) -> Result<(Arc<CompiledTemplate>, RenderContext), TemplateError> {
    let entry = self.resolve_for_render(path, namespace)?;
    let rc = self.build_render_context_for_entry_inner(&entry, false)?.with_cancel_flag(cancel);
    Ok((Arc::clone(entry.parts().0), rc))
  }
  fn build_render_context_for_entry_inner(&self, entry: &ResolvedEntry, include_all_hosts: bool) -> Result<RenderContext, TemplateError> {
    static EMPTY_HOSTS_ARC: std::sync::LazyLock<Arc<HostRegistry>> = std::sync::LazyLock::new(|| Arc::new(HostRegistry::new()));
    let (_, graph, has_host_call) = entry.parts();
    let hosts = if include_all_hosts || has_host_call { self.hosts.load_full() } else { Arc::clone(&EMPTY_HOSTS_ARC) };
    self.finish_render_context(graph, hosts, entry.plan_arc().cloned())
  }
  fn finish_render_context(&self, graph: &ResolvedGraph, hosts: Arc<HostRegistry>, plan: Option<Arc<crate::cache::ResolvedPlan>>) -> Result<RenderContext, TemplateError> {
    let opts = self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?;
    let (components, scoped) = graph.parts();
    let mut rc = RenderContext::from_resolved(Arc::clone(components), hosts, self.limits, opts, Some(Arc::clone(scoped)), plan);
    if self.has_async_slots.load(AtomicOrdering::Acquire) {
      rc.async_slots = (**self.async_slots.load()).clone();
    }
    if let Some(resolver) = self.slot_resolver.load_full()
      && resolver.has_providers()
    {
      rc.set_slot_resolver(Some((*resolver).clone()));
    }
    Ok(rc)
  }
  fn resolve_for_render(&self, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path, namespace)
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
  if Path::new(raw_path).components().any(|c| !matches!(c, PathComp::CurDir | PathComp::Normal(_))) {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
  }
  let joined = normalize_path(&ns_path.join(raw_path));
  if joined == ns_path {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")));
  }
  joined.starts_with(&ns_path).then_some((ns_path, joined)).ok_or_else(|| TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")))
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
