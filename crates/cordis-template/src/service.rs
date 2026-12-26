use std::collections::HashMap;
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use cordis_core::{CallableService, Component, Context as CordisContext, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{RenderOptions, TemplateValue};
use serde::{Deserialize, Serialize};

use crate::cache::{
  CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_SCOPED_PER_SHARD, ResolvedCache, ResolvedCacheOps, ResolvedEntry, ResolvedEntryOps, ResolvedGraph, ResolvedGraphOps, TemplateCache,
  TemplateCacheOps, check_confined_rel, normalize_path, normalize_path_cow,
};
use crate::compiler::TemplateCompiler;
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_MAX_SOURCE_BYTES, HostEntry, HostRegistry, VmLimits};
#[cfg(not(target_arch = "wasm32"))]
use crate::render::TemplateStreamOps;
use crate::render::{EvalCtx, EvalScope, RenderContext, ScopedComponents, ScopedComponentsOps, TemplateStream, eval_to_string, render_stream};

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
  render_options: Option<RenderOptionsRaw>,
}

impl TryFrom<TemplateConfigRaw> for TemplateConfig {
  type Error = String;
  fn try_from(d: TemplateConfigRaw) -> Result<Self, Self::Error> {
    fn pos<T: PartialEq + From<u8>>(name: &str, val: Option<T>, default: T) -> Result<T, String> {
      match val {
        Some(v) if v == T::from(0) => Err(format!("`{name}` must be >= 1")),
        Some(v) => Ok(v),
        None => Ok(default),
      }
    }
    let mut cfg = Self::default();
    cfg.limits.max_fuel = pos("max_fuel", d.max_fuel, cfg.limits.max_fuel)?;
    cfg.limits.max_depth = pos("max_depth", d.max_depth, cfg.limits.max_depth)?;
    cfg.limits.max_loop_iterations = pos("max_loop_iterations", d.max_loop_iterations, cfg.limits.max_loop_iterations)?;
    cfg.limits.max_allocations = pos("max_allocations", d.max_allocations, cfg.limits.max_allocations)?;
    cfg.max_artifacts = pos("max_artifacts", d.max_artifacts, cfg.max_artifacts)?;
    cfg.max_source_bytes = pos("max_source_bytes", d.max_source_bytes, cfg.max_source_bytes)?;
    cfg.max_scoped_per_shard = pos("max_scoped_per_shard", d.max_scoped_per_shard, cfg.max_scoped_per_shard)?;
    cfg.max_concurrent_renders = pos("max_concurrent_renders", d.max_concurrent_renders, cfg.max_concurrent_renders)?;
    if let Some(ms) = d.render_permit_timeout_ms {
      cfg.render_permit_timeout = Duration::from_millis(ms);
    }
    if let Some(ro) = d.render_options {
      if let Some(np) = ro.nonce_policy.as_deref() {
        cfg.render_options.nonce_policy = match np.trim().to_ascii_lowercase().as_str() {
          "per_request" | "per-request" | "perrequest" => cordis_ssr::NoncePolicy::PerRequest,
          "disabled" | "none" => cordis_ssr::NoncePolicy::Disabled,
          other => return Err(format!("invalid `render_options.nonce_policy` `{other}` (expected `per_request` or `disabled`)")),
        };
      }
      if let Some(em) = ro.error_mode.as_deref() {
        cfg.render_options.error_mode = match em.trim().to_ascii_lowercase().as_str() {
          "fallback" => cordis_ssr::ErrorMode::Fallback,
          "strict" => cordis_ssr::ErrorMode::Strict,
          other => return Err(format!("invalid `render_options.error_mode` `{other}` (expected `fallback` or `strict`)")),
        };
      }
      if let Some(sm) = ro.streaming_mode.as_deref() {
        cfg.render_options.streaming_mode = match sm.trim().to_ascii_lowercase().as_str() {
          "out_of_order" | "out-of-order" | "outoforder" => cordis_ssr::StreamingMode::OutOfOrder,
          "in_order" | "in-order" | "inorder" => cordis_ssr::StreamingMode::InOrder,
          other => return Err(format!("invalid `render_options.streaming_mode` `{other}` (expected `out_of_order` or `in_order`)")),
        };
      }
      if let Some(ms) = ro.boundary_timeout_ms {
        cfg.render_options.boundary_timeout = (ms > 0).then(|| Duration::from_millis(ms));
      }
      if let Some(ms) = ro.render_timeout_ms {
        cfg.render_options.render_timeout = (ms > 0).then(|| Duration::from_millis(ms));
      }
      if let Some(max_out) = ro.max_output_bytes {
        cfg.render_options.max_output_bytes = Some(pos("render_options.max_output_bytes", Some(max_out), max_out)?);
      }
      if let Some(max_susp) = ro.max_suspense_boundaries {
        cfg.render_options.max_suspense_boundaries = Some(pos("render_options.max_suspense_boundaries", Some(max_susp), max_susp)?);
      }
      if let Some(emit) = ro.emit_link_headers {
        cfg.render_options.emit_link_headers = emit;
      }
    }
    Ok(cfg)
  }
}

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let u1 = || SchemaType::integer_range(Some(1), None);
    let u0 = || SchemaType::integer_range(Some(0), None);
    let en = |vs: &[&str]| SchemaType::one_of(vs.iter().copied());
    let render_options_schema = SchemaType::object()
      .field("nonce_policy", en(&["per_request", "per-request", "perrequest", "disabled", "none"]), false)
      .with_description("CSP nonce policy for rendered responses")
      .field("error_mode", en(&["fallback", "strict"]), false)
      .with_description("Error handling mode for template rendering")
      .field("streaming_mode", en(&["out_of_order", "out-of-order", "outoforder", "in_order", "in-order", "inorder"]), false)
      .with_description("Streaming suspense flush order")
      .field("boundary_timeout_ms", u0(), false)
      .with_description("Suspense boundary timeout in milliseconds (0 disables)")
      .field("render_timeout_ms", u0(), false)
      .with_description("Overall render timeout in milliseconds (0 disables)")
      .field("max_output_bytes", u1(), false)
      .with_description("Maximum rendered HTML output size in bytes")
      .field("max_suspense_boundaries", u1(), false)
      .with_description("Maximum suspense boundaries per render")
      .field("emit_link_headers", SchemaType::Boolean, false)
      .with_description("Emit HTTP Link preload headers for rendered assets")
      .build();
    let mut b = SchemaType::object().field("render_options", render_options_schema, false).with_description("SSR rendering options");
    for (k, d) in [
      ("max_fuel", "Maximum VM execution fuel per render"),
      ("max_depth", "Maximum template nesting/call depth"),
      ("max_loop_iterations", "Maximum loop iterations per render"),
      ("max_allocations", "Maximum heap allocations per render"),
      ("max_artifacts", "Maximum compiled templates retained in cache"),
      ("max_source_bytes", "Maximum template source file size in bytes"),
      ("max_scoped_per_shard", "Maximum scoped compiled templates per cache shard"),
      ("max_concurrent_renders", "Maximum concurrent template renders"),
    ] {
      b = b.field(k, u1(), false).with_description(d);
    }
    b.field("render_permit_timeout_ms", u0(), false).with_description("Maximum wait time in milliseconds for a render permit (0 fails fast)").build()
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
  let mut out = String::with_capacity(ns.len());
  for comp in Path::new(ns).components() {
    match comp {
      PathComp::CurDir => {}
      PathComp::Normal(seg) => {
        if !out.is_empty() {
          out.push('/');
        }
        out.push_str(seg.to_str()?);
      }
      _ => return None,
    }
  }
  (!out.is_empty()).then_some(out)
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
}

pub struct TemplateService {
  cache: Arc<RwLock<TemplateCache>>,
  resolved: Arc<ResolvedCache>,
  hosts: ArcSwap<HostRegistry>,
  compiler: TemplateCompiler,
  limits: VmLimits,
  render_options: RenderOptions,
  max_concurrent_renders: usize,
  render_permit_timeout: Duration,
  #[cfg(not(target_arch = "wasm32"))]
  render_permits: Arc<tokio::sync::Semaphore>,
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
      compiler,
      limits: cfg.limits,
      render_options: cfg.render_options,
      max_concurrent_renders,
      render_permit_timeout: cfg.render_permit_timeout,
      #[cfg(not(target_arch = "wasm32"))]
      render_permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent_renders)),
    }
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
    TemplateCache::compile_and_commit_with(
      &mut (),
      &self.compiler,
      path.as_ref(),
      source,
      |_, norm, hash| lock::read(&self.cache).lookup_for_compile(norm, hash),
      |_, norm, hash, tpl| lock::write(&self.cache).commit_compiled(norm, hash, tpl),
    )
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
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub fn is_cached_inline_safe(&self, path: impl AsRef<Path>) -> Option<bool> {
    self.get_cached_for_render(path.as_ref(), None).map(|entry| entry.inline_safe())
  }
  fn eval_entry_with_limits(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>, limits: VmLimits, cancel: Option<&Arc<AtomicBool>>) -> Result<String, TemplateError> {
    static EMPTY_HOSTS: std::sync::LazyLock<HostRegistry> = std::sync::LazyLock::new(HostRegistry::new);
    let root_children = (!entry.root_children().is_empty()).then_some(entry.root_children());
    let graph = entry.graph();
    let scope = EvalScope { scoped_components: Some(graph.scoped()), root_children, cancel };
    if entry.has_host_call() {
      let hosts = self.hosts.load();
      let ctx = EvalCtx::new(graph.components(), &hosts, limits, DEFAULT_MAX_COMPONENT_DEPTH, scope);
      eval_to_string(entry.tpl(), props, ctx)
    } else {
      let ctx = EvalCtx::new(graph.components(), &EMPTY_HOSTS, limits, DEFAULT_MAX_COMPONENT_DEPTH, scope);
      eval_to_string(entry.tpl(), props, ctx)
    }
  }
  fn eval_entry(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>) -> Result<String, TemplateError> {
    self.eval_entry_with_limits(entry, props, self.limits, cancel)
  }
  fn render_buffered_inner(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>) -> Result<TemplateResponse, TemplateError> {
    if cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    let norm = normalize_path_cow(path);
    if let Some(res) = self.resolved.with_cached(&norm, namespace, |entry| Ok(TemplateResponse { digest: entry.tpl().hash, html: self.eval_entry(entry, props, cancel)? })) {
      return res;
    }
    let entry = self.resolve_for_render(&norm, namespace)?;
    Ok(TemplateResponse { digest: entry.tpl().hash, html: self.eval_entry(&entry, props, cancel)? })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn render_buffered_with_permit(
    &self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, _permit: tokio::sync::OwnedSemaphorePermit, cancel: Option<&Arc<AtomicBool>>,
  ) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered_inner(path, namespace, props, cancel)
  }
  fn render_buffered(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>) -> Result<TemplateResponse, TemplateError> {
    if cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _permit = self.render_permits.try_acquire().map_err(|_| TemplateError::Overloaded)?;
    self.render_buffered_inner(path, namespace, props, cancel)
  }
  pub fn render_context(&self) -> Result<RenderContext, TemplateError> {
    let resolved = TemplateCache::resolve_all_components_cached(&self.cache, &self.resolved);
    self.build_render_context(&resolved)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> Result<RenderContext, TemplateError> {
    let norm = normalize_path_cow(path.as_ref());
    if let Ok(entry) = self.resolve_for_render(&norm, None) {
      return self.build_render_context(entry.graph());
    }
    let opts = self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?;
    Ok(RenderContext::from_parts(Arc::new(ComponentLibrary::new()), self.hosts.load_full(), self.limits, opts, Some(Arc::new(ScopedComponents::with_root(Some(Arc::from(norm.into_owned())))))))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, None)
  }
  pub fn render_with_cancel(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    let cancel = cancel.into();
    self.render_buffered(path.as_ref(), None, props, cancel.as_ref())
  }
  pub fn call_with_cancel(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    let cancel = cancel.into();
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.as_ref())
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn call_with_permit_and_cancel(
    scope: &Scoped<Self>, input: TemplateRequest, permit: tokio::sync::OwnedSemaphorePermit, cancel: impl Into<Option<Arc<AtomicBool>>>,
  ) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    let cancel = cancel.into();
    scope.render_buffered_with_permit(&path, ns.as_deref(), &input.props, permit, cancel.as_ref())
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    #[cfg(not(target_arch = "wasm32"))]
    let permit = self.try_acquire_render_permit()?;
    let entry = self.resolve_for_render(path.as_ref(), None)?;
    let rc = self.build_render_context(entry.graph())?;
    let stream = render_stream(entry.tpl(), props, &rc)?;
    #[cfg(not(target_arch = "wasm32"))]
    let stream = stream.with_permit(permit);
    Ok(stream)
  }
}

pub(crate) trait TemplateServiceOps {
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn get_cached_for_render(&self, path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>>;
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn request_render_options(&self) -> Result<RenderOptions, TemplateError>;
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn render_entry_inline(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>) -> Result<Option<String>, TemplateError>;
  fn build_render_context(&self, resolved: &ResolvedGraph) -> Result<RenderContext, TemplateError>;
  fn resolve_for_render(&self, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError>;
}
impl TemplateServiceOps for TemplateService {
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn get_cached_for_render(&self, path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let norm = normalize_path_cow(path);
    self.resolved.get(&norm, namespace)
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn request_render_options(&self) -> Result<RenderOptions, TemplateError> {
    self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn render_entry_inline(&self, entry: &ResolvedEntry, props: &HashMap<String, TemplateValue>) -> Result<Option<String>, TemplateError> {
    const INLINE_RENDER_MAX_FUEL: u64 = 1024;
    const INLINE_RENDER_MAX_ALLOC: usize = 32 * 1024;
    let inline_limits = VmLimits { max_fuel: self.limits.max_fuel.min(INLINE_RENDER_MAX_FUEL), max_allocations: self.limits.max_allocations.min(INLINE_RENDER_MAX_ALLOC), ..self.limits };
    match self.eval_entry_with_limits(entry, props, inline_limits, None) {
      Ok(html) => Ok(Some(html)),
      Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit }, .. }) if limit < self.limits.max_fuel => Ok(None),
      Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit }, .. }) if limit < self.limits.max_allocations => Ok(None),
      Err(e) => Err(e),
    }
  }
  fn build_render_context(&self, resolved: &ResolvedGraph) -> Result<RenderContext, TemplateError> {
    let opts = self.render_options.try_for_request().map_err(|e| TemplateError::Render(e.to_string()))?;
    Ok(RenderContext::from_parts(Arc::clone(resolved.components()), self.hosts.load_full(), self.limits, opts, Some(Arc::clone(resolved.scoped()))))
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
  Component::new(move |ctx: CordisContext| -> Result<EffectOutput, CoreError> { Ok(EffectOutput::children(vec![ctx.provide(Arc::new(TemplateService::with_config(config.clone())))?])) })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}
