use crate::body::{HttpRequestMeta, HttpResponse, HttpTiming, RequestBody, maybe_decompress_response};
use crate::cache::{self, CacheConfig, CacheLookup, CacheMode, HttpCacheStore, MemoryCacheStore, RedirectedCacheTarget, SharedCacheStore};
use crate::retry::{ResolvedRetryPolicy, RetryBudgetMap, RetryConfig, compute_backoff_delay, parse_retry_after, resolve_retry_policy};
use crate::settings::{
  DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, HttpConfig, HttpVersionPolicy, InformationalHook, RedirectHook, RedirectHop, RedirectMode, RequestConfig, TcpKeepaliveConfig,
  validate_http_config_full,
};
use crate::url::{resolve_url_with_base, sanitize_parsed_url, sanitize_parsed_url_owned, sanitize_url, url_requires_sanitization};
use crate::{
  error::ConfigValidationError, error::HttpError, error::HttpErrorCode, headers::HeaderPatch, headers::HeaderReplay, headers::HeaderStripKind, headers::HttpHeaders, headers::is_valid_http_field_value,
};
use crate::{
  proxy::CompiledProxy, proxy::ProxyConfig, proxy::encode_basic_auth, security::DnsResolver, security::HttpTlsConfig, security::SSRF_BLOCKED_PREFIX, transport::FetchInit, transport::HttpTransport,
  transport::default_transport,
};
use cordis_core::{AbortSignal, AsyncCascadeMode, Context, CoreError, EffectOutput, EventKey};
use serde::Serialize;
use std::{borrow::Cow, collections::HashMap, fmt, net::IpAddr, net::SocketAddr, sync::Arc, sync::Mutex, sync::OnceLock, sync::RwLock, time::Duration};
use url::Url;
const DEFAULT_MAX_REDIRECTS: usize = 20;
const STATIC_CONTENT_TYPES: [&str; 4] = ["application/json", "text/plain; charset=utf-8", "application/x-www-form-urlencoded", "application/x-postcard"];

#[cfg(not(target_arch = "wasm32"))]
type FallbackTimingStart = std::time::Instant;
#[cfg(target_arch = "wasm32")]
type FallbackTimingStart = ();

#[inline]
fn fallback_timing_start() -> FallbackTimingStart {
  #[cfg(not(target_arch = "wasm32"))]
  {
    std::time::Instant::now()
  }
}

#[inline]
#[cfg(not(target_arch = "wasm32"))]
fn finish_fallback_timing(start: FallbackTimingStart) -> HttpTiming {
  let elapsed = start.elapsed();
  HttpTiming { dns_lookup: None, tcp_connect: None, tls_handshake: None, ttfb: elapsed, total: elapsed }
}

#[inline]
#[cfg(target_arch = "wasm32")]
fn finish_fallback_timing((): FallbackTimingStart) -> HttpTiming {
  HttpTiming::default()
}

#[inline]
fn attach_fallback_timing(resp: HttpResponse, start: Option<FallbackTimingStart>) -> HttpResponse {
  if let Some(s) = start
    && resp.timing().is_none()
  {
    resp.with_timing(finish_fallback_timing(s))
  } else {
    resp
  }
}
fn normalize_method(mut s: String) -> Cow<'static, str> {
  let t = s.trim();
  for m in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"] {
    if t.eq_ignore_ascii_case(m) {
      return Cow::Borrowed(m);
    }
  }
  Cow::Owned(if t.len() == s.len() { (s.make_ascii_uppercase(), s).1 } else { t.to_ascii_uppercase() })
}
pub struct HttpFetchPayload {
  pub url: Url,
  pub init: Mutex<FetchInit>,
  pub config: HttpConfig,
}
impl HttpFetchPayload {
  pub fn init(&self) -> FetchInit {
    self.init.lock().map_or_default(|g| g.clone())
  }
  pub fn take_init(&self) -> FetchInit {
    self.init.lock().map_or_default(|mut g| std::mem::take(&mut *g))
  }
}
pub struct HttpFetchEvent;
impl EventKey for HttpFetchEvent {
  const NAME: &'static str = "http/fetch";
  type Mode = AsyncCascadeMode;
  type Payload = HttpFetchPayload;
  type Output = Result<HttpResponse, HttpError>;
}
struct CompiledConfig {
  config: HttpConfig,
  parsed_base_url: Option<Url>,
  headers_raw: HttpHeaders,
  headers_auto_dec: HttpHeaders,
  headers_auto_dec_ct: [OnceLock<HttpHeaders>; 4],
  auto_dec: bool,
  retry_policy: Option<Arc<ResolvedRetryPolicy>>,
  tls: Option<Arc<HttpTlsConfig>>,
  proxy: Option<Arc<CompiledProxy>>,
  resolve_overrides: Option<Arc<HashMap<String, Vec<SocketAddr>>>>,
  cache_store: Option<SharedCacheStore>,
  cache_config: CacheConfig,
}
impl CompiledConfig {
  fn compile(config: HttpConfig, fallback_cache_store: Option<&SharedCacheStore>) -> Result<Arc<Self>, ConfigValidationError> {
    let (parsed_base_url, proxy) = validate_http_config_full(&config)?;
    let mut headers_raw = HttpHeaders::new();
    config.headers.apply_to(&mut headers_raw);
    let mut headers_auto_dec = headers_raw.clone();
    let auto_dec = headers_auto_dec.apply_auto_accept_encoding(config.effective_auto_decompress());
    let retry_policy = config.retry.as_ref().filter(|r| r.max_retries.unwrap_or(0) > 0).map(|r| Arc::new(resolve_retry_policy(r)));
    let tls = config.tls.clone().map(Arc::new);
    let resolve_overrides = (!config.resolve_overrides.is_empty()).then(|| Arc::new(config.resolve_overrides.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()));
    let cache_config = config.cache.clone().unwrap_or_default();
    let cache_enabled = config.cache.as_ref().map_or(config.cache_store.is_some(), |cc| cc.enabled);
    let cache_store = if cache_enabled {
      config.cache_store.clone().or_else(|| fallback_cache_store.cloned()).or_else(|| Some(SharedCacheStore::from_memory(MemoryCacheStore::from_config(&cache_config))))
    } else {
      None
    };
    Ok(Arc::new(Self {
      config,
      parsed_base_url,
      headers_raw,
      headers_auto_dec,
      headers_auto_dec_ct: std::array::from_fn(|_| OnceLock::new()),
      auto_dec,
      retry_policy,
      tls,
      proxy,
      resolve_overrides,
      cache_store,
      cache_config,
    }))
  }
  fn headers_with_default_ct(&self, ct: &str) -> Option<HttpHeaders> {
    let idx = STATIC_CONTENT_TYPES.iter().position(|&s| s == ct)?;
    Some(
      self.headers_auto_dec_ct[idx]
        .get_or_init(|| {
          let mut h = self.headers_auto_dec.clone();
          if !h.contains("content-type") {
            h.set_str("content-type", STATIC_CONTENT_TYPES[idx]);
          }
          h
        })
        .clone(),
    )
  }
}
struct HttpShared {
  transport: Arc<dyn HttpTransport>,
  retry_budgets: RetryBudgetMap,
  sets_response_url: bool,
}
type CompiledResult = Result<Arc<CompiledConfig>, ConfigValidationError>;
type DynamicCompiledCache = OnceLock<RwLock<((u64, u64), CompiledResult)>>;
#[derive(Clone)]
pub struct Http {
  ctx: Context,
  config: HttpConfig,
  compiled_epoch: (u64, u64),
  compiled: CompiledResult,
  dynamic_compiled: Arc<DynamicCompiledCache>,
  shared: Arc<HttpShared>,
}
impl fmt::Debug for Http {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Http").field("config", &self.config).finish()
  }
}
impl cordis_core::Service for Http {
  const NAME: &'static str = "std:http";
  type Metadata = HttpConfig;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(self.config.clone(), |acc, v| acc.merge(v))
  }
}
#[derive(Clone, Copy)]
struct HopCtx<'a> {
  base: &'a CompiledConfig,
  ov: Option<&'a HttpConfig>,
  on_redirect: Option<&'a RedirectHook>,
  on_informational: Option<&'a InformationalHook>,
  auto_dec: bool,
  defer_decompress: bool,
  cache_injected_validators: bool,
}
impl<'a> HopCtx<'a> {
  #[inline(always)]
  fn eff<T: Copy>(&self, f: impl Fn(&HttpConfig) -> Option<T>) -> Option<T> {
    self.ov.and_then(&f).or_else(|| f(&self.base.config))
  }
  #[inline(always)]
  fn max_body_spec(&self) -> (Option<usize>, bool) {
    match self.eff(|c| c.max_body_bytes) {
      None => (Some(DEFAULT_MAX_BODY_BYTES), true),
      Some(0) => (None, false),
      Some(n) => (Some(n), false),
    }
  }
  #[inline(always)]
  fn max_body(&self) -> Option<usize> {
    self.max_body_spec().0
  }
  #[inline]
  fn build_init(&self, method: Cow<'static, str>, headers: HttpHeaders, body: RequestBody, signal: Option<AbortSignal>, pinned_addrs: Option<Vec<SocketAddr>>) -> FetchInit {
    let (to, redirect, max_redirects) = (self.eff(|c| c.timeout), self.eff(|c| c.redirect).unwrap_or(RedirectMode::Follow), Some(self.eff(|c| c.max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS)));
    let mut init =
      FetchInit { method, headers, body, signal, pinned_addrs, tls: self.base.tls.clone(), unix_socket: self.base.config.unix_socket.clone(), redirect, max_redirects, ..FetchInit::default() };
    (init.keep_alive, init.pool_idle_timeout, init.pool_max_idle_per_host) =
      (Some(self.eff(|c| c.keep_alive).unwrap_or(true)), self.eff(|c| c.pool_idle_timeout), self.eff(|c| c.pool_max_idle_per_host));
    (init.connect_timeout, init.headers_timeout, init.body_timeout, init.read_timeout, init.max_body_bytes) =
      (self.eff(|c| c.connect_timeout).or(to), self.eff(|c| c.headers_timeout).or(to), self.eff(|c| c.body_timeout).or(to), self.eff(|c| c.read_timeout), self.max_body());
    (init.block_private_ips, init.allow_loopback, init.http_version) =
      (self.eff(|c| c.block_private_ips).unwrap_or(false), self.eff(|c| c.allow_loopback).unwrap_or(false), self.eff(|c| c.http_version).unwrap_or_default());
    (init.http2_initial_stream_window_size, init.http2_initial_connection_window_size, init.http2_max_frame_size, init.http2_keep_alive_interval) =
      (self.eff(|c| c.http2_initial_stream_window_size), self.eff(|c| c.http2_initial_connection_window_size), self.eff(|c| c.http2_max_frame_size), self.eff(|c| c.http2_keep_alive_interval));
    (init.local_address, init.tcp_nodelay, init.tcp_keepalive, init.capture_trailers, init.capture_timing, init.expect_continue, init.expect_continue_timeout) = (
      self.eff(|c| c.local_address),
      self.eff(|c| c.tcp_nodelay),
      self.eff(|c| c.tcp_keepalive),
      self.eff(|c| c.capture_trailers),
      self.eff(|c| c.capture_timing),
      self.eff(|c| c.expect_continue),
      self.eff(|c| c.expect_continue_timeout),
    );
    init.dns_resolver = self.ov.and_then(|c| c.dns_resolver.clone()).or_else(|| self.base.config.dns_resolver.clone());
    init.on_informational = self.on_informational.cloned().or_else(|| self.ov.and_then(|c| c.on_informational.clone())).or_else(|| self.base.config.on_informational.clone());
    init
  }
  #[inline]
  fn apply_hop_routing(&self, cur_url: &Url, init: &mut FetchInit, custom_proxy: Option<&crate::proxy::ResolvedProxy>) -> Result<(), HttpError> {
    init.proxy = match custom_proxy {
      Some(p) => Some(p.clone()),
      None => self.base.proxy.as_deref().map(|pr| pr.resolve_for(cur_url)).transpose()?.flatten(),
    };
    if init.pinned_addrs.is_none()
      && let Some((ov, h)) = self.base.resolve_overrides.as_deref().zip(cur_url.host_str())
      && let Some(addrs) = if h.bytes().any(|b| b.is_ascii_uppercase()) { ov.get(h.to_ascii_lowercase().as_str()) } else { ov.get(h) }
    {
      let dp = cur_url.port_or_known_default().unwrap_or(80);
      init.pinned_addrs = Some(addrs.iter().map(|&sa| if sa.port() == 0 { SocketAddr::new(sa.ip(), dp) } else { sa }).collect());
    }
    Ok(())
  }
  #[inline]
  fn file_root(&self) -> Option<&str> {
    self.ov.and_then(|c| c.file_root.as_deref()).or(self.base.config.file_root.as_deref())
  }
  #[inline]
  fn check_scheme(&self, cur_url: &Url, block_private_ips: bool) -> Result<(), HttpError> {
    let s = cur_url.scheme();
    let allowed = matches!(s, "http" | "https") || (s == "data" && self.eff(|c| c.allow_data_urls).unwrap_or(false)) || (s == "file" && self.file_root().is_some());
    ensure!(
      allowed,
      if block_private_ips { HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} disallowed scheme '{s}'")) } else { HttpError::config_error(format!("unsupported URL scheme '{s}'")) }
    );
    (ensure!(!self.eff(|c| c.https_only).unwrap_or(false) || s.eq_ignore_ascii_case("https"), HttpError::policy_denied(format!("HTTPS required by https_only policy (got scheme '{s}')"))), Ok(())).1
  }
  #[inline]
  fn attach_meta(self, resp: HttpResponse, method: Cow<'static, str>, url: Option<Cow<'_, Url>>, max_body: Option<usize>, max_body_is_default: bool) -> HttpResponse {
    let url = if !resp.url.is_empty() {
      String::new()
    } else {
      match url {
        Some(Cow::Borrowed(u)) => sanitize_parsed_url(u),
        Some(Cow::Owned(u)) => sanitize_parsed_url_owned(u),
        None => String::new(),
      }
    };
    let mut resp = resp.with_meta(HttpRequestMeta { method, url });
    let dec_max_body = if self.auto_dec && max_body_is_default && crate::headers::is_event_stream_content_type(&resp.headers) { None } else { max_body };
    resp.body.set_max_body_bytes_with_source(dec_max_body, max_body_is_default && dec_max_body.is_some());
    resp
  }
  #[inline]
  fn decompress(self, resp: HttpResponse, max_body: Option<usize>, max_body_is_default: bool) -> Result<HttpResponse, HttpError> {
    if self.auto_dec {
      let dec_max_body = if max_body_is_default && crate::headers::is_event_stream_content_type(&resp.headers) { None } else { max_body };
      let mut resp = maybe_decompress_response(resp, dec_max_body, self.eff(|c| c.max_decompression_ratio).map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n)))?;
      resp.body.set_max_body_bytes_with_source(max_body, max_body_is_default);
      Ok(resp)
    } else {
      Ok(resp)
    }
  }
  #[inline]
  fn finalize(self, resp: HttpResponse, method: Cow<'static, str>, url: Option<Cow<'_, Url>>, max_body: Option<usize>, max_body_is_default: bool) -> Result<HttpResponse, HttpError> {
    let resp = self.attach_meta(resp, method, url, max_body, max_body_is_default);
    if self.defer_decompress { Ok(resp) } else { self.decompress(resp, max_body, max_body_is_default) }
  }
}
macro_rules! http_verbs {
  ($($f:ident => $m:literal),*) => {
    $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { self.builder(Cow::Borrowed($m), url.into()) })*
  };
}
impl Http {
  fn builder(&self, method: Cow<'static, str>, url: String) -> RequestBuilder<'_> {
    RequestBuilder { http: self, method, url, req: RequestConfig::default(), build_err: None }
  }
  pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
    #[cfg(not(target_arch = "wasm32"))]
    let sets_url = true;
    #[cfg(target_arch = "wasm32")]
    let sets_url = false;
    Self::register_inner(ctx, config, default_transport(), sets_url)
  }
  pub fn config(&self) -> &HttpConfig {
    &self.config
  }
  pub fn for_context(&self, ctx: &Context) -> Self {
    Self::compile_with(ctx.clone(), self.config.clone(), Arc::clone(&self.shared))
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn extend(&self, overrides: HttpConfig) -> Self {
    Self::compile_with(self.ctx.clone(), self.config.merge(&overrides), Arc::clone(&self.shared))
  }
  pub fn request_builder(&self, method: impl Into<String>, url: impl Into<String>) -> RequestBuilder<'_> {
    self.builder(normalize_method(method.into()), url.into())
  }
  pub fn resolve_config(&self, ov: Option<&HttpConfig>) -> HttpConfig {
    let m = cordis_core::Service::resolve_intercept(self, &self.ctx);
    ov.map_or(m.clone(), |o| m.merge(o))
  }
  pub fn register_with_transport(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    Self::register_inner(ctx, config, transport, false)
  }
  fn register_inner(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>, sets_response_url: bool) -> Result<Self, CoreError> {
    let svc = Self::compile_with(ctx.clone(), config, Arc::new(HttpShared { transport: Arc::clone(&transport), retry_budgets: RetryBudgetMap::default(), sets_response_url }));
    svc.compiled.as_ref().map_err(|e| CoreError::custom(e.to_string()))?;
    ctx.provide_named(<Self as cordis_core::Service>::NAME, Arc::new(svc.clone()))?;
    ctx.fiber().effect(
      move || {
        let t = Arc::clone(&transport);
        Ok(EffectOutput::async_disposer(move || Box::pin(async move { (t.close_async().await, Ok(())).1 })))
      },
      Some("ctx.std.http.transport"),
    )?;
    Ok(svc)
  }
  fn compile_with(ctx: Context, config: HttpConfig, shared: Arc<HttpShared>) -> Self {
    let compiled_epoch = ctx.intercept_epoch::<Self>();
    let mut out = Self { ctx, config, compiled_epoch, compiled: Err(ConfigValidationError { path: String::new(), message: String::new() }), dynamic_compiled: Arc::new(OnceLock::new()), shared };
    out.compiled = CompiledConfig::compile(cordis_core::Service::resolve_intercept(&out, &out.ctx), None);
    out
  }
  #[inline]
  fn current_compiled(&self) -> Result<Cow<'_, Arc<CompiledConfig>>, ConfigValidationError> {
    let epoch = self.ctx.intercept_epoch::<Self>();
    if epoch == self.compiled_epoch {
      return self.compiled.as_ref().map(Cow::Borrowed).map_err(Clone::clone);
    }
    self.current_compiled_slow(epoch).map(Cow::Owned)
  }
  #[cold]
  fn current_compiled_slow(&self, epoch: (u64, u64)) -> CompiledResult {
    if let Some(lock) = self.dynamic_compiled.get() {
      let guard = lock.read().unwrap_or_else(|e| e.into_inner());
      if guard.0 == epoch {
        return guard.1.clone();
      }
    }
    let lock = self.dynamic_compiled.get_or_init(|| RwLock::new((self.compiled_epoch, self.compiled.clone())));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    let cur_epoch = self.ctx.intercept_epoch::<Self>();
    if guard.0 == cur_epoch {
      return guard.1.clone();
    }
    let fallback_store = guard.1.as_ref().ok().or(self.compiled.as_ref().ok()).and_then(|c| c.cache_store.as_ref());
    let next = CompiledConfig::compile(cordis_core::Service::resolve_intercept(self, &self.ctx), fallback_store);
    *guard = (cur_epoch, next.clone());
    next
  }
  pub async fn request(&self, url: &str, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let method = req_cfg.method.take().map_or(Cow::Borrowed("GET"), normalize_method);
    self.request_inner(url, method, req_cfg).await
  }
  async fn request_inner(&self, url: &str, method: Cow<'static, str>, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let mut body = std::mem::take(&mut req_cfg.body);
    let c = &mut req_cfg.config;
    let has_fetch_hooks = self.ctx.has_hooks_of::<HttpFetchEvent>();
    let current = self.current_compiled();
    let fast_res = match (!has_fetch_hooks).then_some(current.as_ref().ok()).flatten() {
      Some(base) if c.is_empty() => Some((None, base.headers_auto_dec.clone(), base.auto_dec, true, HeaderReplay::from(base.headers_auto_dec.clone()))),
      Some(base)
        if c.base_url.is_none()
          && c.proxy.is_none()
          && c.tls.is_none()
          && c.retry.is_none()
          && c.unix_socket.is_none()
          && c.file_root.is_none()
          && c.local_address.is_none()
          && c.tcp_keepalive.is_none()
          && c.resolve_overrides.is_empty()
          && c.cache.is_none()
          && c.cache_store.is_none() =>
      {
        let touches = c.headers.validate_for_overlay().map_err(|(name, msg)| HttpError::config_error(format!("headers.{name}: {msg}")))?;
        crate::settings::validate_http2_options(c.http2_initial_stream_window_size, c.http2_initial_connection_window_size, c.http2_max_frame_size)
          .map_err(|(path, msg)| HttpError::config_error(format!("{path}: {msg}")))?;
        let eff_auto_dec = c.auto_decompress.unwrap_or_else(|| base.config.effective_auto_decompress());
        let ov_headers = std::mem::take(&mut c.headers);
        let crate::headers::OverlayResult { headers: h, auto_dec_applied: ad, empty_overlay: shared_base, replay } =
          HeaderReplay::apply_overlay(&base.headers_raw, &base.headers_auto_dec, base.config.effective_auto_decompress(), base.auto_dec, eff_auto_dec, ov_headers, touches);
        Some(((!c.is_empty()).then(|| std::mem::take(c)), h, ad, shared_base, replay))
      }
      _ => None,
    };
    let cfg_err = |e: ConfigValidationError| HttpError::config_error(e.to_string());
    let (owned_compiled, ov_cfg, mut base_headers, auto_dec, shared_base_headers, mut header_replay) = match fast_res {
      Some((ov, h, ad, sb, replay)) => (None, ov, h, ad, sb, Some(replay)),
      None => {
        let o = if req_cfg.config.is_empty() {
          current.as_deref().map(Arc::clone).map_err(|e| cfg_err(e.clone()))?
        } else {
          let base_store = current.as_ref().ok().and_then(|b| b.cache_store.as_ref());
          let base = current.as_ref().map_or_else(|_| cordis_core::Service::resolve_intercept(self, &self.ctx), |b| b.config.clone());
          CompiledConfig::compile(base.merge(&req_cfg.config), base_store).map_err(cfg_err)?
        };
        let (h, ad) = (o.headers_auto_dec.clone(), o.auto_dec);
        let replay = (!has_fetch_hooks).then(|| HeaderReplay::from(o.headers_auto_dec.clone()));
        (Some(o), None, h, ad, true, replay)
      }
    };
    let base_compiled: &CompiledConfig = match owned_compiled.as_deref() {
      Some(b) => b,
      None => current.as_deref().map(Arc::as_ref).map_err(|e| cfg_err(e.clone()))?,
    };
    let target = resolve_url_with_base(url, base_compiled.parsed_base_url.as_ref(), &req_cfg.params)?;
    check_abort(req_cfg.signal.as_ref())?;
    let default_ct = body.default_content_type().filter(|_| !base_headers.contains("content-type"));
    let content_len = body.as_bytes().is_none().then(|| body.content_length()).flatten().filter(|_| !base_headers.contains("transfer-encoding"));
    let remaining_ct = match default_ct {
      Some(ct) if shared_base_headers => match base_compiled.headers_with_default_ct(ct) {
        Some(cached) => {
          base_headers = cached;
          None
        }
        None => Some(ct),
      },
      other => other,
    };
    HeaderReplay::apply_body_defaults(header_replay.as_mut(), &mut base_headers, default_ct, remaining_ct, content_len);
    let mut hop_ctx = HopCtx {
      base: base_compiled,
      ov: ov_cfg.as_ref(),
      on_redirect: req_cfg.on_redirect.as_ref(),
      on_informational: req_cfg.on_informational.as_ref(),
      auto_dec,
      defer_decompress: false,
      cache_injected_validators: false,
    };
    let max_retries = base_compiled.retry_policy.as_ref().filter(|p| p.allows_method(&method) && body.is_replayable()).map_or(0, |p| p.max_retries);
    let (active_sig, mut pinned_addrs) = (req_cfg.signal.as_ref(), req_cfg.pinned_addrs.take());
    #[cfg(not(target_arch = "wasm32"))]
    let deadline = hop_ctx.eff(|c| c.timeout).filter(|&ms| ms > 0).map(|ms| (tokio::time::Instant::now() + Duration::from_millis(ms), ms));
    let budget_cfg = base_compiled.retry_policy.as_ref().and_then(|p| p.budget);
    budget_cfg.map(|cfg| self.shared.retry_budgets.record(target.host_str().unwrap_or(""), target.port_or_known_default(), cfg, false));
    let cache_mode = req_cfg.cache_mode.unwrap_or_default();
    let cache_store = base_compiled.cache_store.as_ref();
    let has_cache = matches!(target.scheme(), "http" | "https") && cache::is_active(cache_store, cache_mode, &method);
    #[cfg(not(target_arch = "wasm32"))]
    let fast_single = max_retries == 0 && !has_fetch_hooks && deadline.is_none() && !has_cache;
    #[cfg(target_arch = "wasm32")]
    let fast_single = max_retries == 0 && !has_fetch_hooks && !has_cache;
    if fast_single {
      let init = hop_ctx.build_init(method, base_headers, body, active_sig.cloned(), pinned_addrs);
      return self.run_fetch_hops(Cow::Owned(target), init, hop_ctx, header_replay, None).await;
    }
    let cache_tx = if has_cache && let Some(store) = cache_store {
      let cache_timing_start = hop_ctx.eff(|c| c.capture_timing).unwrap_or(false).then(fallback_timing_start);
      match cache::begin_request(store, &base_compiled.cache_config, cache_mode, method.clone(), &target, &mut base_headers, &mut header_replay).await? {
        CacheLookup::Hit(resp) => {
          let resp = attach_fallback_timing(resp, cache_timing_start);
          let (max_body, max_body_is_default) = hop_ctx.max_body_spec();
          return hop_ctx.finalize(resp, method, Some(Cow::Borrowed(&target)), max_body, max_body_is_default);
        }
        CacheLookup::Miss(tx) => Some(tx),
      }
    } else {
      None
    };
    hop_ctx.defer_decompress = cache_tx.is_some();
    hop_ctx.cache_injected_validators = cache_tx.as_ref().is_some_and(cache::CacheTx::injected_validators);
    let redirect_target = cache_tx.as_ref().map(cache::CacheTx::redirect_slot);
    #[cfg(not(target_arch = "wasm32"))]
    let deadline_meta = deadline.map(|(dl, ms)| (dl, ms, method.as_ref().to_owned(), sanitize_parsed_url(&target)));
    let run_attempts = async {
      let mut attempt = 0u32;
      loop {
        check_abort(active_sig)?;
        let is_last = attempt >= max_retries;
        let attempt_body = if is_last { std::mem::take(&mut body) } else { body.try_clone_replayable().ok_or_else(|| HttpError::config_error("cannot replay non-buffered body on retry"))? };
        let h = if let Some(r) = &header_replay {
          if attempt == 0 { std::mem::take(&mut base_headers) } else { r.rebuild() }
        } else if is_last {
          std::mem::take(&mut base_headers)
        } else {
          base_headers.clone()
        };
        let p = if is_last { pinned_addrs.take() } else { pinned_addrs.clone() };
        if let Some(rt) = &redirect_target
          && let Ok(mut g) = rt.lock()
        {
          *g = None;
        }
        let res = if has_fetch_hooks {
          let compiled_arc = owned_compiled.as_ref().or(current.as_deref().ok()).cloned().ok_or_else(|| HttpError::config_error("compiled config missing"))?;
          let init = hop_ctx.build_init(method.clone(), h, attempt_body, active_sig.cloned(), p);
          let payload = Arc::new(HttpFetchPayload { url: target.clone(), init: Mutex::new(init), config: compiled_arc.config.clone() });
          let (p_in, http, on_redirect, on_informational, rt_slot, defer_dec, civ) =
            (Arc::clone(&payload), self.clone(), hop_ctx.on_redirect.cloned(), hop_ctx.on_informational.cloned(), redirect_target.clone(), hop_ctx.defer_decompress, hop_ctx.cache_injected_validators);
          let run = move || {
            Box::pin(async move {
              let hc = HopCtx {
                base: &compiled_arc,
                ov: None,
                on_redirect: on_redirect.as_ref(),
                on_informational: on_informational.as_ref(),
                auto_dec,
                defer_decompress: defer_dec,
                cache_injected_validators: civ,
              };
              Ok(http.run_fetch_hops(Cow::Owned(p_in.url.clone()), p_in.take_init(), hc, None, rt_slot.as_deref()).await)
            }) as _
          };
          self.ctx.cascade_async::<HttpFetchEvent, _>(payload, run).await.map_err(|e| HttpError::new(e.to_string(), Some(HttpErrorCode::NetworkError), None, None, None, None, None))?
        } else {
          let init = hop_ctx.build_init(method.clone(), h, attempt_body, active_sig.cloned(), p);
          let attempt_replay = if is_last { header_replay.take() } else { header_replay.clone() };
          self.run_fetch_hops(Cow::Borrowed(&target), init, hop_ctx, attempt_replay, redirect_target.as_deref()).await
        };
        let Some(p) = base_compiled.retry_policy.as_ref().filter(|_| !is_last) else { return res };
        bail_if!(!p.should_retry(&res), res);
        bail_if!(budget_cfg.is_some_and(|cfg| !self.shared.retry_budgets.record(target.host_str().unwrap_or(""), target.port_or_known_default(), cfg, true)), res);
        let wait =
          res.as_ref().ok().and_then(|r| (r.headers.get("retry-after").and_then(parse_retry_after).map(|d| d.min(p.max_delay)), r.cancel()).0).unwrap_or_else(|| compute_backoff_delay(p, attempt));
        check_abort(active_sig)?;
        #[cfg(not(target_arch = "wasm32"))]
        if !wait.is_zero() {
          match active_sig {
            None => tokio::time::sleep(wait).await,
            Some(s) => crate::select_either(tokio::time::sleep(wait), s.aborted_with_reason()).await.map_err(HttpError::aborted)?,
          }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = wait;
        attempt += 1;
      }
    };
    #[cfg(not(target_arch = "wasm32"))]
    let resp = if let Some((dl, ms, err_method, err_url)) = deadline_meta {
      let resp = tokio::time::timeout_at(dl, run_attempts).await.map_err(|_| HttpError::timeout(&err_method, &err_url, ms))??;
      resp.body.wrap_deadline(dl, ms, err_method, err_url);
      resp
    } else {
      run_attempts.await?
    };
    #[cfg(target_arch = "wasm32")]
    let resp = run_attempts.await?;
    if let Some(tx) = cache_tx {
      let (resp, revalidated) = tx.finish(resp).await?;
      let (max_body, max_body_is_default) = hop_ctx.max_body_spec();
      let resp = if revalidated { hop_ctx.attach_meta(resp, method, Some(Cow::Borrowed(&target)), max_body, max_body_is_default) } else { resp };
      hop_ctx.decompress(resp, max_body, max_body_is_default)
    } else {
      Ok(resp)
    }
  }
  async fn run_fetch_hops(
    &self, mut cur_url: Cow<'_, Url>, mut init: FetchInit, hop_ctx: HopCtx<'_>, mut header_replay: Option<HeaderReplay>, redirect_target: Option<&Mutex<Option<RedirectedCacheTarget>>>,
  ) -> Result<HttpResponse, HttpError> {
    let (hop_sig, mut custom_proxy, mut hops, mut previous) = (init.signal.take(), init.proxy.take(), 0usize, Vec::new());
    let (cfg_max_body, cfg_is_default) = hop_ctx.max_body_spec();
    let (redirect_mode, max_redirects, max_body) = (init.redirect, init.max_redirects.unwrap_or_else(|| hop_ctx.eff(|c| c.max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS)), init.max_body_bytes);
    let max_body_is_default = cfg_is_default && max_body == cfg_max_body;
    loop {
      check_abort(hop_sig.as_ref())?;
      let can_follow = redirect_mode == RedirectMode::Follow && hops < max_redirects;
      hop_ctx.check_scheme(cur_url.as_ref(), init.block_private_ips)?;
      match cur_url.scheme() {
        "data" => {
          let timing_start = init.capture_timing.unwrap_or(false).then(fallback_timing_start);
          let mut resp = attach_fallback_timing(crate::local::fetch_data_url(cur_url.as_ref(), init.method, max_body)?, timing_start);
          resp.body.set_max_body_bytes_with_source(max_body, max_body_is_default);
          return Ok(resp);
        }
        "file" => {
          let timing_start = init.capture_timing.unwrap_or(false).then(fallback_timing_start);
          let root = hop_ctx.file_root().ok_or_else(|| HttpError::config_error("unsupported URL scheme 'file'"))?;
          let mut resp = attach_fallback_timing(crate::local::fetch_file_url(cur_url.as_ref(), init.method, root, max_body).await?, timing_start);
          resp.body.set_max_body_bytes_with_source(max_body, max_body_is_default);
          return Ok(resp);
        }
        _ => {}
      }
      let body_backup = can_follow.then(|| init.body.try_clone_replayable()).flatten();
      let req_body = std::mem::take(&mut init.body);
      let lazy_hop = can_follow && header_replay.is_some();
      let saved_pinned = lazy_hop.then(|| init.pinned_addrs.clone()).flatten();
      let mut hop_init = if can_follow && !lazy_hop {
        FetchInit { body: req_body, ..init.clone() }
      } else {
        let (m, mut t) = (init.method.clone(), std::mem::take(&mut init));
        ((t.body, init.method) = (req_body, m), t).1
      };
      hop_init.signal = hop_sig.clone();
      hop_ctx.apply_hop_routing(cur_url.as_ref(), &mut hop_init, custom_proxy.as_ref())?;
      let hop_headers_for_cache = (hops > 0 && redirect_target.is_some()).then(|| hop_init.headers.clone());
      let move_url = self.shared.sets_response_url && matches!(&cur_url, Cow::Owned(u) if !url_requires_sanitization(u));
      let (req_url, saved_url) = if move_url { (cur_url.into_owned(), None) } else { (cur_url.as_ref().clone(), Some(cur_url)) };
      let capture_timing = hop_init.capture_timing.unwrap_or(false);
      #[cfg(not(target_arch = "wasm32"))]
      let resp = if let Some(ntex_t) = self.shared.transport.as_any().and_then(|a| a.downcast_ref::<crate::transport::NtexHttpTransport>()) {
        ntex_t.fetch_with_replay(req_url, hop_init, header_replay.clone()).await?
      } else {
        let timing_start = capture_timing.then(fallback_timing_start);
        attach_fallback_timing(self.shared.transport.fetch(req_url, hop_init).await?, timing_start)
      };
      #[cfg(target_arch = "wasm32")]
      let resp = {
        let timing_start = capture_timing.then(fallback_timing_start);
        attach_fallback_timing(self.shared.transport.fetch(req_url, hop_init).await?, timing_start)
      };
      if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.headers.contains("location") {
        let redir_url = match saved_url {
          Some(u) => u,
          None => Cow::Owned(Url::parse(&resp.url).map_err(|e| HttpError::redirect_error(init.method.as_ref(), &resp.url, format!("invalid redirect base URL: {e}")))?),
        };
        if lazy_hop && let Some(r) = &header_replay {
          init = hop_ctx.build_init(init.method, r.rebuild(), RequestBody::Empty, None, saved_pinned);
        }
        match Box::pin(resolve_redirect_hop(redir_url.as_ref(), (&mut init, header_replay.as_mut()), (redirect_mode, max_redirects, hops), body_backup, resp, hop_ctx, &mut previous)).await? {
          RedirectStep::Follow(next_url, origin_changed) => {
            origin_changed.then(|| custom_proxy = None);
            (cur_url, hops) = (Cow::Owned(next_url), hops + 1);
            continue;
          }
          RedirectStep::Return(resp) => {
            if let (Some(slot), Some(hdrs)) = (redirect_target, hop_headers_for_cache)
              && let Ok(mut g) = slot.lock()
            {
              *g = Some(RedirectedCacheTarget::from_url(redir_url.as_ref(), init.method.clone(), hdrs));
            }
            return hop_ctx.finalize(resp, init.method, Some(redir_url), max_body, max_body_is_default);
          }
        }
      }
      if let (Some(slot), Some(hdrs)) = (redirect_target, hop_headers_for_cache)
        && let Ok(mut g) = slot.lock()
      {
        *g = Some(RedirectedCacheTarget::from_final_url(saved_url.as_deref(), resp.url.as_str(), init.method.clone(), hdrs));
      }
      return hop_ctx.finalize(resp, init.method, saved_url, max_body, max_body_is_default);
    }
  }
  http_verbs!(get => "GET", delete => "DELETE", post => "POST", put => "PUT", patch => "PATCH", head => "HEAD", options => "OPTIONS");
}
enum RedirectStep {
  Follow(Url, bool),
  Return(HttpResponse),
}
pub(crate) fn check_abort(sig: Option<&AbortSignal>) -> Result<(), HttpError> {
  sig.filter(|s| s.is_aborted()).map_or(Ok(()), |s| Err(HttpError::aborted(s.reason().unwrap_or_else(|| "request aborted".into()))))
}
#[cold]
async fn resolve_redirect_hop(
  cur_url: &Url, (init, mut header_replay): (&mut FetchInit, Option<&mut HeaderReplay>), (redirect_mode, max_redirects, hops): (RedirectMode, usize, usize), body_backup: Option<RequestBody>,
  resp: HttpResponse, hop_ctx: HopCtx<'_>, previous: &mut Vec<Url>,
) -> Result<RedirectStep, HttpError> {
  let rerr = |m: String| HttpError::redirect_error(init.method.as_ref(), cur_url.as_str(), m);
  let raw_loc = resp.headers.get("location").unwrap_or_default();
  bail_if!(redirect_mode == RedirectMode::Error, (resp.cancel(), Err(rerr(format!("redirect blocked (status {}, location {})", resp.status, sanitize_url(raw_loc))))).1);
  bail_if!(redirect_mode != RedirectMode::Follow, Ok(RedirectStep::Return(resp)));
  bail_if!(hops >= max_redirects, (resp.cancel(), Err(rerr(format!("exceeded maximum redirects ({max_redirects})")))).1);
  let next_url = cur_url.join(raw_loc).map_err(|e| (resp.cancel(), rerr(format!("invalid Location '{}': {e}", sanitize_url(raw_loc)))).1)?;
  ensure!(matches!(next_url.scheme(), "http" | "https"), (resp.cancel(), rerr(format!("disallowed redirect scheme: {}", next_url.scheme()))).1);
  ensure!(!(cur_url.scheme().eq_ignore_ascii_case("https") && next_url.scheme().eq_ignore_ascii_case("http")), (resp.cancel(), rerr("HTTPS to HTTP downgrade redirect blocked".into())).1);
  let same_host = cur_url.host_str().zip(next_url.host_str()).map_or(cur_url.host_str().is_none() && next_url.host_str().is_none(), |(a, b)| a.eq_ignore_ascii_case(b));
  let origin_changed = !same_host || cur_url.port_or_known_default() != next_url.port_or_known_default() || !cur_url.scheme().eq_ignore_ascii_case(next_url.scheme());
  ensure!(!(origin_changed && init.unix_socket.is_some()), (resp.cancel(), rerr("cross-origin redirect from unix_socket is blocked".into())).1);
  if origin_changed {
    init.pinned_addrs = None;
    HeaderReplay::strip(header_replay.as_deref_mut(), &mut init.headers, HeaderStripKind::CrossOrigin);
  }
  if hop_ctx.cache_injected_validators {
    HeaderReplay::strip(header_replay.as_deref_mut(), &mut init.headers, HeaderStripKind::CacheValidators);
  }
  if let Some(hook) = hop_ctx.on_redirect {
    previous.push(cur_url.clone());
    match hook(RedirectHop { status: resp.status, hop: hops + 1, from: cur_url.clone(), to: next_url.clone(), previous: previous.clone(), headers: resp.headers.clone() }).await {
      Ok(action) if action.stop => return Ok(RedirectStep::Return(resp)),
      Ok(action) if action.pinned_addrs.is_some() => init.pinned_addrs = action.pinned_addrs,
      Ok(_) => {}
      Err(e) => return (resp.cancel(), Err(e)).1,
    }
  }
  let downgrade = (resp.status == 303 && init.method != "HEAD") || (matches!(resp.status, 301 | 302) && init.method == "POST");
  let strip_body = downgrade || resp.status == 303;
  resp.cancel();
  if strip_body {
    downgrade.then(|| init.method = "GET".into());
    init.body = RequestBody::Empty;
    HeaderReplay::strip(header_replay, &mut init.headers, HeaderStripKind::Body);
  } else {
    init.body = body_backup.ok_or_else(|| rerr("cannot replay streaming body across redirect".into()))?;
  }
  Ok(RedirectStep::Follow(next_url, origin_changed))
}
pub struct RequestBuilder<'a> {
  http: &'a Http,
  method: Cow<'static, str>,
  url: String,
  req: RequestConfig,
  build_err: Option<HttpError>,
}
macro_rules! forward_req {
  (one: [$($f:ident: $t:ty),*]; two: [$($f2:ident),*]; body_res: [$($(#[$m:meta])* $bf:ident),*]) => {
    $(pub fn $f(mut self, v: $t) -> Self { self.req = self.req.$f(v); self })*
    $(pub fn $f2(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.req = self.req.$f2(k, v); self })*
    $($(#[$m])* pub fn $bf<T: Serialize + ?Sized>(mut self, v: &T) -> Self { match RequestBody::$bf(v) { Ok(b) => self.req.body = b, Err(e) => { self.build_err.get_or_insert(e); } } self })*
  };
}
impl RequestBuilder<'_> {
  forward_req!(
    one: [
      omit_header: impl Into<String>, headers: HeaderPatch, body: impl Into<RequestBody>, user_agent: impl Into<String>,
      timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, read_timeout: u64,
      timeout_duration: Duration, connect_timeout_duration: Duration, headers_timeout_duration: Duration, body_timeout_duration: Duration, read_timeout_duration: Duration,
      pool_idle_timeout: u64, pool_idle_timeout_duration: Duration, pool_max_idle_per_host: usize,
      redirect: RedirectMode, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool,
      max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig,
      block_private_ips: bool, allow_loopback: bool, https_only: bool, http_version: HttpVersionPolicy,
      http2_initial_stream_window_size: u32, http2_initial_connection_window_size: u32, http2_max_frame_size: u32, http2_keep_alive_interval: u64, http2_keep_alive_interval_duration: Duration,
      unix_socket: impl Into<String>, file_root: impl Into<String>, allow_data_urls: bool,
      local_address: IpAddr, tcp_nodelay: bool, tcp_keepalive: TcpKeepaliveConfig, capture_trailers: bool, capture_timing: bool, expect_continue: bool, expect_continue_timeout: u64, expect_continue_timeout_duration: Duration, dns_resolver: Arc<dyn DnsResolver>,
      cache: CacheConfig, cache_store: Arc<dyn HttpCacheStore>, cache_mode: CacheMode,
      signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook, on_informational: InformationalHook, multipart: crate::multipart::Form
    ];
    two: [header, append_header, param];
    body_res: [#[cfg(feature = "json")] json, postcard, form]
  );
  http_version_setters!();
  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, pairs: I) -> Self {
    (self.req = self.req.params(pairs), self).1
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    (self.req = self.req.form_pairs(p), self).1
  }
  pub fn try_clone(&self) -> Option<Self> {
    Some(Self { http: self.http, method: self.method.clone(), url: self.url.clone(), req: self.req.try_clone()?, build_err: self.build_err.clone() })
  }
  fn with_err(mut self, msg: &str) -> Self {
    (self.build_err = self.build_err.or_else(|| Some(HttpError::config_error(msg))), self).1
  }
  pub fn bearer_auth(self, tok: impl AsRef<str>) -> Self {
    if is_valid_http_field_value(tok.as_ref()) { self.header("authorization", format!("Bearer {}", tok.as_ref())) } else { self.with_err("invalid bearer token") }
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(self, u: U, p: Option<P>) -> Self {
    if u.as_ref().contains(':') { self.with_err("basic auth username must not contain ':'") } else { self.header("authorization", encode_basic_auth(u.as_ref(), p.as_ref().map_or("", AsRef::as_ref))) }
  }
  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Self {
    match self.req.query(v) {
      Ok(r) => self.req = r,
      Err(e) => (self.req, self.build_err) = (RequestConfig::default(), self.build_err.or(Some(e))),
    }
    self
  }
  pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
    self.build_err.take().map_or(Ok(()), Err)?;
    self.http.request_inner(&self.url, self.method, self.req).await
  }
}
