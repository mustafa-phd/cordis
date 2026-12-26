use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::{AbortSignal, AsyncCascadeMode, Context, CoreError, EffectOutput, EventKey};
use serde::Serialize;
use url::Url;

use crate::body::{HttpRequestMeta, HttpResponse, RequestBody, maybe_decompress_response};
use crate::error::{ConfigValidationError, HttpError, HttpErrorCode};
use crate::headers::{HeaderPatch, HttpHeaders, is_valid_http_field_value};
use crate::proxy::{CompiledProxy, ProxyConfig, encode_basic_auth};
use crate::retry::{ResolvedRetryPolicy, RetryBudget, RetryBudgetConfig, RetryConfig, compute_backoff_delay, parse_retry_after, resolve_retry_policy};
use crate::security::{HttpTlsConfig, SSRF_BLOCKED_PREFIX};
use crate::settings::{
  AUTO_ACCEPT_ENCODING, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, DEFAULT_MAX_REDIRECTS, HttpConfig, RedirectHook, RedirectHop, RedirectMode, RequestConfig,
  validate_http_config_non_tls, validate_tls,
};
use crate::transport::{FetchInit, HttpTransport, default_transport};
use crate::url::{check_redirect_scheme, normalize_method, resolve_url_with_base, sanitize_parsed_url, sanitize_parsed_url_owned, sanitize_url};
#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn set_auto_accept_encoding(h: &mut HttpHeaders) {
  h.set_ntex_header(ntex::http::header::ACCEPT_ENCODING, ntex::http::header::HeaderValue::from_static(AUTO_ACCEPT_ENCODING))
}

#[cfg(target_arch = "wasm32")]
#[inline]
fn set_auto_accept_encoding(h: &mut HttpHeaders) {
  h.set_str("accept-encoding", AUTO_ACCEPT_ENCODING)
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn has_ae_or_range(h: &HttpHeaders) -> bool {
  h.contains_ntex(&ntex::http::header::ACCEPT_ENCODING) || h.contains_ntex(&ntex::http::header::RANGE)
}

#[cfg(target_arch = "wasm32")]
#[inline]
fn has_ae_or_range(h: &HttpHeaders) -> bool {
  h.contains("accept-encoding") || h.contains("range")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BudgetKeyRef<'a>(crate::AsciiStr<'a>, Option<u16>);
#[derive(Debug, Clone)]
struct BudgetKey(String, Option<u16>);
impl BudgetKey {
  fn as_ref(&self) -> BudgetKeyRef<'_> {
    BudgetKeyRef(crate::AsciiStr(&self.0), self.1)
  }
}
crate::impl_key_lookup!(BudgetLookup, as_budget_ref, BudgetKey, BudgetKeyRef<'_>);

pub struct HttpFetchPayload {
  pub url: Url,
  pub init: Mutex<FetchInit>,
  pub config: HttpConfig,
}
impl HttpFetchPayload {
  pub fn init(&self) -> FetchInit {
    self.init.lock().map(|g| g.clone()).unwrap_or_default()
  }

  pub fn take_init(&self) -> FetchInit {
    self.init.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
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
  auto_dec: bool,
  retry_policy: Option<Arc<ResolvedRetryPolicy>>,
  tls: Option<Arc<HttpTlsConfig>>,
  proxy: Option<Arc<CompiledProxy>>,
  resolve_overrides: Option<Arc<HashMap<String, Vec<SocketAddr>>>>,
}
impl CompiledConfig {
  fn compile(config: HttpConfig) -> Result<Arc<Self>, ConfigValidationError> {
    let (parsed_base_url, proxy) = validate_http_config_non_tls(&config)?;
    if let Some(t) = config.tls.as_ref() {
      validate_tls(t)?;
    }
    let mut headers_raw = HttpHeaders::new();
    config.headers.apply_to(&mut headers_raw);
    let mut headers_auto_dec = headers_raw.clone();
    let auto_dec = config.effective_auto_decompress() && !has_ae_or_range(&headers_auto_dec);
    if auto_dec {
      set_auto_accept_encoding(&mut headers_auto_dec);
    }
    let retry_policy = config.retry.as_ref().filter(|r| r.max_retries.unwrap_or(0) > 0).map(|r| Arc::new(resolve_retry_policy(r)));
    let tls = config.tls.clone().map(Arc::new);
    let resolve_overrides = (!config.resolve_overrides.is_empty()).then(|| Arc::new(config.resolve_overrides.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()));
    Ok(Arc::new(Self { config, parsed_base_url, headers_raw, headers_auto_dec, auto_dec, retry_policy, tls, proxy, resolve_overrides }))
  }
}

const RETRY_BUDGET_CACHE_CAP: usize = 256;

struct HttpShared {
  transport: Arc<dyn HttpTransport>,
  retry_budgets: Mutex<cordis_core::LruCache<BudgetKey, RetryBudget>>,
}
impl HttpShared {
  fn new(transport: Arc<dyn HttpTransport>) -> Self {
    Self { transport, retry_budgets: Mutex::new(cordis_core::LruCache::with_capacity(RETRY_BUDGET_CACHE_CAP)) }
  }

  fn with_budget<R>(&self, host: &str, port: Option<u16>, cfg: RetryBudgetConfig, f: impl FnOnce(&mut RetryBudget) -> R) -> Option<R> {
    let key_ref = BudgetKeyRef(crate::AsciiStr(host), port);
    let mut guard = self.retry_budgets.lock().ok()?;
    if let Some(b) = guard.get_mut(&key_ref as &dyn BudgetLookup)
      && b.config() == cfg
    {
      return Some(f(b));
    }
    let mut b = RetryBudget::new(cfg);
    let out = f(&mut b);
    guard.insert(BudgetKey(host.to_ascii_lowercase(), port), b);
    Some(out)
  }
}

#[derive(Clone)]
pub struct Http {
  ctx: Context,
  config: HttpConfig,
  compiled: Result<Arc<CompiledConfig>, ConfigValidationError>,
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
struct HopPolicy {
  redirect_mode: RedirectMode,
  max_redirects: usize,
  max_body: Option<usize>,
  max_ratio: Option<usize>,
  auto_dec: bool,
  https_only: bool,
}

struct HopCtx {
  proxy: Option<Arc<CompiledProxy>>,
  resolve_overrides: Option<Arc<HashMap<String, Vec<SocketAddr>>>>,
  on_redirect: Option<RedirectHook>,
  policy: HopPolicy,
}

macro_rules! http_verbs {
  ($($f:ident => $m:literal),*) => { $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { RequestBuilder { http: self, method: Cow::Borrowed($m), url: url.into(), req: RequestConfig::default(), build_err: None } })* };
}
impl Http {
  pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
    Self::register_with_transport(ctx, config, default_transport())
  }

  pub fn register_with_transport(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    Self::register_inner(ctx, config, transport)
  }

  pub fn config(&self) -> &HttpConfig {
    &self.config
  }

  pub fn for_context(&self, ctx: &Context) -> Self {
    Self::compile_with(ctx.clone(), self.config.clone(), Arc::clone(&self.shared))
  }

  pub fn extend(&self, overrides: HttpConfig) -> Self {
    Self::compile_with(self.ctx.clone(), self.config.merge(&overrides), Arc::clone(&self.shared))
  }

  pub fn resolve_config(&self, ov: Option<&HttpConfig>) -> HttpConfig {
    let m = cordis_core::Service::resolve_intercept(self, &self.ctx);
    ov.map_or(m.clone(), |o| m.merge(o))
  }

  pub fn request_builder(&self, method: impl Into<String>, url: impl Into<String>) -> RequestBuilder<'_> {
    RequestBuilder { http: self, method: Cow::Owned(normalize_method(method.into())), url: url.into(), req: RequestConfig::default(), build_err: None }
  }

  fn compile_with(ctx: Context, config: HttpConfig, shared: Arc<HttpShared>) -> Self {
    let mut out = Self { ctx, config, compiled: Err(ConfigValidationError { path: String::new(), message: String::new() }), shared };
    out.compiled = CompiledConfig::compile(cordis_core::Service::resolve_intercept(&out, &out.ctx));
    out
  }

  fn register_inner(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    let svc = Self::compile_with(ctx.clone(), config, Arc::new(HttpShared::new(Arc::clone(&transport))));
    if let Some(err) = &svc.compiled.as_ref().err() {
      return Err(CoreError::custom(err.to_string()));
    }
    ctx.provide_named(<Self as cordis_core::Service>::NAME, Arc::new(svc.clone()))?;
    ctx.fiber().effect(
      move || {
        let t = Arc::clone(&transport);
        Ok(EffectOutput::async_disposer(move || {
          let t = Arc::clone(&t);
          Box::pin(async move {
            t.close_async().await;
            Ok(())
          })
        }))
      },
      Some("ctx.std.http.transport"),
    )?;
    Ok(svc)
  }

  fn resolve_fast_overlay(base: &CompiledConfig, ov: &HttpConfig) -> Result<Option<(HttpHeaders, bool)>, HttpError> {
    bail_if!(ov.base_url.is_some() || ov.proxy.is_some() || ov.tls.is_some() || ov.retry.is_some() || !ov.resolve_overrides.is_empty(), Ok(None));
    let touches = ov.headers.validate_for_overlay().map_err(|(name, msg)| HttpError::config_error(format!("headers.{name}: {msg}")))?;
    let eff_auto_dec = ov.auto_decompress.unwrap_or_else(|| base.config.effective_auto_decompress());
    if eff_auto_dec == base.config.effective_auto_decompress() {
      bail_if!(ov.headers.is_empty(), Ok(Some((base.headers_auto_dec.clone(), base.auto_dec))));
      if !touches {
        let mut hdrs = base.headers_auto_dec.clone();
        ov.headers.apply_one_shot_to(&mut hdrs);
        return Ok(Some((hdrs, base.auto_dec)));
      }
    }
    let mut hdrs = base.headers_raw.clone();
    ov.headers.apply_one_shot_to(&mut hdrs);
    let auto_dec = eff_auto_dec && !has_ae_or_range(&hdrs);
    if auto_dec {
      set_auto_accept_encoding(&mut hdrs);
    }
    Ok(Some((hdrs, auto_dec)))
  }

  fn resolve_compiled(&self, ov: HttpConfig) -> Result<Arc<CompiledConfig>, HttpError> {
    match &self.compiled {
      Ok(base) if ov.is_empty() => Ok(Arc::clone(base)),
      Ok(base) => CompiledConfig::compile(base.config.merge(&ov)).map_err(|e| HttpError::config_error(e.to_string())),
      Err(err) if ov.is_empty() => Err(HttpError::config_error(err.to_string())),
      Err(_) => CompiledConfig::compile(cordis_core::Service::resolve_intercept(self, &self.ctx).merge(&ov)).map_err(|e| HttpError::config_error(e.to_string())),
    }
  }
  pub async fn request(&self, url: &str, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    enum CompiledRef<'a> {
      Borrowed(&'a CompiledConfig),
      Owned(Arc<CompiledConfig>),
    }
    let method = req_cfg.method.take().map_or_else(|| "GET".to_owned(), normalize_method);
    let mut body = std::mem::take(&mut req_cfg.body);
    if req_cfg.config.redirect.is_none() && req_cfg.redirect != RedirectMode::Follow {
      req_cfg.config.redirect = Some(req_cfg.redirect);
    }
    if req_cfg.block_private_ips {
      req_cfg.config.block_private_ips.get_or_insert(true);
    }
    if req_cfg.allow_loopback {
      req_cfg.config.allow_loopback.get_or_insert(true);
    }
    if let Some(v) = req_cfg.https_only {
      req_cfg.config.https_only.get_or_insert(v);
    }
    let has_fetch_hooks = self.ctx.has_hooks_of::<HttpFetchEvent>();
    let (compiled_ref, ov_cfg, mut base_headers, auto_dec) = if !has_fetch_hooks && let Ok(base) = &self.compiled {
      if req_cfg.config.is_empty() {
        (CompiledRef::Borrowed(base.as_ref()), None, base.headers_auto_dec.clone(), base.auto_dec)
      } else if let Some((hdrs, ad)) = Self::resolve_fast_overlay(base, &req_cfg.config)? {
        (CompiledRef::Borrowed(base.as_ref()), Some(req_cfg.config), hdrs, ad)
      } else {
        let owned = self.resolve_compiled(req_cfg.config)?;
        let (hdrs, ad) = (owned.headers_auto_dec.clone(), owned.auto_dec);
        (CompiledRef::Owned(owned), None, hdrs, ad)
      }
    } else {
      let owned = self.resolve_compiled(req_cfg.config)?;
      let (hdrs, ad) = (owned.headers_auto_dec.clone(), owned.auto_dec);
      (CompiledRef::Owned(owned), None, hdrs, ad)
    };
    let base_compiled = match &compiled_ref {
      CompiledRef::Borrowed(b) => *b,
      CompiledRef::Owned(o) => o.as_ref(),
    };
    let (eff_base, ov_ref) = (&base_compiled.config, ov_cfg.as_ref());
    let target = resolve_url_with_base(url, base_compiled.parsed_base_url.as_ref(), &req_cfg.params)?;
    check_abort(req_cfg.signal.as_ref())?;
    if let Some(ct) = body.default_content_type() {
      #[cfg(not(target_arch = "wasm32"))]
      if !base_headers.contains_ntex(&ntex::http::header::CONTENT_TYPE)
        && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(ct.as_bytes())
      {
        base_headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, hv);
      }
      #[cfg(target_arch = "wasm32")]
      if !base_headers.contains("content-type") {
        base_headers.set_str("content-type", ct);
      }
    }
    let stream_cl = match &body {
      RequestBody::Stream { content_length, .. } => *content_length,
      #[cfg(not(target_arch = "wasm32"))]
      RequestBody::NativeStream { content_length, .. } => *content_length,
      _ => None,
    };
    if let Some(len) = stream_cl {
      #[cfg(not(target_arch = "wasm32"))]
      if !base_headers.contains_ntex(&ntex::http::header::CONTENT_LENGTH)
        && !base_headers.contains_ntex(&ntex::http::header::TRANSFER_ENCODING)
        && let Ok(hv) = ntex::http::header::HeaderValue::from_shared(len.to_string())
      {
        base_headers.set_ntex_header(ntex::http::header::CONTENT_LENGTH, hv);
      }
      #[cfg(target_arch = "wasm32")]
      if !base_headers.contains("content-length") && !base_headers.contains("transfer-encoding") {
        base_headers.set("content-length", len.to_string());
      }
    }
    macro_rules! eff {
      ($f:ident) => {
        ov_ref.and_then(|o| o.$f).or(eff_base.$f)
      };
    }
    let eff_timeout = eff!(timeout);
    let policy = HopPolicy {
      redirect_mode: eff!(redirect).unwrap_or(RedirectMode::Follow),
      max_redirects: eff!(max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS),
      max_body: eff!(max_body_bytes).map_or(Some(DEFAULT_MAX_BODY_BYTES), |n| (n > 0).then_some(n)),
      max_ratio: eff!(max_decompression_ratio).map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n)),
      auto_dec,
      https_only: eff!(https_only).unwrap_or(false),
    };
    let max_retries = base_compiled.retry_policy.as_ref().filter(|p| p.allows_method(&method) && body.is_replayable()).map_or(0, |p| p.max_retries);
    let active_sig = req_cfg.signal.as_ref();
    #[cfg(not(target_arch = "wasm32"))]
    let deadline = eff_timeout.filter(|&ms| ms > 0).map(|ms| (tokio::time::Instant::now() + Duration::from_millis(ms), ms));
    #[cfg(not(target_arch = "wasm32"))]
    let req_method = deadline.is_some().then(|| method.clone());
    let budget_cfg = base_compiled.retry_policy.as_ref().and_then(|p| p.budget);
    let (budget_host, budget_port) = (target.host_str().unwrap_or(""), target.port_or_known_default());
    if let Some(cfg) = budget_cfg {
      self.shared.with_budget(budget_host, budget_port, cfg, RetryBudget::deposit);
    }
    let mut base_init = Some(FetchInit {
      method,
      headers: base_headers,
      body: RequestBody::Empty,
      keep_alive: Some(eff!(keep_alive).unwrap_or(true)),
      pool_idle_timeout: eff!(pool_idle_timeout),
      pool_max_idle_per_host: eff!(pool_max_idle_per_host),
      redirect: policy.redirect_mode,
      max_redirects: Some(policy.max_redirects),
      connect_timeout: eff!(connect_timeout).or(eff_timeout),
      headers_timeout: eff!(headers_timeout).or(eff_timeout),
      body_timeout: eff!(body_timeout).or(eff_timeout),
      max_body_bytes: policy.max_body,
      signal: active_sig.cloned(),
      pinned_addrs: req_cfg.pinned_addrs.take(),
      block_private_ips: eff!(block_private_ips).unwrap_or(false),
      allow_loopback: eff!(allow_loopback).unwrap_or(false),
      tls: base_compiled.tls.clone(),
      proxy: None,
    });
    let hop_ctx = HopCtx { proxy: base_compiled.proxy.clone(), resolve_overrides: base_compiled.resolve_overrides.clone(), on_redirect: req_cfg.on_redirect.take(), policy };
    let run_attempts = async {
      let mut attempt = 0u32;
      loop {
        check_abort(active_sig)?;
        let is_last = attempt >= max_retries;
        let attempt_body = if is_last { std::mem::take(&mut body) } else { body.try_clone_replayable().ok_or_else(|| HttpError::config_error("cannot replay non-buffered body on retry"))? };
        let res = if !has_fetch_hooks && !is_last {
          let base_ref = base_init.as_ref().ok_or_else(|| HttpError::config_error("request state exhausted"))?;
          self.run_fetch_hops(Cow::Borrowed(&target), HopState::Borrowed { base: base_ref, body: Some(attempt_body) }, &hop_ctx).await
        } else {
          let mut init = if is_last { base_init.take() } else { base_init.clone() }.ok_or_else(|| HttpError::config_error("request state exhausted"))?;
          init.body = attempt_body;
          self.fetch_single_attempt(&target, init, eff_base, &hop_ctx, has_fetch_hooks).await
        };
        let Some(p) = base_compiled.retry_policy.as_ref().filter(|_| !is_last) else { return res };
        bail_if!(!p.should_retry(&res) || budget_cfg.is_some_and(|cfg| !self.shared.with_budget(budget_host, budget_port, cfg, RetryBudget::withdraw).unwrap_or(true)), res);
        let wait = match &res {
          Ok(resp) => {
            #[cfg(not(target_arch = "wasm32"))]
            let ra_hdr = resp.headers.get_ntex_first(&ntex::http::header::RETRY_AFTER);
            #[cfg(target_arch = "wasm32")]
            let ra_hdr = resp.headers.get("retry-after");
            let ra = ra_hdr.and_then(parse_retry_after).map(|d| d.min(p.max_delay));
            resp.cancel();
            ra.unwrap_or_else(|| compute_backoff_delay(p, attempt))
          }
          Err(_) => compute_backoff_delay(p, attempt),
        };
        check_abort(active_sig)?;
        sleep_with_abort(wait, active_sig).await?;
        attempt += 1;
      }
    };
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((dl, ms)) = deadline {
      let resp = tokio::time::timeout_at(dl, run_attempts).await.map_err(|_| HttpError::timeout(req_method.as_deref().unwrap_or("GET"), target.as_str(), ms))??;
      if resp.body.is_streaming() {
        resp.body.wrap_deadline(dl, ms, req_method.unwrap_or_else(|| "GET".to_owned()), sanitize_parsed_url_owned(target));
      }
      return Ok(resp);
    }
    run_attempts.await
  }
  async fn fetch_single_attempt(&self, initial_url: &Url, base_init: FetchInit, eff: &HttpConfig, hop_ctx: &HopCtx, has_fetch_hooks: bool) -> Result<HttpResponse, HttpError> {
    if !has_fetch_hooks {
      return self.run_fetch_hops(Cow::Borrowed(initial_url), HopState::Owned(base_init), hop_ctx).await;
    }
    let payload = Arc::new(HttpFetchPayload { url: initial_url.clone(), init: Mutex::new(base_init), config: eff.clone() });
    let (p_in, http, ctx_c) = (
      Arc::clone(&payload),
      self.clone(),
      Arc::new(HopCtx { proxy: hop_ctx.proxy.clone(), resolve_overrides: hop_ctx.resolve_overrides.clone(), on_redirect: hop_ctx.on_redirect.clone(), policy: hop_ctx.policy }),
    );
    self
      .ctx
      .cascade_async::<HttpFetchEvent, _>(payload, move || Box::pin(async move { Ok(http.run_fetch_hops(Cow::Owned(p_in.url.clone()), HopState::Owned(p_in.take_init()), &ctx_c).await) }))
      .await
      .map_err(|e| HttpError::simple(HttpErrorCode::NetworkError, e.to_string()))?
  }
  async fn run_fetch_hops<'a>(&self, mut cur_url: Cow<'a, Url>, mut init: HopState<'a>, hop_ctx: &HopCtx) -> Result<HttpResponse, HttpError> {
    let p = hop_ctx.policy;
    let (hop_sig, mut custom_proxy) = match &mut init {
      HopState::Owned(i) => (i.signal.take(), i.proxy.take()),
      HopState::Borrowed { base, .. } => (base.signal.clone(), base.proxy.clone()),
    };
    let (redirect_mode, max_redirects, max_body) = (init.as_ref().redirect, init.as_ref().max_redirects.unwrap_or(p.max_redirects), init.as_ref().max_body_bytes);
    let (mut hops, mut previous) = (0usize, Vec::new());
    loop {
      check_abort(hop_sig.as_ref())?;
      let can_follow = redirect_mode == RedirectMode::Follow && hops < max_redirects;
      ensure!(
        matches!(cur_url.scheme(), "http" | "https"),
        HttpError::config_error(if init.as_ref().block_private_ips {
          format!("{SSRF_BLOCKED_PREFIX} disallowed scheme '{}'", cur_url.scheme())
        } else {
          format!("unsupported URL scheme '{}'", cur_url.scheme())
        })
      );
      ensure!(!p.https_only || cur_url.scheme().eq_ignore_ascii_case("https"), HttpError::config_error(format!("HTTPS required by https_only policy (got scheme '{}')", cur_url.scheme())));
      let (body_backup, mut hop_init) = match &mut init {
        HopState::Owned(i) => {
          let backup = can_follow.then(|| i.body.try_clone_replayable()).flatten();
          let req_body = std::mem::take(&mut i.body);
          let hop_init = if can_follow {
            FetchInit { body: req_body, ..i.clone() }
          } else {
            let saved_method = i.method.clone();
            let mut taken = std::mem::take(i);
            (taken.body, i.method) = (req_body, saved_method);
            taken
          };
          (backup, hop_init)
        }
        HopState::Borrowed { base, body } => {
          let req_body = body.take().unwrap_or_default();
          (can_follow.then(|| req_body.try_clone_replayable()).flatten(), FetchInit { body: req_body, ..(*base).clone() })
        }
      };
      hop_init.signal = hop_sig.clone();
      hop_init.proxy = custom_proxy.clone().or_else(|| hop_ctx.proxy.as_deref().and_then(|pr| pr.resolve_for(cur_url.as_ref())));
      if hop_init.pinned_addrs.is_none()
        && let Some(overrides) = hop_ctx.resolve_overrides.as_deref()
        && let Some(host) = cur_url.host_str()
      {
        let addrs = if host.bytes().any(|b| b.is_ascii_uppercase()) { overrides.get(host.to_ascii_lowercase().as_str()) } else { overrides.get(host) };
        if let Some(addrs) = addrs {
          let default_port = cur_url.port_or_known_default().unwrap_or(80);
          hop_init.pinned_addrs = Some(addrs.iter().map(|&sa| if sa.port() == 0 { SocketAddr::new(sa.ip(), default_port) } else { sa }).collect());
        }
      }
      let resp = self.shared.transport.fetch(cur_url.as_ref().clone(), hop_init).await?;
      if is_redirect_response(&resp) {
        let mut owned_init = init.into_owned();
        match resolve_redirect_hop(cur_url.as_ref(), &mut owned_init, (redirect_mode, max_redirects, hops), body_backup, resp, hop_ctx, &mut previous).await? {
          RedirectStep::Follow(next_url, origin_changed) => {
            if origin_changed {
              custom_proxy = None;
            }
            (init, cur_url, hops) = (HopState::Owned(owned_init), Cow::Owned(next_url), hops + 1);
            continue;
          }
          RedirectStep::Return(resp) => return finalize_response(resp, owned_init.method, sanitize_url_cow(cur_url), max_body, p),
        }
      }
      return finalize_response(resp, init.take_method(), sanitize_url_cow(cur_url), max_body, p);
    }
  }
  http_verbs!(get => "GET", delete => "DELETE", post => "POST", put => "PUT", patch => "PATCH", head => "HEAD", options => "OPTIONS");
}

#[allow(clippy::large_enum_variant)]
enum HopState<'a> {
  Borrowed { base: &'a FetchInit, body: Option<RequestBody> },
  Owned(FetchInit),
}
impl HopState<'_> {
  #[inline]
  fn as_ref(&self) -> &FetchInit {
    match self {
      Self::Borrowed { base, .. } => base,
      Self::Owned(i) => i,
    }
  }

  fn into_owned(self) -> FetchInit {
    match self {
      Self::Owned(i) => i,
      Self::Borrowed { base, .. } => FetchInit { signal: None, proxy: None, ..base.clone() },
    }
  }

  fn take_method(self) -> String {
    match self {
      Self::Owned(i) => i.method,
      Self::Borrowed { base, .. } => base.method.clone(),
    }
  }
}

enum RedirectStep {
  Follow(Url, bool),
  Return(HttpResponse),
}
fn sanitize_url_cow(url: Cow<'_, Url>) -> String {
  match url {
    Cow::Borrowed(u) => sanitize_parsed_url(u),
    Cow::Owned(u) => sanitize_parsed_url_owned(u),
  }
}

#[inline]
fn is_redirect_response(resp: &HttpResponse) -> bool {
  bail_if!(!matches!(resp.status, 301 | 302 | 303 | 307 | 308), false);
  #[cfg(not(target_arch = "wasm32"))]
  {
    resp.headers.contains_ntex(&ntex::http::header::LOCATION)
  }
  #[cfg(target_arch = "wasm32")]
  {
    resp.headers.contains("location")
  }
}

fn finalize_response(resp: HttpResponse, method: String, url: String, max_body: Option<usize>, policy: HopPolicy) -> Result<HttpResponse, HttpError> {
  let mut resp = resp.with_meta(HttpRequestMeta { method, url });
  resp.body.set_max_body_bytes(max_body);
  if policy.auto_dec { maybe_decompress_response(resp, max_body, policy.max_ratio) } else { Ok(resp) }
}

fn check_abort(sig: Option<&AbortSignal>) -> Result<(), HttpError> {
  if let Some(s) = sig
    && s.is_aborted()
  {
    return Err(HttpError::aborted(s.reason().unwrap_or_else(|| "aborted".into())));
  }
  Ok(())
}

async fn resolve_redirect_hop(
  cur_url: &Url, init: &mut FetchInit, (redirect_mode, max_redirects, hops): (RedirectMode, usize, usize), body_backup: Option<RequestBody>, resp: HttpResponse, hop_ctx: &HopCtx,
  previous: &mut Vec<Url>,
) -> Result<RedirectStep, HttpError> {
  let rerr = |m: String| HttpError::redirect_error(&init.method, cur_url.as_str(), m);
  if redirect_mode == RedirectMode::Error {
    let (st, loc) = (resp.status, sanitize_url(resp.headers.get("location").unwrap_or_default()));
    resp.cancel();
    return Err(rerr(format!("redirect blocked (status {st}, location {loc})")));
  }
  bail_if!(redirect_mode != RedirectMode::Follow, Ok(RedirectStep::Return(resp)));
  if hops >= max_redirects {
    resp.cancel();
    return Err(rerr(format!("exceeded maximum redirects ({max_redirects})")));
  }
  let raw_loc = resp.headers.get("location").unwrap_or_default();
  let next_url = cur_url.join(raw_loc).map_err(|e| {
    resp.cancel();
    rerr(format!("invalid Location '{}': {e}", sanitize_url(raw_loc)))
  })?;
  check_redirect_scheme(&init.method, cur_url, &next_url).inspect_err(|_| resp.cancel())?;
  let same_host = match (cur_url.host_str(), next_url.host_str()) {
    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
    (None, None) => true,
    _ => false,
  };
  let origin_changed = !same_host || cur_url.port_or_known_default() != next_url.port_or_known_default() || !cur_url.scheme().eq_ignore_ascii_case(next_url.scheme());
  if origin_changed {
    init.pinned_addrs = None;
    ["authorization", "proxy-authorization", "cookie", "host"].into_iter().for_each(|h| init.headers.remove_discard(h));
  }
  if let Some(hook) = hop_ctx.on_redirect.as_ref() {
    previous.push(cur_url.clone());
    match hook(RedirectHop { status: resp.status, hop: hops + 1, from: cur_url.clone(), to: next_url.clone(), previous: previous.clone(), headers: resp.headers.clone() }).await {
      Ok(action) if action.stop => return Ok(RedirectStep::Return(resp)),
      Ok(action) if action.pinned_addrs.is_some() => init.pinned_addrs = action.pinned_addrs,
      Ok(_) => {}
      Err(e) => {
        resp.cancel();
        return Err(e);
      }
    }
  }
  let downgrade = (resp.status == 303 && init.method != "HEAD") || (matches!(resp.status, 301 | 302) && init.method == "POST");
  let strip_body = downgrade || resp.status == 303;
  resp.cancel();
  if strip_body {
    if downgrade {
      init.method = "GET".into();
    }
    init.body = RequestBody::Empty;
    ["content-length", "content-type", "transfer-encoding"].into_iter().for_each(|h| init.headers.remove_discard(h));
  } else {
    init.body = body_backup.ok_or_else(|| rerr("cannot replay streaming body across redirect".into()))?;
  }
  Ok(RedirectStep::Follow(next_url, origin_changed))
}

async fn sleep_with_abort(dur: Duration, sig: Option<&AbortSignal>) -> Result<(), HttpError> {
  bail_if!(dur.is_zero(), Ok(()));
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(s) = sig {
    let (fut, timer) = (s.aborted_with_reason(), tokio::time::sleep(dur));
    futures_util::pin_mut!(fut, timer);
    match futures_util::future::select(timer, fut).await {
      futures_util::future::Either::Left(_) => Ok(()),
      futures_util::future::Either::Right((r, _)) => Err(HttpError::aborted(r)),
    }
  } else {
    tokio::time::sleep(dur).await;
    Ok(())
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (dur, sig);
    Ok(())
  }
}

pub struct RequestBuilder<'a> {
  http: &'a Http,
  method: Cow<'static, str>,
  url: String,
  req: RequestConfig,
  build_err: Option<HttpError>,
}
macro_rules! forward_req {
  (one: [$($f:ident: $t:ty),*]; two: [$($f2:ident),*]) => {
    $(pub fn $f(mut self, v: $t) -> Self { self.req = self.req.$f(v); self })*
    $(pub fn $f2(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.req = self.req.$f2(k, v); self })*
  };
}
impl RequestBuilder<'_> {
  forward_req!(
    one: [
      omit_header: impl Into<String>, headers: HeaderPatch, body: impl Into<RequestBody>, user_agent: impl Into<String>,
      timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64,
      timeout_duration: Duration, connect_timeout_duration: Duration, headers_timeout_duration: Duration, body_timeout_duration: Duration,
      pool_idle_timeout: u64, pool_idle_timeout_duration: Duration, pool_max_idle_per_host: usize,
      redirect: RedirectMode, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool,
      max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig,
      block_private_ips: bool, allow_loopback: bool, https_only: bool, signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook
    ];
    two: [header, append_header, param]
  );
  pub fn try_clone(&self) -> Option<Self> {
    Some(Self { http: self.http, method: self.method.clone(), url: self.url.clone(), req: self.req.try_clone()?, build_err: self.build_err.clone() })
  }

  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, pairs: I) -> Self {
    self.req = self.req.params(pairs);
    self
  }

  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    self.req = self.req.form_pairs(p);
    self
  }

  fn set_body_res(mut self, res: Result<RequestBody, HttpError>) -> Self {
    match res {
      Ok(b) => self.req.body = b,
      Err(e) => {
        self.build_err.get_or_insert(e);
      }
    }
    self
  }

  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::json(v))
  }

  pub fn postcard<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::postcard(v))
  }

  pub fn form<T: Serialize + ?Sized>(self, v: &T) -> Self {
    self.set_body_res(RequestBody::form(v))
  }

  pub fn bearer_auth(mut self, tok: impl AsRef<str>) -> Self {
    if !is_valid_http_field_value(tok.as_ref()) {
      self.build_err.get_or_insert_with(|| HttpError::config_error("invalid bearer token"));
      return self;
    }
    self.header("authorization", format!("Bearer {}", tok.as_ref()))
  }

  pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(mut self, u: U, p: Option<P>) -> Self {
    if u.as_ref().contains(':') {
      self.build_err.get_or_insert_with(|| HttpError::config_error("basic auth username must not contain ':'"));
      return self;
    }
    self.header("authorization", encode_basic_auth(u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)))
  }

  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Self {
    match self.req.query(v) {
      Ok(r) => self.req = r,
      Err(e) => {
        self.req = RequestConfig::default();
        self.build_err.get_or_insert(e);
      }
    }
    self
  }

  pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
    if let Some(err) = self.build_err.take() {
      return Err(err);
    }
    if self.method.as_ref() != "GET" {
      self.req.method = Some(self.method.into_owned());
    }
    self.http.request(&self.url, self.req).await
  }
}
