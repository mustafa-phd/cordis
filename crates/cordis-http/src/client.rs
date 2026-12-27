use crate::body::{HttpRequestMeta, HttpResponse, RequestBody, maybe_decompress_response};
use crate::error::{ConfigValidationError, HttpError, HttpErrorCode};
use crate::headers::{HeaderPatch, HttpHeaders, is_valid_http_field_value};
use crate::proxy::{CompiledProxy, ProxyConfig, encode_basic_auth};
use crate::retry::{ResolvedRetryPolicy, RetryBudgetMap, RetryConfig, compute_backoff_delay, parse_retry_after, resolve_retry_policy};
use crate::security::{HttpTlsConfig, SSRF_BLOCKED_PREFIX};
use crate::settings::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, HttpConfig, RedirectHook, RedirectHop, RedirectMode, RequestConfig, validate_http_config_full};
use crate::transport::{FetchInit, HttpTransport, default_transport};
use crate::url::{resolve_url_with_base, sanitize_parsed_url, sanitize_parsed_url_owned, sanitize_url};
use cordis_core::{AbortSignal, AsyncCascadeMode, Context, CoreError, EffectOutput, EventKey};
use serde::Serialize;
use std::sync::{Arc, Mutex};
use std::{borrow::Cow, collections::HashMap, fmt, net::SocketAddr, time::Duration};
use url::Url;
const DEFAULT_MAX_REDIRECTS: usize = 20;
fn normalize_method(mut s: String) -> String {
  let t = s.trim();
  if t.len() == s.len() { (s.make_ascii_uppercase(), s).1 } else { t.to_ascii_uppercase() }
}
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
    let (parsed_base_url, proxy) = validate_http_config_full(&config)?;
    let mut headers_raw = HttpHeaders::new();
    config.headers.apply_to(&mut headers_raw);
    let mut headers_auto_dec = headers_raw.clone();
    let auto_dec = config.effective_auto_decompress() && !headers_auto_dec.has_ae_or_range();
    auto_dec.then(|| headers_auto_dec.set_auto_accept_encoding());
    let retry_policy = config.retry.as_ref().filter(|r| r.max_retries.unwrap_or(0) > 0).map(|r| Arc::new(resolve_retry_policy(r)));
    let tls = config.tls.clone().map(Arc::new);
    let resolve_overrides = (!config.resolve_overrides.is_empty()).then(|| Arc::new(config.resolve_overrides.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()));
    Ok(Arc::new(Self { config, parsed_base_url, headers_raw, headers_auto_dec, auto_dec, retry_policy, tls, proxy, resolve_overrides }))
  }
}
struct HttpShared {
  transport: Arc<dyn HttpTransport>,
  retry_budgets: RetryBudgetMap,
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
struct HopCtx<'a> {
  base: &'a CompiledConfig,
  ov: Option<&'a HttpConfig>,
  on_redirect: Option<&'a RedirectHook>,
  auto_dec: bool,
}
impl<'a> HopCtx<'a> {
  #[inline(always)]
  fn eff<T: Copy>(&self, f: impl Fn(&HttpConfig) -> Option<T>) -> Option<T> {
    self.ov.and_then(&f).or_else(|| f(&self.base.config))
  }
  #[inline(always)]
  fn max_body(&self) -> Option<usize> {
    self.eff(|c| c.max_body_bytes).map_or(Some(DEFAULT_MAX_BODY_BYTES), |n| (n > 0).then_some(n))
  }
  fn build_init(&self, method: String, headers: HttpHeaders, body: RequestBody, signal: Option<AbortSignal>, pinned_addrs: Option<Vec<SocketAddr>>) -> FetchInit {
    let (to, redirect, max_redirects) = (self.eff(|c| c.timeout), self.eff(|c| c.redirect).unwrap_or(RedirectMode::Follow), Some(self.eff(|c| c.max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS)));
    let mut init = FetchInit { method, headers, body, signal, pinned_addrs, tls: self.base.tls.clone(), redirect, max_redirects, ..FetchInit::default() };
    (init.keep_alive, init.pool_idle_timeout, init.pool_max_idle_per_host) =
      (Some(self.eff(|c| c.keep_alive).unwrap_or(true)), self.eff(|c| c.pool_idle_timeout), self.eff(|c| c.pool_max_idle_per_host));
    (init.connect_timeout, init.headers_timeout, init.body_timeout, init.max_body_bytes) =
      (self.eff(|c| c.connect_timeout).or(to), self.eff(|c| c.headers_timeout).or(to), self.eff(|c| c.body_timeout).or(to), self.max_body());
    (init.block_private_ips, init.allow_loopback) = (self.eff(|c| c.block_private_ips).unwrap_or(false), self.eff(|c| c.allow_loopback).unwrap_or(false));
    init
  }
  fn apply_hop_routing(&self, cur_url: &Url, init: &mut FetchInit, custom_proxy: Option<&crate::proxy::ResolvedProxy>) {
    init.proxy = custom_proxy.cloned().or_else(|| self.base.proxy.as_deref().and_then(|pr| pr.resolve_for(cur_url)));
    if init.pinned_addrs.is_none()
      && let Some(addrs) =
        self.base.resolve_overrides.as_deref().zip(cur_url.host_str()).and_then(|(ov, h)| if h.bytes().any(|b| b.is_ascii_uppercase()) { ov.get(h.to_ascii_lowercase().as_str()) } else { ov.get(h) })
    {
      let dp = cur_url.port_or_known_default().unwrap_or(80);
      init.pinned_addrs = Some(addrs.iter().map(|&sa| if sa.port() == 0 { SocketAddr::new(sa.ip(), dp) } else { sa }).collect());
    }
  }
  fn check_scheme(&self, cur_url: &Url, block_private_ips: bool) -> Result<(), HttpError> {
    let s = cur_url.scheme();
    ensure!(matches!(s, "http" | "https"), HttpError::config_error(if block_private_ips { format!("{SSRF_BLOCKED_PREFIX} disallowed scheme '{s}'") } else { format!("unsupported URL scheme '{s}'") }));
    (ensure!(!self.eff(|c| c.https_only).unwrap_or(false) || s.eq_ignore_ascii_case("https"), HttpError::config_error(format!("HTTPS required by https_only policy (got scheme '{s}')"))), Ok(())).1
  }
  fn finalize(self, resp: HttpResponse, method: String, url: Cow<'_, Url>, max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
    let url = match url {
      Cow::Borrowed(u) => sanitize_parsed_url(u),
      Cow::Owned(u) => sanitize_parsed_url_owned(u),
    };
    let mut resp = resp.with_meta(HttpRequestMeta { method, url });
    resp.body.set_max_body_bytes(max_body);
    if self.auto_dec { maybe_decompress_response(resp, max_body, self.eff(|c| c.max_decompression_ratio).map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n))) } else { Ok(resp) }
  }
}
macro_rules! http_verbs {
  ($($f:ident => $m:literal),*) => { $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { RequestBuilder { http: self, method: Cow::Borrowed($m), url: url.into(), req: RequestConfig::default(), build_err: None } })* };
}
impl Http {
  pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
    Self::register_with_transport(ctx, config, default_transport())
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
  pub fn register_with_transport(ctx: &Context, config: HttpConfig, transport: Arc<dyn HttpTransport>) -> Result<Self, CoreError> {
    let svc = Self::compile_with(ctx.clone(), config, Arc::new(HttpShared { transport: Arc::clone(&transport), retry_budgets: RetryBudgetMap::default() }));
    svc.compiled.as_ref().map_err(|e| CoreError::custom(e.to_string()))?;
    ctx.provide_named(<Self as cordis_core::Service>::NAME, Arc::new(svc.clone()))?;
    ctx.fiber().effect(
      move || {
        let t = Arc::clone(&transport);
        Ok(EffectOutput::async_disposer(move || {
          let t = Arc::clone(&t);
          Box::pin(async move { (t.close_async().await, Ok(())).1 })
        }))
      },
      Some("ctx.std.http.transport"),
    )?;
    Ok(svc)
  }
  fn compile_with(ctx: Context, config: HttpConfig, shared: Arc<HttpShared>) -> Self {
    let mut out = Self { ctx, config, compiled: Err(ConfigValidationError { path: String::new(), message: String::new() }), shared };
    out.compiled = CompiledConfig::compile(cordis_core::Service::resolve_intercept(&out, &out.ctx));
    out
  }
  pub async fn request(&self, url: &str, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let method = req_cfg.method.take().map_or(Cow::Borrowed("GET"), |m| Cow::Owned(normalize_method(m)));
    self.request_inner(url, method, req_cfg).await
  }
  async fn request_inner(&self, url: &str, method: Cow<'static, str>, mut req_cfg: RequestConfig) -> Result<HttpResponse, HttpError> {
    let mut body = std::mem::take(&mut req_cfg.body);
    let c = &mut req_cfg.config;
    (req_cfg.redirect != RedirectMode::Follow).then(|| c.redirect.get_or_insert(req_cfg.redirect));
    req_cfg.block_private_ips.then(|| c.block_private_ips.get_or_insert(true));
    req_cfg.allow_loopback.then(|| c.allow_loopback.get_or_insert(true));
    req_cfg.https_only.into_iter().for_each(|v| {
      c.https_only.get_or_insert(v);
    });
    let has_fetch_hooks = self.ctx.has_hooks_of::<HttpFetchEvent>();
    let fast_res = match (!has_fetch_hooks).then_some(self.compiled.as_ref().ok()).flatten() {
      Some(base) if c.is_empty() => Some((None, base.headers_auto_dec.clone(), base.auto_dec)),
      Some(base) if c.base_url.is_none() && c.proxy.is_none() && c.tls.is_none() && c.retry.is_none() && c.resolve_overrides.is_empty() => {
        let touches = c.headers.validate_for_overlay().map_err(|(name, msg)| HttpError::config_error(format!("headers.{name}: {msg}")))?;
        let eff_auto_dec = c.auto_decompress.unwrap_or_else(|| base.config.effective_auto_decompress());
        let ov_headers = std::mem::take(&mut c.headers);
        let (h, ad) = if eff_auto_dec == base.config.effective_auto_decompress() && (ov_headers.is_empty() || !touches) {
          let mut hdrs = base.headers_auto_dec.clone();
          ((!ov_headers.is_empty()).then(|| ov_headers.apply_one_shot_owned(&mut hdrs)), (hdrs, base.auto_dec)).1
        } else {
          let mut hdrs = base.headers_raw.clone();
          ov_headers.apply_one_shot_owned(&mut hdrs);
          let ad = eff_auto_dec && !hdrs.has_ae_or_range();
          (ad.then(|| hdrs.set_auto_accept_encoding()), (hdrs, ad)).1
        };
        Some(((!c.is_empty()).then(|| std::mem::take(c)), h, ad))
      }
      _ => None,
    };
    let (owned_compiled, ov_cfg, mut base_headers, auto_dec) = match fast_res {
      Some((ov, h, ad)) => (None, ov, h, ad),
      None => {
        let o = match &self.compiled {
          Ok(base) if req_cfg.config.is_empty() => Arc::clone(base),
          Ok(base) => CompiledConfig::compile(base.config.merge(&req_cfg.config)).map_err(|e| HttpError::config_error(e.to_string()))?,
          Err(err) if req_cfg.config.is_empty() => return Err(HttpError::config_error(err.to_string())),
          Err(_) => CompiledConfig::compile(cordis_core::Service::resolve_intercept(self, &self.ctx).merge(&req_cfg.config)).map_err(|e| HttpError::config_error(e.to_string()))?,
        };
        let (h, ad) = (o.headers_auto_dec.clone(), o.auto_dec);
        (Some(o), None, h, ad)
      }
    };
    let base_compiled = owned_compiled.as_deref().map_or_else(|| self.compiled.as_deref().map_err(|e| HttpError::config_error(e.to_string())), Ok)?;
    let target = resolve_url_with_base(url, base_compiled.parsed_base_url.as_ref(), &req_cfg.params)?;
    check_abort(req_cfg.signal.as_ref())?;
    body.default_content_type().into_iter().for_each(|ct| base_headers.set_if_absent("content-type", ct));
    body
      .as_bytes()
      .is_none()
      .then(|| body.content_length())
      .flatten()
      .filter(|_| !base_headers.contains("transfer-encoding"))
      .into_iter()
      .for_each(|l| base_headers.set_if_absent("content-length", &l.to_string()));
    let hop_ctx = HopCtx { base: base_compiled, ov: ov_cfg.as_ref(), on_redirect: req_cfg.on_redirect.as_ref(), auto_dec };
    let max_retries = base_compiled.retry_policy.as_ref().filter(|p| p.allows_method(&method) && body.is_replayable()).map_or(0, |p| p.max_retries);
    let (active_sig, mut pinned_addrs) = (req_cfg.signal.as_ref(), req_cfg.pinned_addrs.take());
    #[cfg(not(target_arch = "wasm32"))]
    let deadline = hop_ctx.eff(|c| c.timeout).filter(|&ms| ms > 0).map(|ms| (tokio::time::Instant::now() + Duration::from_millis(ms), ms));
    let budget_cfg = base_compiled.retry_policy.as_ref().and_then(|p| p.budget);
    budget_cfg.map(|cfg| self.shared.retry_budgets.record(target.host_str().unwrap_or(""), target.port_or_known_default(), cfg, false));
    #[cfg(not(target_arch = "wasm32"))]
    let fast_single = max_retries == 0 && !has_fetch_hooks && deadline.is_none();
    #[cfg(target_arch = "wasm32")]
    let fast_single = max_retries == 0 && !has_fetch_hooks;
    if fast_single {
      return self.run_fast_hop(Cow::Owned(target), method, (base_headers, body), active_sig, pinned_addrs, hop_ctx).await;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let deadline_meta = deadline.map(|(dl, ms)| (dl, ms, method.as_ref().to_owned(), sanitize_parsed_url(&target)));
    let run_attempts = async {
      for attempt in 0..=max_retries {
        check_abort(active_sig)?;
        let is_last = attempt >= max_retries;
        let attempt_body = if is_last { std::mem::take(&mut body) } else { body.try_clone_replayable().ok_or_else(|| HttpError::config_error("cannot replay non-buffered body on retry"))? };
        let h = if is_last { std::mem::take(&mut base_headers) } else { base_headers.clone() };
        let p = if is_last { pinned_addrs.take() } else { pinned_addrs.clone() };
        let res = if has_fetch_hooks {
          let compiled_arc = owned_compiled.as_ref().or(self.compiled.as_ref().ok()).cloned().ok_or_else(|| HttpError::config_error("compiled config missing"))?;
          let init = hop_ctx.build_init(method.as_ref().to_owned(), h, attempt_body, active_sig.cloned(), p);
          let payload = Arc::new(HttpFetchPayload { url: target.clone(), init: Mutex::new(init), config: compiled_arc.config.clone() });
          let (p_in, http, on_redirect) = (Arc::clone(&payload), self.clone(), hop_ctx.on_redirect.cloned());
          let run = move || {
            Box::pin(async move {
              let hc = HopCtx { base: &compiled_arc, ov: None, on_redirect: on_redirect.as_ref(), auto_dec };
              Ok(http.run_fetch_hops(Cow::Owned(p_in.url.clone()), p_in.take_init(), hc, 0, Vec::new()).await)
            }) as _
          };
          self.ctx.cascade_async::<HttpFetchEvent, _>(payload, run).await.map_err(|e| HttpError::new(e.to_string(), Some(HttpErrorCode::NetworkError), None, None, None, None, None))?
        } else {
          self.run_fast_hop(Cow::Borrowed(&target), method.clone(), (h, attempt_body), active_sig, p, hop_ctx).await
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
      }
      Err(HttpError::config_error("request state exhausted"))
    };
    #[cfg(not(target_arch = "wasm32"))]
    if let Some((dl, ms, err_method, err_url)) = deadline_meta {
      let resp = tokio::time::timeout_at(dl, run_attempts).await.map_err(|_| HttpError::timeout(&err_method, &err_url, ms))??;
      resp.body.wrap_deadline(dl, ms, err_method, err_url);
      return Ok(resp);
    }
    run_attempts.await
  }
  async fn run_fast_hop(
    &self, cur_url: Cow<'_, Url>, method: Cow<'static, str>, (headers, body): (HttpHeaders, RequestBody), sig: Option<&AbortSignal>, pinned_addrs: Option<Vec<SocketAddr>>, hop_ctx: HopCtx<'_>,
  ) -> Result<HttpResponse, HttpError> {
    check_abort(sig)?;
    hop_ctx.check_scheme(cur_url.as_ref(), hop_ctx.eff(|c| c.block_private_ips).unwrap_or(false))?;
    let (rm, mr) = (hop_ctx.eff(|c| c.redirect).unwrap_or(RedirectMode::Follow), hop_ctx.eff(|c| c.max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS));
    let can_follow = rm == RedirectMode::Follow && mr > 0;
    let (body_backup, headers_backup, pinned_backup) =
      (can_follow.then(|| body.try_clone_replayable()).flatten(), can_follow.then(|| headers.clone()), can_follow.then(|| pinned_addrs.clone()).flatten());
    let mut hop_init = hop_ctx.build_init(method.as_ref().to_owned(), headers, body, sig.cloned(), pinned_addrs);
    hop_ctx.apply_hop_routing(cur_url.as_ref(), &mut hop_init, None);
    let resp = self.shared.transport.fetch(cur_url.as_ref().clone(), hop_init).await?;
    if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.headers.contains("location") {
      let mut init = hop_ctx.build_init(method.into_owned(), headers_backup.unwrap_or_default(), RequestBody::Empty, sig.cloned(), pinned_backup);
      let mut previous = Vec::new();
      return match Box::pin(resolve_redirect_hop(cur_url.as_ref(), &mut init, (rm, mr, 0), body_backup, resp, hop_ctx, &mut previous)).await? {
        RedirectStep::Follow(next_url, _) => Box::pin(self.run_fetch_hops(Cow::Owned(next_url), init, hop_ctx, 1, previous)).await,
        RedirectStep::Return(resp) => hop_ctx.finalize(resp, init.method, cur_url, hop_ctx.max_body()),
      };
    }
    hop_ctx.finalize(resp, method.into_owned(), cur_url, hop_ctx.max_body())
  }
  #[cold]
  async fn run_fetch_hops(&self, mut cur_url: Cow<'_, Url>, mut init: FetchInit, hop_ctx: HopCtx<'_>, mut hops: usize, mut previous: Vec<Url>) -> Result<HttpResponse, HttpError> {
    let (hop_sig, mut custom_proxy) = (init.signal.take(), init.proxy.take());
    let (redirect_mode, max_redirects, max_body) = (init.redirect, init.max_redirects.unwrap_or_else(|| hop_ctx.eff(|c| c.max_redirects).unwrap_or(DEFAULT_MAX_REDIRECTS)), init.max_body_bytes);
    loop {
      check_abort(hop_sig.as_ref())?;
      let can_follow = redirect_mode == RedirectMode::Follow && hops < max_redirects;
      hop_ctx.check_scheme(cur_url.as_ref(), init.block_private_ips)?;
      let body_backup = can_follow.then(|| init.body.try_clone_replayable()).flatten();
      let req_body = std::mem::take(&mut init.body);
      let mut hop_init = if can_follow {
        FetchInit { body: req_body, ..init.clone() }
      } else {
        let (m, mut t) = (init.method.clone(), std::mem::take(&mut init));
        ((t.body, init.method) = (req_body, m), t).1
      };
      hop_init.signal = hop_sig.clone();
      hop_ctx.apply_hop_routing(cur_url.as_ref(), &mut hop_init, custom_proxy.as_ref());
      let resp = self.shared.transport.fetch(cur_url.as_ref().clone(), hop_init).await?;
      if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && resp.headers.contains("location") {
        match Box::pin(resolve_redirect_hop(cur_url.as_ref(), &mut init, (redirect_mode, max_redirects, hops), body_backup, resp, hop_ctx, &mut previous)).await? {
          RedirectStep::Follow(next_url, origin_changed) => {
            origin_changed.then(|| custom_proxy = None);
            (cur_url, hops) = (Cow::Owned(next_url), hops + 1);
            continue;
          }
          RedirectStep::Return(resp) => return hop_ctx.finalize(resp, init.method, cur_url, max_body),
        }
      }
      return hop_ctx.finalize(resp, init.method, cur_url, max_body);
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
  cur_url: &Url, init: &mut FetchInit, (redirect_mode, max_redirects, hops): (RedirectMode, usize, usize), body_backup: Option<RequestBody>, resp: HttpResponse, hop_ctx: HopCtx<'_>,
  previous: &mut Vec<Url>,
) -> Result<RedirectStep, HttpError> {
  let rerr = |m: String| HttpError::redirect_error(&init.method, cur_url.as_str(), m);
  let raw_loc = resp.headers.get("location").unwrap_or_default();
  bail_if!(redirect_mode == RedirectMode::Error, (resp.cancel(), Err(rerr(format!("redirect blocked (status {}, location {})", resp.status, sanitize_url(raw_loc))))).1);
  bail_if!(redirect_mode != RedirectMode::Follow, Ok(RedirectStep::Return(resp)));
  bail_if!(hops >= max_redirects, (resp.cancel(), Err(rerr(format!("exceeded maximum redirects ({max_redirects})")))).1);
  let next_url = cur_url.join(raw_loc).map_err(|e| (resp.cancel(), rerr(format!("invalid Location '{}': {e}", sanitize_url(raw_loc)))).1)?;
  ensure!(matches!(next_url.scheme(), "http" | "https"), (resp.cancel(), rerr(format!("disallowed redirect scheme: {}", next_url.scheme()))).1);
  ensure!(!(cur_url.scheme().eq_ignore_ascii_case("https") && next_url.scheme().eq_ignore_ascii_case("http")), (resp.cancel(), rerr("HTTPS to HTTP downgrade redirect blocked".into())).1);
  let same_host = cur_url.host_str().zip(next_url.host_str()).map_or(cur_url.host_str().is_none() && next_url.host_str().is_none(), |(a, b)| a.eq_ignore_ascii_case(b));
  let origin_changed = !same_host || cur_url.port_or_known_default() != next_url.port_or_known_default() || !cur_url.scheme().eq_ignore_ascii_case(next_url.scheme());
  origin_changed.then(|| (init.pinned_addrs = None, ["authorization", "proxy-authorization", "cookie", "host"].into_iter().for_each(|h| init.headers.remove_discard(h))));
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
    ["content-length", "content-type", "transfer-encoding"].into_iter().for_each(|h| init.headers.remove_discard(h));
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
      timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64,
      timeout_duration: Duration, connect_timeout_duration: Duration, headers_timeout_duration: Duration, body_timeout_duration: Duration,
      pool_idle_timeout: u64, pool_idle_timeout_duration: Duration, pool_max_idle_per_host: usize,
      redirect: RedirectMode, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool,
      max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig,
      block_private_ips: bool, allow_loopback: bool, https_only: bool, signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook
    ];
    two: [header, append_header, param];
    body_res: [#[cfg(feature = "json")] json, postcard, form]
  );
  pub fn try_clone(&self) -> Option<Self> {
    Some(Self { http: self.http, method: self.method.clone(), url: self.url.clone(), req: self.req.try_clone()?, build_err: self.build_err.clone() })
  }
  pub fn bearer_auth(mut self, tok: impl AsRef<str>) -> Self {
    if is_valid_http_field_value(tok.as_ref()) {
      self.header("authorization", format!("Bearer {}", tok.as_ref()))
    } else {
      (self.build_err = self.build_err.or_else(|| Some(HttpError::config_error("invalid bearer token"))), self).1
    }
  }
  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, pairs: I) -> Self {
    (self.req = self.req.params(pairs), self).1
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    (self.req = self.req.form_pairs(p), self).1
  }
  pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(mut self, u: U, p: Option<P>) -> Self {
    if u.as_ref().contains(':') {
      (self.build_err = self.build_err.or_else(|| Some(HttpError::config_error("basic auth username must not contain ':'"))), self).1
    } else {
      self.header("authorization", encode_basic_auth(u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)))
    }
  }
  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Self {
    match self.req.query(v) {
      Ok(r) => (self.req = r, self).1,
      Err(e) => ((self.req, _) = (RequestConfig::default(), self.build_err.get_or_insert(e)), self).1,
    }
  }
  pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
    self.build_err.take().map_or(Ok(()), Err)?;
    self.http.request_inner(&self.url, self.method, self.req).await
  }
}
