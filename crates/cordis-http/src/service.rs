//! High-level `Http` service, `RequestBuilder`, interceptors, cookies, redirects, and retries.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cordis_core::{Context, CoreError, Disposable, EffectOutput};
use cordis_fs::Fs;
use serde::Serialize;
use url::Url;

use crate::body::{
    AUTO_ACCEPT_ENCODING, DecodedValue, HttpRequestMeta, HttpResponse, MultipartForm, RequestBody,
    maybe_decompress_response,
};
use crate::config::cookie::CookieStore;
use crate::config::{
    HeaderPatch, HttpConfig, HttpIntercept, RedirectMode, RequestConfig, ResponseType, RetryConfig,
    compute_backoff_delay, default_validate_status, merge_headers, parse_retry_after,
    redirect_changes_host_or_port, resolve_retry_policy, resolve_url, sanitize_parsed_url,
    sanitize_url, validate_http_config,
};
use crate::ssrf::SSRF_BLOCKED_PREFIX;
use crate::transport::HttpTransport;
#[cfg(not(target_arch = "wasm32"))]
use crate::types::{AbortController, DEADLINE_TIMEOUT_PREFIX};
use crate::types::{
    AbortSignal, AbortSubscription, FetchInit, HttpError, HttpErrorCode, HttpFetchEvent,
    HttpFetchPayload, abort_reason_to_error, handle_data_url, handle_file_url,
};

pub type DecoderFn = Arc<
    dyn Fn(HttpResponse) -> Pin<Box<dyn Future<Output = Result<DecodedValue, HttpError>> + Send>>
        + Send
        + Sync,
>;

const DEFAULT_MAX_REDIRECTS: usize = 20;

pub fn default_transport() -> Arc<dyn HttpTransport> {
    #[cfg(not(target_arch = "wasm32"))]
    return Arc::new(crate::transport::NtexHttpTransport::new());
    #[cfg(target_arch = "wasm32")]
    return Arc::new(crate::transport::WasmStubTransport);
}

struct HttpShared {
    transport: Arc<dyn HttpTransport>,
    fs: Option<Fs>,
    decoders: RwLock<HashMap<String, DecoderFn>>,
}

#[derive(Clone)]
pub struct Http {
    ctx: Context,
    config: HttpConfig,
    shared: Arc<HttpShared>,
}
impl fmt::Debug for Http {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http")
            .field("config", &self.config)
            .finish()
    }
}
impl cordis_core::Service for Http {
    const NAME: &'static str = "std:http";
    type Metadata = HttpIntercept;
    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values
            .iter()
            .fold(self.config.clone(), |acc, v| acc.merge(v))
    }
}

macro_rules! http_methods {
    ($($f:ident => $m:literal),*) => { $(pub fn $f(&self, url: impl Into<String>) -> RequestBuilder<'_> { self.request_builder($m, url) })* };
}

impl Http {
    pub fn register(ctx: &Context, config: HttpConfig) -> Result<Self, CoreError> {
        let fs = ctx
            .get_named::<Fs>(<Fs as cordis_core::Service>::NAME)
            .map(|s| (*s).clone());
        Self::register_inner(ctx, config, fs, default_transport())
    }
    pub fn register_with(
        ctx: &Context,
        config: HttpConfig,
        fs: Arc<Fs>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, CoreError> {
        Self::register_inner(ctx, config, Some((*fs).clone()), transport)
    }
    pub fn config(&self) -> &HttpConfig {
        &self.config
    }
    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            config: self.config.clone(),
            shared: Arc::clone(&self.shared),
        }
    }
    pub fn extend(&self, config: HttpConfig) -> Self {
        Self {
            ctx: self.ctx.clone(),
            config: self.config.merge(&config),
            shared: Arc::clone(&self.shared),
        }
    }
    pub fn resolve_config(&self, ov: Option<&HttpConfig>) -> HttpConfig {
        let merged = cordis_core::Service::resolve_intercept(self, &self.ctx);
        ov.map_or(merged.clone(), |o| merged.merge(o))
    }
    pub fn request_builder(
        &self,
        method: impl Into<String>,
        url: impl Into<String>,
    ) -> RequestBuilder<'_> {
        RequestBuilder {
            http: self,
            method: method.into(),
            url: url.into(),
            req: RequestConfig::default(),
            build_err: None,
        }
    }
    fn register_inner(
        ctx: &Context,
        config: HttpConfig,
        fs: Option<Fs>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, CoreError> {
        validate_http_config(&config).map_err(|e| CoreError::custom(e.to_string()))?;
        let svc = Self {
            ctx: ctx.clone(),
            config,
            shared: Arc::new(HttpShared {
                transport,
                fs,
                decoders: RwLock::new(HashMap::new()),
            }),
        };
        ctx.services().provide(Arc::new(svc.clone()))?;
        let tr = Arc::clone(&svc.shared.transport);
        let _ = ctx.fiber().effect(
            move || {
                let tr = Arc::clone(&tr);
                Ok(EffectOutput::async_disposer(move || {
                    let tr = Arc::clone(&tr);
                    Box::pin(async move {
                        tr.close_async().await;
                        Ok(())
                    })
                }))
            },
            Some("std:http:transport"),
        );
        Ok(svc)
    }
    pub fn decoder<
        F: Fn(
                HttpResponse,
            ) -> Pin<Box<dyn Future<Output = Result<DecodedValue, HttpError>> + Send>>
            + Send
            + Sync
            + 'static,
    >(
        &self,
        name: impl Into<String>,
        decoder: F,
    ) -> Result<Disposable, CoreError> {
        let (key, shared, dec): (_, _, DecoderFn) =
            (name.into(), Arc::clone(&self.shared), Arc::new(decoder));
        self.ctx.fiber().effect(
            move || {
                if let Ok(mut m) = shared.decoders.write() {
                    m.insert(key.clone(), Arc::clone(&dec));
                }
                let (sd, kd) = (Arc::clone(&shared), key.clone());
                Ok(EffectOutput::sync(move || {
                    if let Ok(mut m) = sd.decoders.write() {
                        m.remove(&kd);
                    }
                    Ok(())
                }))
            },
            Some("ctx.std.http.decoder()"),
        )
    }
    pub async fn request(
        &self,
        url: &str,
        mut req_cfg: RequestConfig,
    ) -> Result<HttpResponse, HttpError> {
        let method = req_cfg
            .method
            .as_deref()
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        let body = std::mem::take(&mut req_cfg.body);
        if req_cfg.config.redirect.is_none() && req_cfg.redirect != RedirectMode::Follow {
            req_cfg.config.redirect = Some(req_cfg.redirect);
        }
        if req_cfg.block_private_ips && req_cfg.config.block_private_ips.is_none() {
            req_cfg.config.block_private_ips = Some(true);
        }
        if req_cfg.allow_loopback && req_cfg.config.allow_loopback.is_none() {
            req_cfg.config.allow_loopback = Some(true);
        }
        let resolved_cfg = self.resolve_config(Some(&req_cfg.config));
        validate_http_config(&resolved_cfg).map_err(|e| HttpError::config_error(e.to_string()))?;
        let target = resolve_url(url, resolved_cfg.base_url.as_deref(), &req_cfg.params)?;
        let policy = resolved_cfg.retry.as_ref().map(resolve_retry_policy);
        let max_retries = policy
            .as_ref()
            .filter(|p| p.allows_method(&method) && body.is_replayable())
            .map_or(0, |p| p.max_retries);
        let mut attempt = 0u32;
        loop {
            let attempt_body = if attempt == 0 {
                body.try_clone_replayable().unwrap_or_else(|| body.clone())
            } else {
                body.try_clone_replayable().ok_or_else(|| {
                    HttpError::config_error("cannot replay non-buffered body on retry")
                })?
            };
            let res = self
                .fetch_single_attempt(&method, &target, attempt_body, &resolved_cfg, &req_cfg)
                .await;
            let Some(p) = policy.as_ref().filter(|_| attempt < max_retries) else {
                return res;
            };
            let wait = match &res {
                Ok(resp) if p.allows_status(resp.status) => {
                    let ra = resp.headers.get("retry-after").and_then(parse_retry_after);
                    resp.cancel();
                    ra.unwrap_or_else(|| compute_backoff_delay(p, attempt))
                }
                Err(e) if e.is_retryable() => compute_backoff_delay(p, attempt),
                _ => return res,
            };
            check_abort(req_cfg.signal.as_ref(), &method, target.as_str())?;
            sleep_with_abort(wait, req_cfg.signal.as_ref()).await?;
            attempt += 1;
        }
    }
    async fn fetch_single_attempt(
        &self,
        method: &str,
        initial_url: &Url,
        initial_body: RequestBody,
        cfg: &HttpConfig,
        req_cfg: &RequestConfig,
    ) -> Result<HttpResponse, HttpError> {
        let mut cur_headers = merge_headers([&cfg.headers]);
        if let Some(ct) = initial_body.default_content_type()
            && !cur_headers.contains("content-type")
        {
            cur_headers.set("content-type", ct.to_owned());
        }
        let auto_dec = cfg.effective_auto_decompress()
            && !cur_headers.contains("accept-encoding")
            && !cur_headers.contains("range");
        if auto_dec {
            cur_headers.set("accept-encoding", AUTO_ACCEPT_ENCODING);
        }
        let (redirect_mode, max_redirects) = (
            cfg.redirect.unwrap_or(RedirectMode::Follow),
            cfg.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS),
        );
        let (max_body, max_sse, max_ratio) = (
            cfg.effective_max_body_bytes(),
            cfg.effective_max_sse_event_bytes(),
            cfg.effective_max_decompression_ratio(),
        );
        let base_init = FetchInit {
            method: method.to_owned(),
            headers: cur_headers,
            body: initial_body,
            keep_alive: Some(cfg.effective_keep_alive()),
            redirect: redirect_mode,
            max_redirects: Some(max_redirects),
            connect_timeout: cfg.connect_timeout.or(cfg.timeout),
            headers_timeout: cfg.headers_timeout.or(cfg.timeout),
            body_timeout: cfg.body_timeout.or(cfg.timeout),
            signal: req_cfg.signal.clone(),
            pinned_addrs: req_cfg.pinned_addrs.clone(),
            block_private_ips: cfg.block_private_ips.unwrap_or(false),
            allow_loopback: cfg.allow_loopback.unwrap_or(false),
            tls: cfg.tls.clone().map(Arc::new),
        };
        let payload = Arc::new(HttpFetchPayload {
            url: initial_url.clone(),
            init: Mutex::new(base_init),
            config: cfg.clone(),
        });
        let (p_in, http, cfg_c, caller_sig) = (
            Arc::clone(&payload),
            self.clone(),
            cfg.clone(),
            req_cfg.signal.clone(),
        );
        self.ctx
            .events()
            .cascade_async::<HttpFetchEvent, _>(payload, move || {
                Box::pin(async move {
                    let mut init = p_in.init();
                    let (mut cur_url, mut cur_headers, mut hops, cookies) = (
                        p_in.url.clone(),
                        init.headers.clone(),
                        0usize,
                        cfg_c.cookie_store.as_deref(),
                    );
                    let res: Result<HttpResponse, HttpError> = async {
                        check_abort(caller_sig.as_ref(), &init.method, cur_url.as_str())?;
                        let (req_sig, mut req_guard) =
                            compose_signal(cfg_c.timeout, caller_sig.as_ref());
                        loop {
                            check_abort(req_sig.as_ref(), &init.method, cur_url.as_str())?;
                            let body_backup = init.body.try_clone_replayable();
                            let mut hop_headers = cur_headers.clone();
                            if let Some(st) = cookies
                                && !hop_headers.contains("cookie")
                                && let Some(h) = st.cookie_header_for_url(&cur_url)
                            {
                                hop_headers.set("cookie", h);
                            }
                            (init.headers, init.signal) = (hop_headers, req_sig.clone());
                            if init.block_private_ips
                                && !matches!(cur_url.scheme(), "http" | "https")
                            {
                                return Err(HttpError::config_error(format!(
                                    "{SSRF_BLOCKED_PREFIX} disallowed scheme '{}'",
                                    cur_url.scheme()
                                )));
                            }
                            if let Some(r) = handle_data_url(&cur_url, &init)? {
                                return Ok(r.with_max_body_bytes(max_body));
                            }
                            if cur_url.scheme() == "file" {
                                let fs = http
                                    .shared
                                    .fs
                                    .clone()
                                    .or_else(|| {
                                        http.ctx
                                            .get_named::<Fs>(<Fs as cordis_core::Service>::NAME)
                                            .map(|s| (*s).clone())
                                    })
                                    .ok_or_else(|| {
                                        HttpError::config_error("file: URL requires std:fs service")
                                    })?;
                                if let Some(r) = handle_file_url(&cur_url, &init, &fs).await? {
                                    return Ok(r.with_max_body_bytes(max_body));
                                }
                            }
                            let hop_init = FetchInit {
                                body: std::mem::take(&mut init.body),
                                ..init.clone()
                            };
                            let mut resp = http
                                .shared
                                .transport
                                .fetch(cur_url.clone(), hop_init)
                                .await?;
                            if let Some(st) = cookies {
                                let sc = resp.headers.get_all("set-cookie");
                                if !sc.is_empty() {
                                    st.store_response_cookies(&cur_url, sc);
                                }
                            }
                            if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
                                && resp.headers.contains("location")
                            {
                                let rerr = |m: String| {
                                    HttpError::redirect_error(&init.method, cur_url.as_str(), m)
                                };
                                match redirect_mode {
                                    RedirectMode::Manual => {}
                                    RedirectMode::Error => {
                                        let (st, loc) = (
                                            resp.status,
                                            sanitize_url(
                                                resp.headers.get("location").unwrap_or_default(),
                                            ),
                                        );
                                        resp.cancel();
                                        return Err(rerr(format!(
                                            "redirect blocked (status {st}, location {loc})"
                                        )));
                                    }
                                    RedirectMode::Follow => {
                                        if hops >= max_redirects {
                                            resp.cancel();
                                            return Err(rerr(format!(
                                                "exceeded maximum redirects ({max_redirects})"
                                            )));
                                        }
                                        let raw_loc =
                                            resp.headers.get("location").unwrap_or_default();
                                        let next_url = cur_url.join(raw_loc).map_err(|e| {
                                            resp.cancel();
                                            rerr(format!(
                                                "invalid Location '{}': {e}",
                                                sanitize_url(raw_loc)
                                            ))
                                        })?;
                                        if !matches!(next_url.scheme(), "http" | "https") {
                                            resp.cancel();
                                            return Err(rerr(format!(
                                                "disallowed redirect scheme: {}",
                                                next_url.scheme()
                                            )));
                                        }
                                        if redirect_changes_host_or_port(&cur_url, &next_url) {
                                            init.pinned_addrs = None;
                                            for h in [
                                                "authorization",
                                                "proxy-authorization",
                                                "cookie",
                                                "host",
                                            ] {
                                                cur_headers.remove(h);
                                            }
                                        }
                                        let downgrade = (resp.status == 303
                                            && init.method != "HEAD")
                                            || (matches!(resp.status, 301 | 302)
                                                && init.method == "POST");
                                        let strip_body = downgrade || resp.status == 303;
                                        resp.cancel();
                                        if strip_body {
                                            if downgrade {
                                                init.method = "GET".into();
                                            }
                                            init.body = RequestBody::Empty;
                                            for h in [
                                                "content-length",
                                                "content-type",
                                                "transfer-encoding",
                                            ] {
                                                cur_headers.remove(h);
                                            }
                                        } else {
                                            init.body = body_backup.ok_or_else(|| {
                                                rerr(
                                                    "cannot replay streaming body across redirect"
                                                        .into(),
                                                )
                                            })?;
                                        }
                                        (cur_url, hops) = (next_url, hops + 1);
                                        continue;
                                    }
                                }
                            }
                            if let Some(g) = req_guard.take() {
                                resp.body.set_abort_guard(Arc::new(g));
                            }
                            resp.body.set_max_body_bytes(max_body);
                            resp =
                                resp.with_max_sse_event_bytes(max_sse)
                                    .with_meta(HttpRequestMeta {
                                        method: init.method,
                                        url: sanitize_parsed_url(&cur_url),
                                    });
                            return if auto_dec {
                                maybe_decompress_response(resp, max_body, max_ratio)
                            } else {
                                Ok(resp)
                            };
                        }
                    }
                    .await;
                    Ok(res)
                })
            })
            .await
            .map_err(|e| HttpError::simple(HttpErrorCode::NetworkError, e.to_string()))?
    }
    async fn decode_response(
        &self,
        resp: HttpResponse,
        rt: ResponseType,
    ) -> Result<DecodedValue, HttpError> {
        match rt {
            ResponseType::Json => Ok(DecodedValue::JsonBytes(resp.json_bytes().await?)),
            ResponseType::Text => Ok(DecodedValue::Text(resp.text().await?)),
            ResponseType::ArrayBuffer | ResponseType::Blob => {
                Ok(DecodedValue::Bytes(resp.bytes().await?))
            }
            ResponseType::Stream => Ok(DecodedValue::Stream(resp.stream())),
            ResponseType::EventStream => Ok(DecodedValue::EventStream(resp.event_stream())),
            ResponseType::Headers => {
                let h = resp.headers.clone();
                resp.cancel();
                Ok(DecodedValue::Headers(h))
            }
            ResponseType::Custom(name) => {
                let dec = self
                    .shared
                    .decoders
                    .read()
                    .ok()
                    .and_then(|m| m.get(&name).cloned())
                    .ok_or_else(|| {
                        HttpError::config_error(format!("Unknown responseType: {name}"))
                    })?;
                dec(resp).await
            }
        }
    }
    http_methods!(get => "GET", delete => "DELETE", post => "POST", put => "PUT", patch => "PATCH", head => "HEAD");
}

struct ComposedSignalGuard {
    _sub: Option<AbortSubscription>,
    #[cfg(not(target_arch = "wasm32"))]
    timer: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for ComposedSignalGuard {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(handle) = self.timer.take() {
            handle.abort();
        }
    }
}

fn compose_signal(
    timeout: Option<u64>,
    caller: Option<&AbortSignal>,
) -> (Option<AbortSignal>, Option<ComposedSignalGuard>) {
    let Some(ms) = timeout.filter(|&ms| ms > 0) else {
        return (caller.cloned(), None);
    };
    #[cfg(target_arch = "wasm32")]
    {
        let _ = ms;
        (caller.cloned(), None)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let ctrl = AbortController::new();
        let sub = caller.map(|sig| {
            let c2 = ctrl.clone();
            sig.on_abort_scoped(move |r| c2.abort(r))
        });
        let timer = tokio::runtime::Handle::try_current().ok().map(|handle| {
            let c_timer = ctrl.clone();
            handle.spawn(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                c_timer.abort(format!("{DEADLINE_TIMEOUT_PREFIX}{ms}"));
            })
        });
        (
            Some(ctrl.signal()),
            Some(ComposedSignalGuard { _sub: sub, timer }),
        )
    }
}
fn check_abort(sig: Option<&AbortSignal>, method: &str, url: &str) -> Result<(), HttpError> {
    if let Some(s) = sig
        && s.is_aborted()
    {
        return Err(abort_reason_to_error(
            s.reason().unwrap_or_else(|| "aborted".into()),
            method,
            url,
        ));
    }
    Ok(())
}
async fn sleep_with_abort(dur: Duration, sig: Option<&AbortSignal>) -> Result<(), HttpError> {
    if dur.is_zero() {
        return Ok(());
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(s) = sig {
        let (fut, timer) = (s.cancelled(), tokio::time::sleep(dur));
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
    method: String,
    url: String,
    req: RequestConfig,
    build_err: Option<HttpError>,
}
macro_rules! delegate_builder {
    ($($f:ident ($($a:ident : $t:ty),*)),* $(,)?) => {
        $(pub fn $f(mut self, $($a: $t),*) -> Self { self.req = self.req.$f($($a),*); self })*
    };
}
impl<'a> RequestBuilder<'a> {
    delegate_builder!(
        header(k: impl Into<String>, v: impl Into<String>),
        append_header(k: impl Into<String>, v: impl Into<String>),
        omit_header(k: impl Into<String>),
        headers(patch: HeaderPatch),
        param(k: impl Into<String>, v: impl Into<String>),
        body(b: impl Into<RequestBody>),
        multipart(form: MultipartForm),
        timeout(v: u64),
        connect_timeout(v: u64),
        headers_timeout(v: u64),
        body_timeout(v: u64),
        redirect(v: RedirectMode),
        max_redirects(v: usize),
        max_body_bytes(v: usize),
        max_sse_event_bytes(v: usize),
        auto_decompress(v: bool),
        max_decompression_ratio(v: usize),
        cookie_store(v: Arc<dyn CookieStore>),
        retry(v: RetryConfig),
        block_private_ips(v: bool),
        allow_loopback(v: bool),
        signal(v: AbortSignal),
        pinned_addrs(v: Vec<SocketAddr>),
        response_type(v: ResponseType),
    );
    pub fn try_clone(&self) -> Option<Self> {
        Some(Self {
            http: self.http,
            method: self.method.clone(),
            url: self.url.clone(),
            req: self.req.try_clone()?,
            build_err: self.build_err.clone(),
        })
    }
    pub fn bearer_auth(mut self, tok: impl AsRef<str>) -> Self {
        if !crate::config::is_valid_http_field_value(tok.as_ref()) {
            self.build_err
                .get_or_insert_with(|| HttpError::config_error("invalid bearer token"));
            return self;
        }
        self.header("authorization", format!("Bearer {}", tok.as_ref()))
    }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(mut self, u: U, p: Option<P>) -> Self {
        if u.as_ref().contains(':') {
            self.build_err.get_or_insert_with(|| {
                HttpError::config_error("basic auth username must not contain ':'")
            });
            return self;
        }
        let cred = format!("{}:{}", u.as_ref(), p.as_ref().map_or("", AsRef::as_ref));
        self.header(
            "authorization",
            format!("Basic {}", BASE64_STANDARD.encode(cred.as_bytes())),
        )
    }
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(
        mut self,
        pairs: I,
    ) -> Self {
        self.req = self.req.params(pairs);
        self
    }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
        mut self,
        p: I,
    ) -> Self {
        self.req = self.req.form_pairs(p);
        self
    }
    pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self {
        self.req = self.req.validate_status(f);
        self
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
    fn set_body_res(mut self, res: Result<RequestBody, HttpError>) -> Self {
        match res {
            Ok(b) => self.req.body = b,
            Err(e) => {
                self.build_err.get_or_insert(e);
            }
        }
        self
    }
    pub fn json<T: Serialize + ?Sized>(self, v: &T) -> Self {
        self.set_body_res(RequestBody::json(v))
    }
    pub fn postcard<T: Serialize + ?Sized>(self, v: &T) -> Self {
        self.set_body_res(RequestBody::postcard(v))
    }
    pub fn form<T: Serialize + ?Sized>(self, v: &T) -> Self {
        self.set_body_res(RequestBody::form(v))
    }
    pub async fn send(mut self) -> Result<HttpResponse, HttpError> {
        if let Some(err) = self.build_err.take() {
            return Err(err);
        }
        self.req.method = Some(self.method);
        self.http.request(&self.url, self.req).await
    }
    pub async fn send_decoded(mut self) -> Result<DecodedValue, HttpError> {
        let (explicit_rt, is_head, validator, http) = (
            self.req.response_type.take(),
            self.method.eq_ignore_ascii_case("HEAD"),
            self.req.validate_status.take(),
            self.http,
        );
        let resp = self.send().await?;
        let resp = if validator
            .as_ref()
            .map_or_else(|| default_validate_status(resp.status), |f| f(resp.status))
        {
            resp
        } else {
            resp.error_for_status()?
        };
        let rt = explicit_rt.unwrap_or_else(|| {
            if is_head {
                ResponseType::Headers
            } else {
                match resp
                    .headers
                    .get("content-type")
                    .map(|c| {
                        c.split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase()
                    })
                    .as_deref()
                {
                    None | Some("application/json") => ResponseType::Json,
                    Some(ct) if ct.ends_with("+json") => ResponseType::Json,
                    Some("text/event-stream") => ResponseType::EventStream,
                    Some(ct) if ct.starts_with("text/") => ResponseType::Text,
                    Some(_) => ResponseType::ArrayBuffer,
                }
            }
        });
        http.decode_response(resp, rt).await
    }
}
