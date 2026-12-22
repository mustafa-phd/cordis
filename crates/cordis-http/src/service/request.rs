use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::EventKey;
use cordis_core::lock::read;
use serde::Serialize;
use url::Url;

use crate::body::{DecodedValue, HttpRequestMeta, HttpResponse, RequestBody};
use crate::config::{
    HeaderPatch, HttpConfig, HttpHeaders, HttpProxyScope, ProxyDescriptor, RedirectMode,
    RequestConfig, ResponseType, RetryConfig, StatusValidator, apply_header_patch,
    default_validate_status, normalize_method, redirect_changes_host_or_port, resolve_url,
    sanitize_parsed_url, sanitize_url,
};
use crate::cookie::CookieStore;
use crate::error::{HttpError, HttpErrorCode};
use crate::events::{
    AbortController, AbortSignal, AbortSubscription, FetchInit, HttpFetchEvent, HttpFetchPayload,
};
use crate::multipart::MultipartForm;
use crate::retry::{compute_backoff_delay, resolve_retry_policy};

use super::{DEFAULT_MAX_REDIRECTS, Http, SharedHttpState, run_with_timeout};

fn store_response_cookies(config: &HttpConfig, url: &Url, resp: &HttpResponse) {
    if let Some(ref store) = config.cookie_store {
        let set_cookies = resp.headers.get_all("set-cookie");
        if !set_cookies.is_empty() {
            store.store_response_cookies(url, set_cookies);
        }
    }
}

fn redirect_location(resp: &HttpResponse) -> Option<String> {
    matches!(resp.status, 301 | 302 | 303 | 307 | 308)
        .then(|| resp.headers.get("location").map(ToOwned::to_owned))
        .flatten()
}

#[allow(clippy::too_many_arguments)]
fn advance_redirect_hop(
    shared: &SharedHttpState,
    config: &HttpConfig,
    cur_url: &Url,
    loc: &str,
    prev_status: u16,
    init: &mut FetchInit,
    explicit_cookie: &mut bool,
    re_resolve_proxy: bool,
    cur_scope: &mut Option<HttpProxyScope>,
) -> Result<Url, HttpError> {
    let next_url = cur_url.join(loc).map_err(|e| {
        HttpError::redirect_error(
            &init.method,
            cur_url.as_str(),
            format!("invalid redirect location {}: {e}", sanitize_url(loc)),
        )
    })?;
    if !matches!(next_url.scheme(), "http" | "https") {
        return Err(HttpError::redirect_error(
            &init.method,
            cur_url.as_str(),
            format!(
                "unsupported redirect scheme \"{}\" in {}",
                next_url.scheme(),
                sanitize_url(loc)
            ),
        ));
    }
    if next_url.origin() != cur_url.origin() {
        for hdr in ["authorization", "cookie", "proxy-authorization", "host"] {
            init.headers.remove(hdr);
        }
        *explicit_cookie = false;
    }
    if redirect_changes_host_or_port(cur_url, &next_url) {
        init.pinned_addrs = None;
    }
    if !*explicit_cookie && let Some(ref store) = config.cookie_store {
        init.headers.remove("cookie");
        if let Some(cookie_hdr) = store.cookie_header_for_url(&next_url) {
            init.headers.set("cookie", cookie_hdr);
        }
    }
    if prev_status == 303 || (matches!(prev_status, 301 | 302) && init.method == "POST") {
        init.method = "GET".to_owned();
        init.body = RequestBody::Empty;
        for hdr in ["content-length", "content-type", "transfer-encoding"] {
            init.headers.remove(hdr);
        }
    }
    if re_resolve_proxy {
        let next_resolved = shared.resolve_proxy(&next_url, config)?;
        init.proxy = next_resolved.as_ref().map(|(p, _)| p.clone());
        *cur_scope = next_resolved.map(|(_, s)| s);
    }
    Ok(next_url)
}

#[allow(clippy::too_many_arguments)]
async fn follow_redirects_loop(
    shared: &SharedHttpState,
    config: &HttpConfig,
    mut cur_url: Url,
    mut cur_init: Option<FetchInit>,
    mut cur_scope: Option<HttpProxyScope>,
    mut explicit_cookie: bool,
    mut pending_redirect: Option<(u16, String)>,
    max_redirects: usize,
    re_resolve_proxy: bool,
    fallback_method: &str,
    saved_final_cookies: &mut bool,
) -> Result<HttpResponse, HttpError> {
    let mut hops = 0usize;
    loop {
        if let Some((prev_status, loc)) = pending_redirect.take() {
            let init_mut = cur_init.as_mut().expect("redirect init present");
            cur_url = advance_redirect_hop(
                shared,
                config,
                &cur_url,
                &loc,
                prev_status,
                init_mut,
                &mut explicit_cookie,
                re_resolve_proxy,
                &mut cur_scope,
            )?;
            hops += 1;
        }

        let is_final_hop = hops >= max_redirects;
        let (hop_init, hop_scope, err_method) = if is_final_hop {
            let moved = cur_init.take().expect("redirect init present");
            let m = moved.method.clone();
            (moved, cur_scope.take(), Some(m))
        } else {
            (
                cur_init.as_ref().expect("redirect init present").clone(),
                cur_scope.clone(),
                None,
            )
        };
        let response = shared
            .transport
            .fetch(cur_url.clone(), hop_init, hop_scope)
            .await?;
        store_response_cookies(config, &cur_url, &response);

        let Some(loc) = redirect_location(&response) else {
            *saved_final_cookies = true;
            return Ok(response);
        };
        let status = response.status;
        response.cancel();
        if is_final_hop {
            return Err(HttpError::redirect_error(
                err_method.as_deref().unwrap_or(fallback_method),
                cur_url.as_str(),
                "too many redirects",
            ));
        }
        pending_redirect = Some((status, loc));
    }
}

impl Http {
    /// Sends an HTTP request and returns the raw [`HttpResponse`].
    pub async fn request(
        &self,
        raw_url: &str,
        req_cfg: RequestConfig,
    ) -> Result<HttpResponse, HttpError> {
        let mut config =
            self.resolve_config((!req_cfg.config.is_empty()).then_some(&req_cfg.config));
        if req_cfg.max_body_bytes.is_some() {
            config.max_body_bytes = req_cfg.max_body_bytes;
        }
        if req_cfg.max_sse_event_bytes.is_some() {
            config.max_sse_event_bytes = req_cfg.max_sse_event_bytes;
        }
        if req_cfg.cookie_store.is_some() {
            config.cookie_store = req_cfg.cookie_store.clone();
        }

        let url = resolve_url(raw_url, config.base_url.as_deref(), &req_cfg.params, false)?;
        let display_url = sanitize_parsed_url(&url);
        let method = normalize_method(req_cfg.method.as_deref().unwrap_or("GET"));
        if let Some(ref sig) = req_cfg.signal
            && sig.is_aborted()
        {
            return Err(aborted_err(sig));
        }

        let retry_policy =
            resolve_retry_policy(config.retry.as_ref(), &method, req_cfg.body.is_stream());
        let resolved_proxy = self.shared.resolve_proxy(&url, &config)?;
        let resolved_tls = config.tls.clone().map(Arc::new);
        let mut attempt: u32 = 0;

        loop {
            if let Some(ref sig) = req_cfg.signal
                && sig.is_aborted()
            {
                return Err(aborted_err(sig));
            }
            let auto_decompress = config.effective_auto_decompress();
            let build_headers = || {
                let mut headers = HttpHeaders::new();
                if !config.headers.is_empty() {
                    apply_header_patch(&mut headers, &config.headers);
                }
                if let Some(ct) = req_cfg.body.default_content_type()
                    && !headers.contains("content-type")
                {
                    headers.set("content-type", ct);
                }
                let caller_ae = headers.contains("accept-encoding");
                let caller_range = headers.contains("range");
                #[cfg(not(target_arch = "wasm32"))]
                if auto_decompress && !caller_ae && !caller_range {
                    headers.set("accept-encoding", crate::decompress::AUTO_ACCEPT_ENCODING);
                }
                let explicit_cookie = headers.contains("cookie");
                if !explicit_cookie
                    && let Some(ref store) = config.cookie_store
                    && let Some(hdr) = store.cookie_header_for_url(&url)
                {
                    headers.set("cookie", hdr);
                }
                (headers, explicit_cookie, caller_ae, caller_range)
            };

            let (headers, explicit_cookie, caller_ae, caller_range) = build_headers();
            let attempt_signal = make_attempt_signal(req_cfg.signal.as_ref(), config.timeout);
            let effective_connect_timeout = config.connect_timeout.or_else(|| {
                let t = config.timeout?;
                match resolved_proxy.as_ref().map(|(p, _)| p) {
                    Some(ProxyDescriptor::Socks(desc)) => Some(match desc.timeout {
                        Some(dt) if dt > 0 => t.min(dt),
                        _ => t,
                    }),
                    _ => Some(t),
                }
            });

            let make_init = |hdrs: HttpHeaders, redirect: RedirectMode| FetchInit {
                method: method.clone(),
                headers: hdrs,
                body: req_cfg.body.clone(),
                keep_alive: config.keep_alive,
                redirect,
                max_redirects: config.max_redirects,
                connect_timeout: effective_connect_timeout,
                headers_timeout: config.headers_timeout,
                body_timeout: config.body_timeout,
                signal: attempt_signal.as_ref().map(|s| s.signal.clone()),
                proxy: resolved_proxy.as_ref().map(|(p, _)| p.clone()),
                pinned_addrs: req_cfg.pinned_addrs.clone(),
                block_private_ips: req_cfg.block_private_ips,
                allow_loopback: req_cfg.allow_loopback,
                tls: resolved_tls.clone(),
            };
            let init = make_init(headers, req_cfg.effective_redirect(&config));

            let events = self.ctx.events();
            let builtin = usize::from(
                self.shared
                    .builtin_fetch_hook_active
                    .load(Ordering::Acquire),
            );
            let listeners = events.listener_count(HttpFetchEvent::NAME);
            let bypass_hooks = listeners == 0
                || (listeners <= builtin && matches!(url.scheme(), "http" | "https"));

            let mut saved_cookies_direct = false;
            let attempt_result = if bypass_hooks {
                let initial_scope = resolved_proxy.as_ref().map(|(_, s)| s.clone());
                let direct_fut = async {
                    if init.redirect != RedirectMode::Follow {
                        let res = self
                            .shared
                            .transport
                            .fetch(url.clone(), init, initial_scope)
                            .await;
                        if let Ok(ref resp) = res {
                            store_response_cookies(&config, &url, resp);
                            saved_cookies_direct = config.cookie_store.is_some();
                        }
                        return Ok(res);
                    }
                    let max_redirects = init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                    let mut first_init = init;
                    first_init.redirect = RedirectMode::Manual;
                    let first_resp = match self
                        .shared
                        .transport
                        .fetch(url.clone(), first_init, initial_scope)
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => return Ok(Err(e)),
                    };
                    store_response_cookies(&config, &url, &first_resp);
                    let Some(loc) = redirect_location(&first_resp) else {
                        saved_cookies_direct = true;
                        return Ok(Ok(first_resp));
                    };
                    let prev_status = first_resp.status;
                    first_resp.cancel();
                    if max_redirects == 0 {
                        return Ok(Err(HttpError::redirect_error(
                            &method,
                            url.as_str(),
                            "too many redirects",
                        )));
                    }
                    let (redirect_hdrs, explicit_cookie_origin, _, _) = build_headers();
                    Ok(follow_redirects_loop(
                        &self.shared,
                        &config,
                        url.clone(),
                        Some(make_init(redirect_hdrs, RedirectMode::Manual)),
                        None,
                        explicit_cookie_origin,
                        Some((prev_status, loc)),
                        max_redirects,
                        true,
                        &method,
                        &mut saved_cookies_direct,
                    )
                    .await)
                };
                run_with_timeout(
                    direct_fut,
                    config.timeout,
                    &method,
                    &display_url,
                    req_cfg.signal.as_ref(),
                    attempt_signal.as_ref().and_then(|s| s.controller.as_ref()),
                )
                .await
            } else {
                let payload = Arc::new(HttpFetchPayload {
                    url: url.clone(),
                    init: Mutex::new(init),
                    config: config.clone(),
                });
                let (s_in, rp_in, cfg_in, p_in) = (
                    Arc::clone(&self.shared),
                    resolved_proxy.clone(),
                    config.clone(),
                    Arc::clone(&payload),
                );
                let saved_flag = Arc::new(AtomicBool::new(false));
                let saved_in = Arc::clone(&saved_flag);
                let cascade_fut =
                    events.cascade_async::<HttpFetchEvent, _>(Arc::clone(&payload), move || {
                        Box::pin(async move {
                            let mut cur_init = p_in.init();
                            let initial_scope = match (&rp_in, &cur_init.proxy) {
                                (Some((op, os)), Some(cp)) if op == cp => Some(os.clone()),
                                _ => None,
                            };
                            if cur_init.redirect != RedirectMode::Follow {
                                let res = s_in
                                    .transport
                                    .fetch(p_in.url.clone(), cur_init, initial_scope)
                                    .await;
                                if let Ok(ref resp) = res {
                                    store_response_cookies(&cfg_in, &p_in.url, resp);
                                    if cfg_in.cookie_store.is_some() {
                                        saved_in.store(true, Ordering::Release);
                                    }
                                }
                                return Ok(res);
                            }
                            let max_redirects =
                                cur_init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                            let listener_overrode =
                                cur_init.proxy != rp_in.as_ref().map(|(p, _)| p.clone());
                            cur_init.redirect = RedirectMode::Manual;
                            let mut saved = false;
                            let res = follow_redirects_loop(
                                &s_in,
                                &cfg_in,
                                p_in.url.clone(),
                                Some(cur_init),
                                initial_scope,
                                explicit_cookie,
                                None,
                                max_redirects,
                                !listener_overrode,
                                "GET",
                                &mut saved,
                            )
                            .await;
                            if saved {
                                saved_in.store(true, Ordering::Release);
                            }
                            Ok(res)
                        })
                    });
                let res = run_with_timeout(
                    cascade_fut,
                    config.timeout,
                    &method,
                    &display_url,
                    req_cfg.signal.as_ref(),
                    attempt_signal.as_ref().and_then(|s| s.controller.as_ref()),
                )
                .await;
                saved_cookies_direct = saved_flag.load(Ordering::Acquire);
                res
            };

            let mut response = match attempt_result {
                Ok(resp) => resp,
                Err(err) => {
                    drop(attempt_signal);
                    let caller_aborted =
                        req_cfg.signal.as_ref().is_some_and(AbortSignal::is_aborted);
                    if !caller_aborted
                        && attempt < retry_policy.max_retries
                        && err.code().is_some_and(HttpErrorCode::is_retryable)
                    {
                        sleep_with_signal(
                            compute_backoff_delay(attempt, &retry_policy, None),
                            req_cfg.signal.as_ref(),
                        )
                        .await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            };

            if !saved_cookies_direct && let Some(ref store) = config.cookie_store {
                let set_cookies = response.headers.get_all("set-cookie");
                if !set_cookies.is_empty() {
                    let target = Url::parse(&response.url).unwrap_or_else(|_| url.clone());
                    store.store_response_cookies(&target, set_cookies);
                }
            }

            if attempt < retry_policy.max_retries
                && retry_policy.status_codes.contains(&response.status)
            {
                let wait = compute_backoff_delay(
                    attempt,
                    &retry_policy,
                    response.headers.get("retry-after"),
                );
                response.cancel();
                drop(attempt_signal);
                sleep_with_signal(wait, req_cfg.signal.as_ref()).await?;
                attempt += 1;
                continue;
            }

            let max_body_bytes = config.effective_max_body_bytes();
            response.apply_consumer_limits(max_body_bytes, config.effective_max_sse_event_bytes());
            #[cfg(not(target_arch = "wasm32"))]
            crate::decompress::maybe_decompress_response(
                &mut response,
                &method,
                auto_decompress,
                caller_ae,
                caller_range,
                max_body_bytes,
                config.effective_max_decompression_ratio(),
            )?;
            #[cfg(target_arch = "wasm32")]
            let _ = (auto_decompress, caller_ae, caller_range);
            if let Some(sub) = attempt_signal.and_then(|s| s.subscription) {
                response.body.attach_abort_guard(sub);
            }
            response.meta = Some(HttpRequestMeta {
                method,
                url: display_url,
            });
            return Ok(response);
        }
    }

    pub(super) async fn decode_response(
        &self,
        response: HttpResponse,
        validate_status: Option<StatusValidator>,
        response_type: Option<ResponseType>,
    ) -> Result<DecodedValue, HttpError> {
        if !validate_status.map_or_else(
            || default_validate_status(response.status),
            |f| f(response.status),
        ) {
            let (m, u) = response.meta.as_ref().map_or((None, None), |m| {
                (Some(m.method.clone()), Some(m.url.clone()))
            });
            return Err(HttpError::status_error(m, u, response));
        }
        match response_type {
            None => {
                let mt = response
                    .headers
                    .get("content-type")
                    .unwrap_or("")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if mt == "application/json" || mt.ends_with("+json") {
                    Ok(DecodedValue::Json(response.json_bytes().await?))
                } else if mt.starts_with("text/") {
                    Ok(DecodedValue::Text(response.text().await?))
                } else {
                    Ok(DecodedValue::Bytes(response.bytes().await?))
                }
            }
            Some(ResponseType::Json) => Ok(DecodedValue::Json(response.json_bytes().await?)),
            Some(ResponseType::Text) => Ok(DecodedValue::Text(response.text().await?)),
            Some(ResponseType::Bytes) => Ok(DecodedValue::Bytes(response.bytes().await?)),
            Some(ResponseType::Headers) => Ok(DecodedValue::Headers(response.headers)),
            Some(ResponseType::Stream) => Ok(DecodedValue::Stream(response.stream())),
            Some(ResponseType::EventStream) => {
                Ok(DecodedValue::EventStream(response.event_stream()))
            }
            Some(ResponseType::Custom(name)) => {
                let dec = read(&self.shared.decoders).get(&name).cloned();
                match dec {
                    Some(f) => f(response).await,
                    None => Err(HttpError::config_error(format!(
                        "Unknown responseType: {name}"
                    ))),
                }
            }
        }
    }
}

pub(super) struct AttemptSignal {
    pub(super) signal: AbortSignal,
    pub(super) controller: Option<AbortController>,
    pub(super) subscription: Option<AbortSubscription>,
}

pub(super) fn make_attempt_signal(
    caller: Option<&AbortSignal>,
    timeout_ms: Option<u64>,
) -> Option<AttemptSignal> {
    match (caller, timeout_ms) {
        (None, None) => None,
        (Some(sig), None) => Some(AttemptSignal {
            signal: sig.clone(),
            controller: None,
            subscription: None,
        }),
        (None, Some(_)) => {
            let ctrl = AbortController::new();
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: None,
            })
        }
        (Some(sig), Some(_)) => {
            let ctrl = AbortController::new();
            let c2 = ctrl.clone();
            let sub = sig.on_abort_scoped(move |reason| c2.abort(reason.to_owned()));
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: Some(sub),
            })
        }
    }
}

pub(super) fn aborted_err(sig: &AbortSignal) -> HttpError {
    HttpError::aborted(sig.reason().unwrap_or_else(|| "aborted".to_owned()))
}

pub(super) async fn sleep_with_signal(
    ms: u64,
    signal: Option<&AbortSignal>,
) -> Result<(), HttpError> {
    if let Some(sig) = signal
        && sig.is_aborted()
    {
        return Err(aborted_err(sig));
    }
    if ms == 0 {
        return Ok(());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let sleep = tokio::time::sleep(std::time::Duration::from_millis(ms));
        if let Some(sig) = signal {
            tokio::select! {
                _ = sleep => Ok(()),
                reason = sig.cancelled() => Err(HttpError::aborted(reason)),
            }
        } else {
            sleep.await;
            Ok(())
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(())
    }
}

/// Fluent HTTP request builder.
#[must_use = "RequestBuilder does nothing until `.send().await` or `.send_decoded().await` is called"]
pub struct RequestBuilder<'a> {
    pub(super) client: &'a Http,
    pub(super) url: String,
    pub(super) config: RequestConfig,
    pub(super) error: Option<HttpError>,
}

impl fmt::Debug for RequestBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("method", &self.config.method)
            .field("url", &self.url)
            .field("has_error", &self.error.is_some())
            .finish()
    }
}

impl<'a> RequestBuilder<'a> {
    fn try_cfg(
        mut self,
        f: impl FnOnce(RequestConfig) -> Result<RequestConfig, HttpError>,
    ) -> Self {
        if self.error.is_none() {
            match f(std::mem::take(&mut self.config)) {
                Ok(updated) => self.config = updated,
                Err(err) => self.error = Some(err),
            }
        }
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.header(name, value);
        self
    }
    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.append_header(name, value);
        self
    }
    pub fn omit_header(mut self, name: impl Into<String>) -> Self {
        self.config = self.config.omit_header(name);
        self
    }
    pub fn headers(mut self, patch: HeaderPatch) -> Self {
        self.config = self.config.headers(patch);
        self
    }
    pub fn bearer_auth(self, token: impl AsRef<str>) -> Self {
        self.try_cfg(|c| c.bearer_auth(token))
    }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(
        self,
        username: U,
        password: Option<P>,
    ) -> Self {
        self.try_cfg(|c| c.basic_auth(username, password))
    }
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.param(key, value);
        self
    }
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(
        mut self,
        pairs: I,
    ) -> Self {
        self.config = self.config.params(pairs);
        self
    }
    pub fn query<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_cfg(|c| c.query(value))
    }
    pub fn body(mut self, body: impl Into<RequestBody>) -> Self {
        self.config = self.config.body(body.into());
        self
    }
    pub fn json<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_cfg(|c| c.json(value))
    }
    pub fn postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Self {
        if self.error.is_none() {
            match RequestBody::postcard(value) {
                Ok(b) => self.config.body = b,
                Err(e) => self.error = Some(e),
            }
        }
        self
    }
    pub fn form<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_cfg(|c| c.form(value))
    }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
        mut self,
        pairs: I,
    ) -> Self {
        self.config = self.config.form_pairs(pairs);
        self
    }
    pub fn multipart(mut self, form: MultipartForm) -> Self {
        self.config = self.config.multipart(form);
        self
    }
    pub fn timeout(mut self, ms: u64) -> Self {
        self.config = self.config.timeout(ms);
        self
    }
    pub fn connect_timeout(mut self, ms: u64) -> Self {
        self.config = self.config.connect_timeout(ms);
        self
    }
    pub fn headers_timeout(mut self, ms: u64) -> Self {
        self.config = self.config.headers_timeout(ms);
        self
    }
    pub fn body_timeout(mut self, ms: u64) -> Self {
        self.config = self.config.body_timeout(ms);
        self
    }
    pub fn redirect(mut self, mode: RedirectMode) -> Self {
        self.config = self.config.redirect(mode);
        self
    }
    pub fn max_redirects(mut self, n: usize) -> Self {
        self.config = self.config.max_redirects(n);
        self
    }
    pub fn max_body_bytes(mut self, n: usize) -> Self {
        self.config = self.config.max_body_bytes(n);
        self
    }
    pub fn max_sse_event_bytes(mut self, n: usize) -> Self {
        self.config = self.config.max_sse_event_bytes(n);
        self
    }
    pub fn auto_decompress(mut self, enabled: bool) -> Self {
        self.config = self.config.auto_decompress(enabled);
        self
    }
    pub fn max_decompression_ratio(mut self, ratio: usize) -> Self {
        self.config = self.config.max_decompression_ratio(ratio);
        self
    }
    pub fn cookie_store(mut self, store: Arc<dyn CookieStore>) -> Self {
        self.config = self.config.cookie_store(store);
        self
    }
    pub fn proxy_agent(mut self, proxy: impl Into<String>) -> Self {
        self.config = self.config.proxy_agent(proxy);
        self
    }
    pub fn no_proxy(mut self, entries: Vec<String>) -> Self {
        self.config = self.config.no_proxy(entries);
        self
    }
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.config = self.config.retry(retry);
        self
    }
    pub fn signal(mut self, signal: AbortSignal) -> Self {
        self.config = self.config.signal(signal);
        self
    }
    pub fn pinned_addrs(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.config = self.config.pinned_addrs(addrs);
        self
    }
    pub fn block_private_ips(mut self, block: bool) -> Self {
        self.config = self.config.block_private_ips(block);
        self
    }
    pub fn allow_loopback(mut self, allow: bool) -> Self {
        self.config = self.config.allow_loopback(allow);
        self
    }
    pub fn response_type(mut self, rt: ResponseType) -> Self {
        self.config = self.config.response_type(rt);
        self
    }
    pub fn validate_status<F: Fn(u16) -> bool + Send + Sync + 'static>(mut self, f: F) -> Self {
        self.config = self.config.validate_status(f);
        self
    }

    pub async fn send(self) -> Result<HttpResponse, HttpError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        self.client.request(&self.url, self.config).await
    }

    pub async fn send_decoded(mut self) -> Result<DecodedValue, HttpError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        let is_head = self
            .config
            .method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
        let validate_status = self.config.validate_status.take();
        let response_type = self
            .config
            .response_type
            .take()
            .or_else(|| is_head.then_some(ResponseType::Headers));
        let resp = self.client.request(&self.url, self.config).await?;
        self.client
            .decode_response(resp, validate_status, response_type)
            .await
    }
}
