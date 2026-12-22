use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::EventKey;
use cordis_core::lock::read;
use url::Url;

use crate::body::{DecodedValue, HttpRequestMeta, HttpResponse, RequestBody};
use crate::config::{
    HttpHeaders, HttpProxyScope, ProxyDescriptor, RedirectMode, RequestConfig, ResponseType,
    StatusValidator, apply_header_patch, default_validate_status, normalize_method,
    redirect_changes_host_or_port, resolve_url, sanitize_parsed_url, sanitize_url,
};
use crate::error::{HttpError, HttpErrorCode};
use crate::events::{AbortSignal, FetchInit, HttpFetchEvent, HttpFetchPayload};
use crate::retry::{compute_backoff_delay, resolve_retry_policy};

use super::client::Http;
use super::proxy_cache::DEFAULT_MAX_REDIRECTS;
use super::runtime::{make_attempt_signal, run_with_timeout, sleep_with_signal};

impl Http {
    /// Sends an HTTP request and returns the raw [`HttpResponse`] (with retries, timeout, and
    /// `http/fetch` cascade support).
    pub async fn request(
        &self,
        raw_url: &str,
        req_cfg: RequestConfig,
    ) -> Result<HttpResponse, HttpError> {
        let mut config = self.resolve_config(if req_cfg.config.is_empty() {
            None
        } else {
            Some(&req_cfg.config)
        });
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
            return Err(HttpError::aborted(
                sig.reason().unwrap_or_else(|| "aborted".to_owned()),
            ));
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
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }

            let auto_decompress = config.effective_auto_decompress();
            let build_initial_headers = || {
                let mut headers = HttpHeaders::new();
                if !config.headers.is_empty() {
                    apply_header_patch(&mut headers, &config.headers);
                }
                if let Some(default_ct) = req_cfg.body.default_content_type()
                    && !headers.contains("content-type")
                {
                    headers.set("content-type", default_ct);
                }
                let caller_supplied_accept_encoding = headers.contains("accept-encoding");
                let caller_supplied_range = headers.contains("range");
                #[cfg(not(target_arch = "wasm32"))]
                if auto_decompress && !caller_supplied_accept_encoding && !caller_supplied_range {
                    headers.set("accept-encoding", crate::decompress::AUTO_ACCEPT_ENCODING);
                }
                let explicit_cookie = headers.contains("cookie");
                if !explicit_cookie
                    && let Some(ref store) = config.cookie_store
                    && let Some(cookie_hdr) = store.cookie_header_for_url(&url)
                {
                    headers.set("cookie", cookie_hdr);
                }
                (
                    headers,
                    explicit_cookie,
                    caller_supplied_accept_encoding,
                    caller_supplied_range,
                )
            };

            let (headers, explicit_cookie, caller_supplied_accept_encoding, caller_supplied_range) =
                build_initial_headers();

            // Combine caller signal with per-attempt timeout signal if timeout is configured.
            let attempt_signal = make_attempt_signal(req_cfg.signal.as_ref(), config.timeout);

            let effective_connect_timeout = config.connect_timeout.or_else(|| {
                let t = config.timeout?;
                match resolved_proxy.as_ref().map(|(p, _)| p) {
                    Some(ProxyDescriptor::Socks(desc)) => match desc.timeout {
                        Some(dt) if dt > 0 => Some(t.min(dt)),
                        _ => Some(t),
                    },
                    _ => Some(t),
                }
            });

            let init = FetchInit {
                method: method.clone(),
                headers,
                body: req_cfg.body.clone(),
                keep_alive: config.keep_alive,
                redirect: req_cfg.effective_redirect(&config),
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

            let events = self.ctx.events();
            let builtin_hooks = usize::from(
                self.shared
                    .builtin_fetch_hook_active
                    .load(Ordering::Acquire),
            );
            let listener_count = events.listener_count(HttpFetchEvent::NAME);
            let can_bypass_fetch_hooks = listener_count == 0
                || (listener_count <= builtin_hooks && matches!(url.scheme(), "http" | "https"));

            let mut saved_final_cookies_direct = false;
            let attempt_result: Result<HttpResponse, HttpError> = if can_bypass_fetch_hooks {
                let initial_scope = resolved_proxy.as_ref().map(|(_, s)| s.clone());
                let direct_fut = async {
                    if init.redirect != RedirectMode::Follow {
                        let res = self
                            .shared
                            .transport
                            .fetch(url.clone(), init, initial_scope)
                            .await;
                        if let Ok(ref resp) = res
                            && let Some(ref store) = config.cookie_store
                        {
                            let set_cookies = resp.headers.get_all("set-cookie");
                            if !set_cookies.is_empty() {
                                store.store_response_cookies(&url, set_cookies);
                            }
                            saved_final_cookies_direct = true;
                        }
                        return Ok(res);
                    }

                    let max_redirects = init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                    let mut first_init = init;
                    first_init.redirect = RedirectMode::Manual;

                    // Hop 0: move `first_init` and `initial_scope` without cloning so
                    // non-redirect responses and `max_redirects == 0` avoid redundant clones.
                    let first_response = match self
                        .shared
                        .transport
                        .fetch(url.clone(), first_init, initial_scope)
                        .await
                    {
                        Ok(resp) => resp,
                        Err(err) => return Ok(Err(err)),
                    };

                    if let Some(ref store) = config.cookie_store {
                        let set_cookies = first_response.headers.get_all("set-cookie");
                        if !set_cookies.is_empty() {
                            store.store_response_cookies(&url, set_cookies);
                        }
                    }

                    let first_is_redirect =
                        matches!(first_response.status, 301 | 302 | 303 | 307 | 308);
                    let first_location = if first_is_redirect {
                        first_response
                            .headers
                            .get("location")
                            .map(ToOwned::to_owned)
                    } else {
                        None
                    };

                    let Some(mut pending_loc) = first_location else {
                        saved_final_cookies_direct = true;
                        return Ok(Ok(first_response));
                    };

                    let mut prev_status = first_response.status;
                    first_response.cancel();
                    if max_redirects == 0 {
                        return Ok(Err(HttpError::redirect_error(
                            &method,
                            url.as_str(),
                            "too many redirects",
                        )));
                    }

                    // Reconstruct mutable redirect state only when a redirect actually occurs.
                    let (redirect_headers, mut explicit_cookie_on_origin, _, _) =
                        build_initial_headers();
                    let mut cur_url = url.clone();
                    let mut cur_init = Some(FetchInit {
                        method: method.clone(),
                        headers: redirect_headers,
                        body: req_cfg.body.clone(),
                        keep_alive: config.keep_alive,
                        redirect: RedirectMode::Manual,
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
                    });
                    let mut cur_scope: Option<HttpProxyScope>;
                    let mut hops = 0usize;

                    let result = loop {
                        let init_mut = cur_init.as_mut().expect("redirect init present");
                        let next_url = match cur_url.join(&pending_loc) {
                            Ok(u) => u,
                            Err(e) => {
                                break Err(HttpError::redirect_error(
                                    &init_mut.method,
                                    cur_url.as_str(),
                                    format!(
                                        "invalid redirect location {}: {e}",
                                        sanitize_url(&pending_loc)
                                    ),
                                ));
                            }
                        };
                        if !matches!(next_url.scheme(), "http" | "https") {
                            break Err(HttpError::redirect_error(
                                &init_mut.method,
                                cur_url.as_str(),
                                format!(
                                    "unsupported redirect scheme \"{}\" in {}",
                                    next_url.scheme(),
                                    sanitize_url(&pending_loc)
                                ),
                            ));
                        }
                        if next_url.origin() != cur_url.origin() {
                            init_mut.headers.remove("authorization");
                            init_mut.headers.remove("cookie");
                            init_mut.headers.remove("proxy-authorization");
                            explicit_cookie_on_origin = false;
                        }
                        if redirect_changes_host_or_port(&cur_url, &next_url) {
                            init_mut.pinned_addrs = None;
                        }
                        if !explicit_cookie_on_origin && let Some(ref store) = config.cookie_store {
                            init_mut.headers.remove("cookie");
                            if let Some(cookie_hdr) = store.cookie_header_for_url(&next_url) {
                                init_mut.headers.set("cookie", cookie_hdr);
                            }
                        }
                        if prev_status == 303
                            || ((prev_status == 301 || prev_status == 302)
                                && init_mut.method == "POST")
                        {
                            init_mut.method = "GET".to_owned();
                            init_mut.body = RequestBody::Empty;
                            init_mut.headers.remove("content-length");
                            init_mut.headers.remove("content-type");
                            init_mut.headers.remove("transfer-encoding");
                        }
                        match self.shared.resolve_proxy(&next_url, &config) {
                            Ok(next_resolved) => {
                                init_mut.proxy = next_resolved.as_ref().map(|(p, _)| p.clone());
                                cur_scope = next_resolved.map(|(_, s)| s);
                            }
                            Err(err) => break Err(err),
                        }
                        cur_url = next_url;
                        hops += 1;

                        let is_final_hop = hops >= max_redirects;
                        let (hop_init, hop_scope, hop_method_for_err) = if is_final_hop {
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
                        let response = match self
                            .shared
                            .transport
                            .fetch(cur_url.clone(), hop_init, hop_scope)
                            .await
                        {
                            Ok(resp) => resp,
                            Err(err) => break Err(err),
                        };

                        if let Some(ref store) = config.cookie_store {
                            let set_cookies = response.headers.get_all("set-cookie");
                            if !set_cookies.is_empty() {
                                store.store_response_cookies(&cur_url, set_cookies);
                            }
                        }

                        let is_redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
                        let location = if is_redirect {
                            response.headers.get("location").map(ToOwned::to_owned)
                        } else {
                            None
                        };

                        let Some(loc) = location else {
                            saved_final_cookies_direct = true;
                            break Ok(response);
                        };

                        prev_status = response.status;
                        response.cancel();
                        if is_final_hop {
                            break Err(HttpError::redirect_error(
                                hop_method_for_err.as_deref().unwrap_or(&method),
                                cur_url.as_str(),
                                "too many redirects",
                            ));
                        }
                        pending_loc = loc;
                    };
                    Ok(result)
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

                let shared_for_inner = Arc::clone(&self.shared);
                let resolved_proxy_for_inner = resolved_proxy.clone();
                let config_for_inner = config.clone();
                let payload_for_inner = Arc::clone(&payload);
                let saved_final_cookies = Arc::new(AtomicBool::new(false));
                let saved_final_cookies_inner = Arc::clone(&saved_final_cookies);

                let cascade_fut =
                    events.cascade_async::<HttpFetchEvent, _>(Arc::clone(&payload), move || {
                        Box::pin(async move {
                            let current_init = payload_for_inner.init();
                            let initial_scope =
                                match (&resolved_proxy_for_inner, &current_init.proxy) {
                                    (Some((orig_proxy, orig_scope)), Some(cur_proxy))
                                        if orig_proxy == cur_proxy =>
                                    {
                                        Some(orig_scope.clone())
                                    }
                                    _ => None,
                                };

                            if current_init.redirect != RedirectMode::Follow {
                                let res = shared_for_inner
                                    .transport
                                    .fetch(
                                        payload_for_inner.url.clone(),
                                        current_init,
                                        initial_scope,
                                    )
                                    .await;
                                if let Ok(ref resp) = res
                                    && let Some(ref store) = config_for_inner.cookie_store
                                {
                                    let set_cookies = resp.headers.get_all("set-cookie");
                                    if !set_cookies.is_empty() {
                                        store.store_response_cookies(
                                            &payload_for_inner.url,
                                            set_cookies,
                                        );
                                    }
                                    saved_final_cookies_inner.store(true, Ordering::Release);
                                }
                                return Ok(res);
                            }

                            // Drive RedirectMode::Follow here so every redirect hop re-evaluates
                            // `no_proxy` / `resolve_proxy(&next_url, &config)` and cookie jar state
                            // unless an `http/fetch` listener explicitly overrode `init.proxy`.
                            let max_redirects =
                                current_init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
                            let listener_overrode_proxy = current_init.proxy
                                != resolved_proxy_for_inner.as_ref().map(|(p, _)| p.clone());
                            let mut cur_url = payload_for_inner.url.clone();
                            let mut cur_init = current_init;
                            cur_init.redirect = RedirectMode::Manual;
                            let mut cur_init = Some(cur_init);
                            let mut cur_scope = initial_scope;
                            let mut explicit_cookie_on_origin = explicit_cookie;
                            let mut hops = 0usize;

                            let result = loop {
                                let is_final_hop = hops >= max_redirects;
                                let (hop_init, hop_scope, hop_method_for_err) = if is_final_hop {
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
                                let response = match shared_for_inner
                                    .transport
                                    .fetch(cur_url.clone(), hop_init, hop_scope)
                                    .await
                                {
                                    Ok(resp) => resp,
                                    Err(err) => break Err(err),
                                };

                                if let Some(ref store) = config_for_inner.cookie_store {
                                    let set_cookies = response.headers.get_all("set-cookie");
                                    if !set_cookies.is_empty() {
                                        store.store_response_cookies(&cur_url, set_cookies);
                                    }
                                }

                                let is_redirect =
                                    matches!(response.status, 301 | 302 | 303 | 307 | 308);
                                let location = if is_redirect {
                                    response.headers.get("location").map(ToOwned::to_owned)
                                } else {
                                    None
                                };

                                let Some(loc) = location else {
                                    saved_final_cookies_inner.store(true, Ordering::Release);
                                    break Ok(response);
                                };

                                response.cancel();
                                if is_final_hop {
                                    break Err(HttpError::redirect_error(
                                        hop_method_for_err.as_deref().unwrap_or("GET"),
                                        cur_url.as_str(),
                                        "too many redirects",
                                    ));
                                }
                                let init_mut = cur_init.as_mut().expect("redirect init present");
                                let next_url = match cur_url.join(&loc) {
                                    Ok(u) => u,
                                    Err(e) => {
                                        break Err(HttpError::redirect_error(
                                            &init_mut.method,
                                            cur_url.as_str(),
                                            format!(
                                                "invalid redirect location {}: {e}",
                                                sanitize_url(&loc)
                                            ),
                                        ));
                                    }
                                };
                                if !matches!(next_url.scheme(), "http" | "https") {
                                    break Err(HttpError::redirect_error(
                                        &init_mut.method,
                                        cur_url.as_str(),
                                        format!(
                                            "unsupported redirect scheme \"{}\" in {}",
                                            next_url.scheme(),
                                            sanitize_url(&loc)
                                        ),
                                    ));
                                }
                                if next_url.origin() != cur_url.origin() {
                                    init_mut.headers.remove("authorization");
                                    init_mut.headers.remove("cookie");
                                    init_mut.headers.remove("proxy-authorization");
                                    explicit_cookie_on_origin = false;
                                }
                                if redirect_changes_host_or_port(&cur_url, &next_url) {
                                    init_mut.pinned_addrs = None;
                                }
                                if !explicit_cookie_on_origin
                                    && let Some(ref store) = config_for_inner.cookie_store
                                {
                                    init_mut.headers.remove("cookie");
                                    if let Some(cookie_hdr) = store.cookie_header_for_url(&next_url)
                                    {
                                        init_mut.headers.set("cookie", cookie_hdr);
                                    }
                                }
                                if response.status == 303
                                    || ((response.status == 301 || response.status == 302)
                                        && init_mut.method == "POST")
                                {
                                    init_mut.method = "GET".to_owned();
                                    init_mut.body = RequestBody::Empty;
                                    init_mut.headers.remove("content-length");
                                    init_mut.headers.remove("content-type");
                                    init_mut.headers.remove("transfer-encoding");
                                }
                                if !listener_overrode_proxy {
                                    match shared_for_inner
                                        .resolve_proxy(&next_url, &config_for_inner)
                                    {
                                        Ok(next_resolved) => {
                                            init_mut.proxy =
                                                next_resolved.as_ref().map(|(p, _)| p.clone());
                                            cur_scope = next_resolved.map(|(_, s)| s);
                                        }
                                        Err(err) => break Err(err),
                                    }
                                }
                                cur_url = next_url;
                                hops += 1;
                            };
                            Ok(result)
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
                saved_final_cookies_direct = saved_final_cookies.load(Ordering::Acquire);
                res
            };

            let mut response = match attempt_result {
                Ok(resp) => resp,
                Err(err) => {
                    drop(attempt_signal);
                    let caller_aborted =
                        req_cfg.signal.as_ref().is_some_and(AbortSignal::is_aborted);
                    let retryable_err = err.code().is_some_and(HttpErrorCode::is_retryable);
                    if !caller_aborted && attempt < retry_policy.max_retries && retryable_err {
                        let wait_ms = compute_backoff_delay(attempt, &retry_policy, None);
                        sleep_with_signal(wait_ms, req_cfg.signal.as_ref()).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            };

            if !saved_final_cookies_direct && let Some(ref store) = config.cookie_store {
                let set_cookies = response.headers.get_all("set-cookie");
                if !set_cookies.is_empty() {
                    let target_url = Url::parse(&response.url).unwrap_or_else(|_| url.clone());
                    store.store_response_cookies(&target_url, set_cookies);
                }
            }

            if attempt < retry_policy.max_retries
                && retry_policy.status_codes.contains(&response.status)
            {
                let wait_ms = compute_backoff_delay(
                    attempt,
                    &retry_policy,
                    response.headers.get("retry-after"),
                );
                response.cancel();
                drop(attempt_signal);
                sleep_with_signal(wait_ms, req_cfg.signal.as_ref()).await?;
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
                caller_supplied_accept_encoding,
                caller_supplied_range,
                max_body_bytes,
                config.effective_max_decompression_ratio(),
            )?;
            #[cfg(target_arch = "wasm32")]
            let _ = (
                auto_decompress,
                caller_supplied_accept_encoding,
                caller_supplied_range,
            );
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
        let status_ok = match validate_status {
            Some(f) => f(response.status),
            None => default_validate_status(response.status),
        };
        if !status_ok {
            let meta = response.meta.clone();
            let method = meta.as_ref().map(|m| m.method.clone());
            let url = meta.as_ref().map(|m| m.url.clone());
            return Err(HttpError::status_error(method, url, response));
        }

        match response_type {
            None => {
                let ct = response.headers.get("content-type").unwrap_or("");
                let media_type = ct
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if media_type == "application/json" || media_type.ends_with("+json") {
                    Ok(DecodedValue::Json(response.json_bytes().await?))
                } else if media_type.starts_with("text/") {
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
                let decoder = read(&self.shared.decoders).get(&name).cloned();
                match decoder {
                    Some(f) => f(response).await,
                    None => Err(HttpError::config_error(format!(
                        "Unknown responseType: {name}"
                    ))),
                }
            }
        }
    }
}
