#[cfg(feature = "http-bridge")]
use super::policy::WasmHttpPolicy;
use crate::abi::{HttpRpcRequest, HttpRpcResponse, SERVICE_HTTP, decode_postcard, encode_postcard};
#[cfg(feature = "http-bridge")]
use crate::bridges::routing::{ContextMethodFn, build_context_routed_service};
use crate::bridges::routing::{MethodFn, build_routed_service};
use crate::host::WasmRpcService;
#[cfg(feature = "http-bridge")]
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::sync::Arc;

/// Async handler callback invoked by [`http_rpc_service`] for outbound HTTP requests.
pub type HttpRpcExecutor = Arc<
    dyn Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed by an async HTTP executor.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
pub fn http_rpc_service<F>(executor: F) -> WasmRpcService
where
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
{
    let executor: HttpRpcExecutor = Arc::new(executor);
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |payload| {
            let executor = Arc::clone(&executor);
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let resp = executor(req).await?;
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_HTTP, routes)
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed directly by [`cordis_http::Http`]
/// using [`WasmHttpPolicy::default()`] for SSRF protection and manifest host allowlists.
///
/// Enforces the calling plugin's `max_payload_bytes` limit while streaming the response body
/// so an oversized upstream response cannot exhaust host memory.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service(http: Arc<cordis_http::Http>) -> WasmRpcService {
    http_client_rpc_service_with_policy(http, WasmHttpPolicy::default())
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed directly by [`cordis_http::Http`]
/// enforcing an explicit [`WasmHttpPolicy`] (SSRF IP/scheme checks, per-hop redirect
/// re-validation with [`cordis_http::RedirectMode::Manual`], and per-plugin manifest
/// `allowed_outbound_hosts`).
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service_with_policy(
    http: Arc<cordis_http::Http>,
    policy: WasmHttpPolicy,
) -> WasmRpcService {
    let policy = Arc::new(policy);
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |caller, payload| {
            let http = Arc::clone(&http);
            let policy = Arc::clone(&policy);
            let max_payload_bytes = caller.max_payload_bytes();
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                if req.url.trim().is_empty() {
                    return Err("http request url must be non-empty".to_owned());
                }

                let mut current_url = req.url;
                let mut current_method = if req.method.trim().is_empty() {
                    "GET".to_owned()
                } else {
                    req.method.to_ascii_uppercase()
                };
                let mut current_headers = req.headers;
                let mut current_body = cordis_http::Bytes::from(req.body);
                let timeout_ms = req.timeout_ms;

                for hop in 0..=policy.max_redirects {
                    let (validated_url, pinned_addrs) = policy
                        .validate_and_resolve_url(&current_url, &caller)
                        .await?;

                    let mut cfg = cordis_http::RequestConfig::new();
                    cfg.method = Some(current_method.clone());
                    cfg.redirect = cordis_http::RedirectMode::Manual;
                    cfg.pinned_addrs = Some(pinned_addrs);
                    cfg.block_private_ips = !policy.allow_private_ips;
                    cfg.allow_loopback = policy.allow_loopback;
                    for (name, value) in &current_headers {
                        if is_forbidden_plugin_request_header(name) {
                            continue;
                        }
                        cfg.config.headers.push_append(name.clone(), value.clone());
                    }
                    if let Some(ms) = timeout_ms {
                        cfg.config.timeout = Some(ms);
                    }
                    if !current_body.is_empty() {
                        cfg.body = cordis_http::RequestBody::bytes(current_body.clone());
                    }

                    let response = http
                        .request(validated_url.as_str(), cfg)
                        .await
                        .map_err(|err| err.to_string())?;
                    let status = response.status;

                    let location = if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        response
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                            .map(|(_, v)| v.to_owned())
                    } else {
                        None
                    };

                    if let Some(loc) = location {
                        response.body.cancel();
                        if hop >= policy.max_redirects {
                            return Err(format!(
                                "http redirect limit exceeded: max {} redirects allowed",
                                policy.max_redirects
                            ));
                        }
                        let next_url = validated_url
                            .join(&loc)
                            .map_err(|err| format!("invalid redirect location \"{loc}\": {err}"))?;
                        // Strip sensitive credentials and Host if redirecting cross-origin.
                        if next_url.origin() != validated_url.origin() {
                            current_headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("authorization")
                                    && !k.eq_ignore_ascii_case("cookie")
                                    && !k.eq_ignore_ascii_case("proxy-authorization")
                                    && !k.eq_ignore_ascii_case("host")
                            });
                        }
                        if status == 303
                            || ((status == 301 || status == 302) && current_method == "POST")
                        {
                            if current_method != "HEAD" {
                                current_method = "GET".to_owned();
                            }
                            current_body = cordis_http::Bytes::new();
                            current_headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("content-length")
                                    && !k.eq_ignore_ascii_case("content-type")
                                    && !k.eq_ignore_ascii_case("transfer-encoding")
                            });
                        }
                        current_url = next_url.into();
                        continue;
                    }

                    let headers: Vec<(String, String)> = response
                        .headers
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();

                    let initial_capacity =
                        response_initial_capacity(&response.headers, max_payload_bytes);
                    let mut body = Vec::with_capacity(initial_capacity);
                    let mut stream = response.stream();
                    while let Some(chunk) = stream.next().await {
                        let bytes = chunk.map_err(|err| err.to_string())?;
                        if body.len().saturating_add(bytes.len()) > max_payload_bytes {
                            response.body.cancel();
                            return Err(format!(
                                "http response body exceeds max_payload_bytes ({max_payload_bytes})"
                            ));
                        }
                        body.extend_from_slice(&bytes);
                    }

                    let rpc_resp = HttpRpcResponse {
                        status,
                        headers,
                        body,
                    };
                    return encode_postcard(&rpc_resp).map_err(|err| err.to_string());
                }

                Err(format!(
                    "http redirect limit exceeded: max {} redirects allowed",
                    policy.max_redirects
                ))
            })
        }),
    );
    build_context_routed_service(SERVICE_HTTP, routes)
}

#[cfg(feature = "http-bridge")]
#[inline]
fn is_forbidden_plugin_request_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("host")
}

#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub fn response_initial_capacity(
    headers: &cordis_http::HttpHeaders,
    max_payload_bytes: usize,
) -> usize {
    if headers.contains("content-encoding") {
        return 0;
    }
    let Some(raw) = headers.get("content-length") else {
        return 0;
    };
    let Some(cl) = raw.trim().parse::<u64>().ok() else {
        return 0;
    };
    usize::try_from(cl)
        .unwrap_or(max_payload_bytes)
        .min(max_payload_bytes)
}
