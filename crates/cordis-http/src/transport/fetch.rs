use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use ntex::Error as NtexError;
use ntex::client::Client;
use ntex::client::error::{ClientError, ConnectError as NtexClientConnectError};
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
use ntex::http::Method;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::time::Millis;
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::mpsc;
use url::Url;

use crate::body::{BodyChunk, HttpResponse, parse_content_length_header};
use crate::config::{
    HttpHeaders, HttpProxyScope, ProxyDescriptor, redirect_changes_host_or_port,
    sanitize_parsed_url, sanitize_url,
};
use crate::error::HttpError;
use crate::events::{AbortSignal, FetchInit};
use crate::proxy_pool::{LruProxyPool, ProxyKey};
use crate::ssrf::{SsrfDnsCache, is_blocked_ip};

use super::client_cache::{
    CachedPinnedClient, DirectTlsClientKey, LruClientCache, PinnedClientKey, TimeoutClientKey,
};
use super::connector::{
    CachedProxyClient, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HEADERS_TIMEOUT_MS, DirectConnector,
    INLINE_BUFFER_MAX_BYTES, PinnedTarget, SSRF_BLOCKED_PREFIX, build_cached_proxy_client,
    build_proxy_connector, build_shared_client_cfg, is_event_stream_headers, millis_from_u64,
    validate_request_headers,
};
use super::forward_proxy::{HttpForwardProxyConn, execute_http_forward_proxy};

const DEFAULT_MAX_REDIRECTS: usize = 20;

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_fetch(
    default_client: &Client,
    guarded_client: &Client,
    pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    guarded_pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    pinned_pool: &Rc<RefCell<LruClientCache<PinnedClientKey, CachedPinnedClient>>>,
    timeout_client_pool: &Rc<RefCell<LruClientCache<TimeoutClientKey, Client>>>,
    direct_tls_client_pool: &Rc<RefCell<LruClientCache<DirectTlsClientKey, Client>>>,
    http_tls: &Arc<RustlsClientConfig>,
    tls_digest: Option<[u8; 32]>,
    dns_cache: &SsrfDnsCache,
    mut url: Url,
    mut init: FetchInit,
    scope: Option<HttpProxyScope>,
) -> Result<HttpResponse, HttpError> {
    let max_redirects = init.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
    let mut hops = 0usize;

    loop {
        let response = execute_fetch_once(
            default_client,
            guarded_client,
            pool,
            guarded_pool,
            pinned_pool,
            timeout_client_pool,
            direct_tls_client_pool,
            http_tls,
            tls_digest,
            dns_cache,
            &url,
            &init,
            scope.as_ref(),
        )
        .await?;

        let is_redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        let location = if is_redirect {
            response.headers.get("location").map(ToOwned::to_owned)
        } else {
            None
        };

        let Some(loc) = location else {
            return Ok(response);
        };

        match init.redirect {
            crate::config::RedirectMode::Manual => return Ok(response),
            crate::config::RedirectMode::Error => {
                response.cancel();
                return Err(HttpError::redirect_error(
                    &init.method,
                    url.as_str(),
                    format!(
                        "unexpected redirect ({}) to {}",
                        response.status,
                        sanitize_url(&loc)
                    ),
                ));
            }
            crate::config::RedirectMode::Follow => {
                response.cancel();
                if hops >= max_redirects {
                    return Err(HttpError::redirect_error(
                        &init.method,
                        url.as_str(),
                        "too many redirects",
                    ));
                }
                let next_url = url.join(&loc).map_err(|e| {
                    HttpError::redirect_error(
                        &init.method,
                        url.as_str(),
                        format!("invalid redirect location {}: {e}", sanitize_url(&loc)),
                    )
                })?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(HttpError::redirect_error(
                        &init.method,
                        url.as_str(),
                        format!(
                            "unsupported redirect scheme \"{}\" in {}",
                            next_url.scheme(),
                            sanitize_url(&loc)
                        ),
                    ));
                }
                let cross_origin = next_url.origin() != url.origin();
                if cross_origin {
                    init.headers.remove("authorization");
                    init.headers.remove("cookie");
                    init.headers.remove("proxy-authorization");
                    init.headers.remove("host");
                }
                if redirect_changes_host_or_port(&url, &next_url) {
                    init.pinned_addrs = None;
                }
                if response.status == 303
                    || ((response.status == 301 || response.status == 302)
                        && init.method.eq_ignore_ascii_case("POST"))
                {
                    if !init.method.eq_ignore_ascii_case("HEAD") {
                        init.method = "GET".to_owned();
                    }
                    init.body = crate::body::RequestBody::Empty;
                    init.headers.remove("content-length");
                    init.headers.remove("content-type");
                    init.headers.remove("transfer-encoding");
                }
                url = next_url;
                hops += 1;
            }
        }
    }
}

fn extract_ssrf_message_from_io(io_err: &io::Error) -> Option<String> {
    if io_err.kind() == io::ErrorKind::PermissionDenied {
        let msg = io_err.to_string();
        if msg.contains(SSRF_BLOCKED_PREFIX) {
            return Some(msg);
        }
    }
    None
}

fn map_ntex_client_error(
    err: NtexError<ClientError>,
    method: &str,
    url: &str,
    connect_timeout_ms: u64,
    headers_timeout_ms: u64,
) -> HttpError {
    if let ClientError::Connect(NtexClientConnectError::Disconnected(Some(io_err))) = &*err
        && let Some(ssrf_msg) = extract_ssrf_message_from_io(io_err)
    {
        return HttpError::config_error(ssrf_msg);
    }
    let msg = err.to_string();
    if msg.contains(SSRF_BLOCKED_PREFIX) {
        return HttpError::config_error(msg);
    }
    let mut src = std::error::Error::source(&*err);
    while let Some(cause) = src {
        let cause_msg = cause.to_string();
        if cause_msg.contains(SSRF_BLOCKED_PREFIX) {
            return HttpError::config_error(cause_msg);
        }
        src = cause.source();
    }
    match &*err {
        ClientError::Timeout => HttpError::timeout(method, url, headers_timeout_ms),
        ClientError::Connect(NtexClientConnectError::Disconnected(Some(io_err)))
            if io_err.kind() == io::ErrorKind::TimedOut =>
        {
            HttpError::timeout(method, url, connect_timeout_ms)
        }
        _ => HttpError::network(method, url, Some(Arc::new(io::Error::other(msg)))),
    }
}

async fn read_ntex_next_chunk<S, E>(
    resp: &mut S,
    signal: Option<&AbortSignal>,
    body_timeout_ms: Option<u64>,
    method: &str,
    url: &str,
) -> Option<Result<ntex::util::Bytes, HttpError>>
where
    S: futures_util::Stream<Item = Result<ntex::util::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let next_chunk = match (signal, body_timeout_ms) {
        (Some(sig), Some(ms)) => {
            tokio::select! {
                item = resp.next() => item,
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                    return Some(Err(HttpError::timeout(method, url, ms)));
                }
                reason = sig.cancelled() => {
                    return Some(Err(HttpError::aborted(reason)));
                }
            }
        }
        (Some(sig), None) => {
            tokio::select! {
                item = resp.next() => item,
                reason = sig.cancelled() => {
                    return Some(Err(HttpError::aborted(reason)));
                }
            }
        }
        (None, Some(ms)) => {
            tokio::select! {
                item = resp.next() => item,
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                    return Some(Err(HttpError::timeout(method, url, ms)));
                }
            }
        }
        (None, None) => resp.next().await,
    };

    next_chunk.map(|res| {
        res.map_err(|err| {
            HttpError::network(
                method,
                url,
                Some(Arc::new(io::Error::other(err.to_string()))),
            )
        })
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_fetch_once(
    default_client: &Client,
    guarded_client: &Client,
    pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    guarded_pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    pinned_pool: &Rc<RefCell<LruClientCache<PinnedClientKey, CachedPinnedClient>>>,
    timeout_client_pool: &Rc<RefCell<LruClientCache<TimeoutClientKey, Client>>>,
    direct_tls_client_pool: &Rc<RefCell<LruClientCache<DirectTlsClientKey, Client>>>,
    http_tls: &Arc<RustlsClientConfig>,
    tls_digest: Option<[u8; 32]>,
    dns_cache: &SsrfDnsCache,
    url: &Url,
    init: &FetchInit,
    scope: Option<&HttpProxyScope>,
) -> Result<HttpResponse, HttpError> {
    if let Some(ref sig) = init.signal
        && sig.is_aborted()
    {
        return Err(HttpError::aborted(
            sig.reason().unwrap_or_else(|| "aborted".to_owned()),
        ));
    }

    // Plain HTTP through an HTTP forward proxy sends absolute-form request-target
    // with keep-alive connection reuse on the isolated proxy connection pool.
    if let Some(ProxyDescriptor::Http { url: proxy_url }) = init.proxy.as_ref()
        && url.scheme() == "http"
    {
        let (fwd, use_idle_pool) =
            if init.pinned_addrs.is_some() || (init.block_private_ips && init.allow_loopback) {
                // Dedicated non-pooled forward-proxy connection for pinned or allow-loopback
                // requests so idle sockets are never shared across security contexts or pinned IP sets.
                let fresh = HttpForwardProxyConn::new(proxy_url).map_err(|e| {
                    HttpError::config_error(format!("invalid HTTP proxy URL: {e}")).with_cause(e)
                })?;
                (Rc::new(fresh), false)
            } else {
                let target_pool = if init.block_private_ips {
                    guarded_pool
                } else {
                    pool
                };
                let proxy_desc = init.proxy.as_ref().unwrap();
                let mut p = target_pool.borrow_mut();
                let entry = p.get_or_insert_with_tls(
                    proxy_desc,
                    scope,
                    tls_digest,
                    || {
                        build_cached_proxy_client(
                            proxy_desc,
                            http_tls,
                            init.block_private_ips,
                            init.block_private_ips.then_some(dns_cache),
                        )
                    },
                    |evicted| evicted.close(),
                )?;
                (entry.http_forward.clone().unwrap(), true)
            };
        return execute_http_forward_proxy(&fwd, dns_cache, url, init, use_idle_pool).await;
    }

    let mut _pooled_pinned_client = None;
    let mut used_pooled_pinned_client = false;
    let client = if let Some(ref proxy) = init.proxy {
        if let Some(ref addrs) = init.pinned_addrs {
            // Dedicated non-shared Client with immutable PinnedTarget so pinned
            // proxied tunnels never share keep-alive sockets with unpinned or unguarded pools.
            let pinned_target = match (url.host_str(), url.port_or_known_default()) {
                (Some(host), Some(port)) => Some(PinnedTarget::new(host, port, addrs.clone())),
                _ => None,
            };
            let connector = build_proxy_connector(
                proxy,
                init.connect_timeout,
                pinned_target,
                init.block_private_ips,
                init.allow_loopback,
                Some(dns_cache),
            )?;
            Client::builder()
                .connector(connector.clone())
                .tls_connector(RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector))
                .build(build_shared_client_cfg("CORDIS-HTTP-PROXY-PINNED"))
        } else if init.block_private_ips && init.allow_loopback {
            // Isolate unpinned allow-loopback proxied requests from `guarded_pool` and `pool`
            // so strict `allow_loopback: false` callers never share loopback sockets.
            let connector = build_proxy_connector(
                proxy,
                init.connect_timeout,
                None,
                true,
                true,
                Some(dns_cache),
            )?;
            Client::builder()
                .connector(connector.clone())
                .tls_connector(RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector))
                .build(build_shared_client_cfg(
                    "CORDIS-HTTP-PROXY-GUARDED-LOOPBACK",
                ))
        } else if let Some(timeout_ms) = init.connect_timeout {
            let key = TimeoutClientKey::proxied(
                init.block_private_ips,
                ProxyKey::from_descriptor(proxy, scope),
                timeout_ms,
                tls_digest,
            );
            let mut p = timeout_client_pool.borrow_mut();
            p.get_or_insert_with(
                key,
                |_| {
                    let connector = build_proxy_connector(
                        proxy,
                        Some(timeout_ms),
                        None,
                        init.block_private_ips,
                        false,
                        init.block_private_ips.then_some(dns_cache),
                    )?;
                    Ok::<Client, HttpError>(
                        Client::builder()
                            .connector(connector.clone())
                            .tls_connector(
                                RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector),
                            )
                            .build(build_shared_client_cfg(if init.block_private_ips {
                                "CORDIS-HTTP-PROXY-GUARDED-TIMEOUT"
                            } else {
                                "CORDIS-HTTP-PROXY-TIMEOUT"
                            })),
                    )
                },
                drop,
            )?
        } else {
            let target_pool = if init.block_private_ips {
                guarded_pool
            } else {
                pool
            };
            let mut p = target_pool.borrow_mut();
            let entry = p.get_or_insert_with_tls(
                proxy,
                scope,
                tls_digest,
                || {
                    build_cached_proxy_client(
                        proxy,
                        http_tls,
                        init.block_private_ips,
                        init.block_private_ips.then_some(dns_cache),
                    )
                },
                |evicted| evicted.close(),
            )?;
            entry.client.clone()
        }
    } else if let Some(ref addrs) = init.pinned_addrs {
        // Fail closed before consulting or inserting into the pinned direct pool.
        if addrs.is_empty() {
            return Err(HttpError::network(
                &init.method,
                url.as_str(),
                Some(Arc::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "pinned address list is empty",
                ))),
            ));
        }
        if init.block_private_ips
            && addrs
                .iter()
                .any(|addr| is_blocked_ip(addr.ip(), init.allow_loopback))
        {
            return Err(HttpError::config_error(format!(
                "{SSRF_BLOCKED_PREFIX} blocked IP address"
            )));
        }
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(HttpError::config_error(
                "pinned request URL must have a valid host and port",
            ));
        };

        let key = PinnedClientKey::new(
            host,
            port,
            addrs,
            init.block_private_ips,
            init.allow_loopback,
            init.connect_timeout,
        )
        .with_tls_digest(tls_digest);
        let entry = {
            let mut p = pinned_pool.borrow_mut();
            used_pooled_pinned_client = p.capacity() > 0;
            p.get_or_insert_with(
                key,
                |canonical_key| {
                    let connector = DirectConnector {
                        connect_timeout_ms: canonical_key.connect_timeout_ms(),
                        pinned_target: Some(PinnedTarget::new(
                            canonical_key.host(),
                            canonical_key.port(),
                            canonical_key.addrs().to_vec(),
                        )),
                        block_private_ips: init.block_private_ips,
                        allow_loopback: init.allow_loopback,
                        dns_cache: Some(dns_cache.clone()),
                    };
                    let client = Client::builder()
                        .connector(connector.clone())
                        .tls_connector(
                            RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector),
                        )
                        .build(build_shared_client_cfg("CORDIS-HTTP-PINNED"));
                    Ok::<CachedPinnedClient, HttpError>(CachedPinnedClient::new(client))
                },
                |evicted| evicted.close(),
            )?
        };
        let client = entry.client.clone();
        _pooled_pinned_client = Some(entry);
        client
    } else if init.block_private_ips && init.allow_loopback {
        // Isolate unpinned allow-loopback direct requests from `guarded_client` and `default_client`.
        let connector = DirectConnector {
            connect_timeout_ms: init.connect_timeout,
            pinned_target: None,
            block_private_ips: true,
            allow_loopback: true,
            dns_cache: Some(dns_cache.clone()),
        };
        Client::builder()
            .connector(connector.clone())
            .tls_connector(RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector))
            .build(build_shared_client_cfg("CORDIS-HTTP-GUARDED-LOOPBACK"))
    } else if let Some(timeout_ms) = init.connect_timeout {
        let key = TimeoutClientKey::direct(init.block_private_ips, timeout_ms, tls_digest);
        let mut p = timeout_client_pool.borrow_mut();
        p.get_or_insert_with(
            key,
            |_| {
                let connector = DirectConnector {
                    connect_timeout_ms: Some(timeout_ms),
                    pinned_target: None,
                    block_private_ips: init.block_private_ips,
                    allow_loopback: false,
                    dns_cache: init.block_private_ips.then(|| dns_cache.clone()),
                };
                Ok::<Client, HttpError>(
                    Client::builder()
                        .connector(connector.clone())
                        .tls_connector(
                            RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector),
                        )
                        .build(build_shared_client_cfg(if init.block_private_ips {
                            "CORDIS-HTTP-GUARDED-TIMEOUT"
                        } else {
                            "CORDIS-HTTP-TIMEOUT"
                        })),
                )
            },
            drop,
        )?
    } else if let Some(digest) = tls_digest {
        let key = DirectTlsClientKey {
            block_private_ips: init.block_private_ips,
            tls_digest: digest,
        };
        let mut p = direct_tls_client_pool.borrow_mut();
        p.get_or_insert_with(
            key,
            |_| {
                let connector = DirectConnector {
                    connect_timeout_ms: None,
                    pinned_target: None,
                    block_private_ips: init.block_private_ips,
                    allow_loopback: false,
                    dns_cache: init.block_private_ips.then(|| dns_cache.clone()),
                };
                Ok::<Client, HttpError>(
                    Client::builder()
                        .connector(connector.clone())
                        .tls_connector(
                            RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector),
                        )
                        .build(build_shared_client_cfg(if init.block_private_ips {
                            "CORDIS-HTTP-GUARDED-TLS"
                        } else {
                            "CORDIS-HTTP-TLS"
                        })),
                )
            },
            drop,
        )?
    } else if init.block_private_ips {
        guarded_client.clone()
    } else {
        default_client.clone()
    };

    let method = Method::from_str(&init.method).map_err(|e| {
        HttpError::config_error(format!("invalid HTTP method {}: {e}", init.method))
    })?;
    let validated_headers = validate_request_headers(&init.headers)?;

    let mut req = client.request(method, url.as_str());
    for (name, val) in validated_headers {
        req = req.header(name, val);
    }
    let is_unpooled_pinned_request = init.pinned_addrs.is_some() && !used_pooled_pinned_client;
    if (init.keep_alive == Some(false)
        || (is_unpooled_pinned_request && init.keep_alive != Some(true)))
        && !init.headers.contains("connection")
    {
        req = req.header(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
    }

    let effective_headers_timeout_ms = init.headers_timeout.unwrap_or(DEFAULT_HEADERS_TIMEOUT_MS);
    if let Some(headers_ms) = init.headers_timeout {
        if headers_ms == 0 {
            req = req.timeout(Millis::ZERO);
        } else {
            req = req.timeout(millis_from_u64(headers_ms));
        }
    }

    let default_connect_ms = match init.proxy.as_ref() {
        Some(ProxyDescriptor::Socks(desc)) => desc.timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
        _ => DEFAULT_CONNECT_TIMEOUT_MS,
    };
    let effective_connect_timeout_ms = init.connect_timeout.unwrap_or(default_connect_ms);

    let url_for_body = sanitize_parsed_url(url);
    let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);
    let send_fut = async {
        if init.body.is_stream() {
            let mapped = init
                .body
                .take_ntex_stream()
                .unwrap_or_else(|| Box::pin(stream::empty()));
            req.send_stream(mapped).await.map_err(|e| {
                map_ntex_client_error(
                    e,
                    &init.method,
                    url.as_str(),
                    effective_connect_timeout_ms,
                    effective_headers_timeout_ms,
                )
            })
        } else {
            let (_, bytes) = init.body.encode_buffered_ntex()?;
            if bytes.is_empty() {
                req.send().await.map_err(|e| {
                    map_ntex_client_error(
                        e,
                        &init.method,
                        url.as_str(),
                        effective_connect_timeout_ms,
                        effective_headers_timeout_ms,
                    )
                })
            } else {
                req.send_body(bytes).await.map_err(|e| {
                    map_ntex_client_error(
                        e,
                        &init.method,
                        url.as_str(),
                        effective_connect_timeout_ms,
                        effective_headers_timeout_ms,
                    )
                })
            }
        }
    };

    let mut resp = if let Some(ref signal) = init.signal {
        tokio::select! {
            res = send_fut => res?,
            reason = signal.cancelled() => {
                return Err(HttpError::aborted(reason));
            }
        }
    } else {
        send_fut.await?
    };

    let status = resp.status();
    let status_u16 = status.as_u16();
    let status_text = status.canonical_reason().unwrap_or("").to_owned();
    let mut headers = HttpHeaders::new();
    for (name, value) in resp.headers() {
        if let Ok(v) = value.to_str() {
            headers.append(name.as_str(), v);
        }
    }

    let has_transfer_encoding = headers.contains("transfer-encoding");
    let has_content_encoding = headers.contains("content-encoding");
    let declared_content_length = parse_content_length_header(&headers);
    let is_empty_body = init.method.eq_ignore_ascii_case("HEAD")
        || status_u16 == 204
        || status_u16 == 304
        || (!has_transfer_encoding && declared_content_length == Some(0));

    // Fast path 1: empty responses finalize inline without spawning a task or allocating a channel.
    if is_empty_body {
        if let Some(Err(err)) = read_ntex_next_chunk(
            &mut resp,
            init.signal.as_ref(),
            body_timeout_ms,
            &init.method,
            &url_for_body,
        )
        .await
        {
            return Ok(HttpResponse::streaming(
                status_u16,
                status_text,
                headers,
                stream::once(async move { Err(err) }),
            )
            .with_url(url_for_body));
        }
        return Ok(HttpResponse::empty(status_u16, status_text)
            .with_headers(headers)
            .with_url(url_for_body));
    }

    // Fast path 2: small bounded non-SSE responses read inline on the calling task
    // without creating mpsc::channel(16) or spawning an ntex::rt::spawn pump task.
    if !has_transfer_encoding
        && !has_content_encoding
        && !is_event_stream_headers(&headers)
        && let Some(cl) = declared_content_length
        && cl <= INLINE_BUFFER_MAX_BYTES as u64
    {
        let expected_len = cl as usize;
        let mut single_chunk: Option<ntex::util::Bytes> = None;
        let mut multi_buf: Option<Vec<u8>> = None;
        let mut total_read = 0usize;

        while let Some(chunk) = read_ntex_next_chunk(
            &mut resp,
            init.signal.as_ref(),
            body_timeout_ms,
            &init.method,
            &url_for_body,
        )
        .await
        {
            match chunk {
                Ok(bytes) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    total_read = total_read.saturating_add(bytes.len());
                    if let Some(ref mut buf) = multi_buf {
                        buf.extend_from_slice(&bytes);
                    } else if let Some(first) = single_chunk.take() {
                        let mut buf = Vec::with_capacity(expected_len.max(total_read));
                        buf.extend_from_slice(&first);
                        buf.extend_from_slice(&bytes);
                        multi_buf = Some(buf);
                    } else {
                        single_chunk = Some(bytes);
                    }
                }
                Err(err) => {
                    return Ok(HttpResponse::streaming(
                        status_u16,
                        status_text,
                        headers,
                        stream::once(async move { Err(err) }),
                    )
                    .with_url(url_for_body));
                }
            }
        }

        return match multi_buf {
            Some(buf) => Ok(HttpResponse::new(status_u16, status_text, Bytes::from(buf))
                .with_headers(headers)
                .with_url(url_for_body)),
            None => Ok(HttpResponse::from_ntex_bytes(
                status_u16,
                status_text,
                single_chunk.unwrap_or_default(),
            )
            .with_headers(headers)
            .with_url(url_for_body)),
        };
    }

    // Stream response chunks over a bounded channel so SSE / large / chunked responses deliver
    // chunks incrementally and dropping the consumer, firing AbortSignal, or exceeding
    // body_timeout closes the connection immediately.
    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<BodyChunk, HttpError>>(16);
    let method_for_body = init.method.clone();
    let signal_for_body = init.signal.clone();
    let response_url = url_for_body.clone();

    ntex::rt::spawn(async move {
        loop {
            let next_chunk = tokio::select! {
                _ = chunk_tx.closed() => {
                    // Consumer dropped/cancelled the stream -> drop `resp` to close connection immediately.
                    break;
                }
                chunk = read_ntex_next_chunk(
                    &mut resp,
                    signal_for_body.as_ref(),
                    body_timeout_ms,
                    &method_for_body,
                    &url_for_body,
                ) => chunk,
            };
            let Some(next_chunk) = next_chunk else {
                break;
            };
            match next_chunk {
                Ok(bytes) => {
                    if chunk_tx.send(Ok(BodyChunk::Ntex(bytes))).await.is_err() {
                        // Consumer dropped/cancelled the stream -> drop `resp` to close connection.
                        break;
                    }
                }
                Err(err) => {
                    let _ = chunk_tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });

    let body_stream = stream::unfold(chunk_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    Ok(
        HttpResponse::streaming_ntex(status_u16, status_text, headers, body_stream)
            .with_url(response_url),
    )
}
