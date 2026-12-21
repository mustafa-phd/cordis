use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;

use ntex::client::{Client, ClientConfig};
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
use ntex::connect::{Connect, ConnectError};
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::io::{Base, Io, IoConfig};
use ntex::service::{Ctx, Service};
use ntex::time::Millis;
use ntex::{Error as NtexError, SharedCfg};
use rustls::ClientConfig as RustlsClientConfig;
use tokio::net::TcpStream;

use crate::config::{HttpHeaders, ProxyDescriptor};
use crate::error::HttpError;
use crate::socks::{ConnectTimeoutRegistry, DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS, ProxyConnector};
pub(super) use crate::ssrf::SSRF_BLOCKED_PREFIX;
use crate::ssrf::{SsrfDnsCache, is_blocked_ip};
use crate::wire::{is_valid_http_field_value, is_valid_http_host, is_valid_http_token};

use super::forward_proxy::HttpForwardProxyConn;

pub(super) const DEFAULT_CONNECT_TIMEOUT_MS: u64 = DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
pub(super) const DEFAULT_HEADERS_TIMEOUT_MS: u64 = 300_000;
pub(super) const INLINE_BUFFER_MAX_BYTES: usize = 64 * 1024;

/// Validates all outgoing request headers using RFC 9110 byte-level checks and `ntex`
/// header parsers so direct, proxied, and WebSocket paths reject malformed headers
/// consistently with `HttpError::config_error`.
pub(super) fn validate_request_headers(
    headers: &HttpHeaders,
) -> Result<Vec<(HeaderName, HeaderValue)>, HttpError> {
    let mut validated = Vec::new();
    for (k, v) in headers.iter() {
        if !is_valid_http_token(k) {
            return Err(HttpError::config_error("invalid HTTP header name"));
        }
        let name = HeaderName::from_str(k)
            .map_err(|_| HttpError::config_error("invalid HTTP header name"))?;
        if !is_valid_http_field_value(v) {
            return Err(HttpError::config_error("invalid HTTP header value"));
        }
        let val = HeaderValue::from_str(v)
            .map_err(|_| HttpError::config_error("invalid HTTP header value"))?;
        if k.eq_ignore_ascii_case("host") && !is_valid_http_host(v) {
            return Err(HttpError::config_error("invalid HTTP Host header"));
        }
        validated.push((name, val));
    }
    Ok(validated)
}

pub(super) fn millis_from_u64(ms: u64) -> Millis {
    Millis(ms.min(u32::MAX as u64) as u32)
}

pub(super) fn build_shared_client_cfg(tag: &'static str) -> SharedCfg {
    SharedCfg::new(tag)
        .add(IoConfig::new().set_connect_timeout(millis_from_u64(DEFAULT_CONNECT_TIMEOUT_MS)))
        .add(ClientConfig::new().set_response_timeout(millis_from_u64(DEFAULT_HEADERS_TIMEOUT_MS)))
        .build()
}

pub(super) fn is_event_stream_headers(headers: &HttpHeaders) -> bool {
    headers.get("content-type").is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
    })
}

type PinnedAddrKey = (String, u16);
type PinnedAddrEntry = (u64, Vec<SocketAddr>);
type PinnedAddrMap = HashMap<PinnedAddrKey, VecDeque<PinnedAddrEntry>>;

fn normalize_registry_host(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase()
}

/// Shared O(1) registry of active per-request pinned socket addresses keyed by `(host, port)`.
#[derive(Debug, Clone, Default)]
pub(crate) struct PinnedAddrRegistry {
    inner: Arc<Mutex<PinnedAddrMap>>,
    next_id: Arc<AtomicU64>,
}

/// RAII guard that removes a registered per-request pinned address entry on drop.
pub(crate) struct PinnedAddrGuard {
    registry: PinnedAddrRegistry,
    key: PinnedAddrKey,
    id: u64,
}

impl Drop for PinnedAddrGuard {
    fn drop(&mut self) {
        let mut map = lock(&self.registry.inner);
        if let Some(queue) = map.get_mut(&self.key) {
            if let Some(pos) = queue.iter().position(|(id, _)| *id == self.id) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                map.remove(&self.key);
            }
        }
    }
}

impl PinnedAddrRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(
        &self,
        host: &str,
        port: u16,
        addrs: Vec<SocketAddr>,
    ) -> PinnedAddrGuard {
        let key = (normalize_registry_host(host), port);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        lock(&self.inner)
            .entry(key.clone())
            .or_default()
            .push_back((id, addrs));
        PinnedAddrGuard {
            registry: self.clone(),
            key,
            id,
        }
    }

    pub(crate) fn lookup(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let key = (normalize_registry_host(host), port);
        lock(&self.inner)
            .get(&key)
            .and_then(|q| q.front().map(|(_, addrs)| addrs.clone()))
    }
}

/// Direct TCP connector for `ntex::client::Client` that enforces per-request
/// `connect_timeout` overrides, optional pinned `SocketAddr` dialing without
/// a second DNS lookup, and optional fail-closed SSRF IP filtering.
#[derive(Clone)]
pub(super) struct DirectConnector {
    pub(super) connect_timeouts: ConnectTimeoutRegistry,
    pub(super) pinned_addrs: PinnedAddrRegistry,
    pub(super) block_private_ips: bool,
    pub(super) allow_loopback: bool,
    pub(super) dns_cache: Option<SsrfDnsCache>,
}

async fn connect_socket_addrs(
    addrs: &[SocketAddr],
    timeout_ms: u64,
) -> Result<TcpStream, NtexError<ConnectError>> {
    if timeout_ms == 0 {
        TcpStream::connect(addrs)
            .await
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    } else {
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addrs))
            .await
            .map_err(|_| {
                NtexError::from(ConnectError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect timed out after {timeout_ms}ms"),
                )))
            })?
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    }
}

impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;

    async fn call(
        &self,
        req: Connect<ntex::url::Url>,
        ctx: Ctx<'_, Self, SharedCfg>,
    ) -> Result<Self::Res, Self::Error> {
        let host = req.host().to_owned();
        let port = req.port();
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host);
        let timeout_ms = self
            .connect_timeouts
            .lookup(&host, port)
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
        let pinned = self.pinned_addrs.lookup(&host, port);

        let stream = match pinned {
            Some(addrs) => {
                if addrs.is_empty() {
                    return Err(NtexError::from(ConnectError::Io(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "pinned address list is empty",
                    ))));
                }
                if self.block_private_ips
                    && addrs
                        .iter()
                        .any(|addr| is_blocked_ip(addr.ip(), self.allow_loopback))
                {
                    return Err(NtexError::from(ConnectError::Io(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{SSRF_BLOCKED_PREFIX} blocked IP address"),
                    ))));
                }
                connect_socket_addrs(addrs.as_slice(), timeout_ms).await?
            }
            None if self.block_private_ips => {
                let cache = self.dns_cache.clone().unwrap_or_default();
                let validated = cache
                    .resolve_host_port_with_loopback(clean_host, port, self.allow_loopback)
                    .await
                    .map_err(|err| {
                        NtexError::from(ConnectError::Io(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{SSRF_BLOCKED_PREFIX} {}", err.sanitized_reason()),
                        )))
                    })?;
                connect_socket_addrs(validated.as_ref(), timeout_ms).await?
            }
            None => {
                if timeout_ms == 0 {
                    TcpStream::connect((clean_host, port))
                        .await
                        .map_err(|e| NtexError::from(ConnectError::Io(e)))?
                } else {
                    tokio::time::timeout(
                        Duration::from_millis(timeout_ms),
                        TcpStream::connect((clean_host, port)),
                    )
                    .await
                    .map_err(|_| {
                        NtexError::from(ConnectError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("connect timed out after {timeout_ms}ms"),
                        )))
                    })?
                    .map_err(|e| NtexError::from(ConnectError::Io(e)))?
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let std_stream = stream
            .into_std()
            .map_err(|e| NtexError::from(ConnectError::Io(e)))?;
        ntex::rt::from_tcp_stream(std_stream, ctx.st().clone())
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    }
}

pub(super) struct CachedProxyClient {
    pub(super) client: Client,
    pub(super) connector: ProxyConnector,
    pub(super) http_forward: Option<Rc<HttpForwardProxyConn>>,
}

impl CachedProxyClient {
    pub(super) fn close(self) {
        if let Some(fwd) = self.http_forward {
            fwd.close();
        }
        drop(self.client);
    }
}

pub(super) fn build_proxy_connector(
    proxy: &ProxyDescriptor,
    connect_timeouts: &ConnectTimeoutRegistry,
    pinned_addrs: Option<PinnedAddrRegistry>,
    block_private_ips: bool,
    allow_loopback: bool,
    dns_cache: Option<&SsrfDnsCache>,
) -> Result<ProxyConnector, HttpError> {
    let mut connector = match proxy {
        ProxyDescriptor::Http { url } => ProxyConnector::http_connect(url)
            .map_err(|e| {
                HttpError::config_error(format!("invalid HTTP proxy descriptor: {e}")).with_cause(e)
            })?
            .with_connect_timeouts(connect_timeouts.clone()),
        ProxyDescriptor::Socks(socks) => {
            ProxyConnector::socks(socks.clone()).with_connect_timeouts(connect_timeouts.clone())
        }
        ProxyDescriptor::Custom { kind, .. } => {
            return Err(HttpError::config_error(format!(
                "Unsupported proxy type: {kind}"
            )));
        }
    };
    if let Some(pinned) = pinned_addrs {
        connector = connector.with_pinned_addrs(pinned);
    }
    if block_private_ips {
        connector = connector.with_block_private_ips(true);
    }
    if allow_loopback {
        connector = connector.with_allow_loopback(true);
    }
    if let Some(cache) = dns_cache {
        connector = connector.with_dns_cache(cache.clone());
    }
    Ok(connector)
}

pub(super) fn build_cached_proxy_client(
    proxy: &ProxyDescriptor,
    connect_timeouts: &ConnectTimeoutRegistry,
    http_tls: &Arc<RustlsClientConfig>,
    block_private_ips: bool,
    dns_cache: Option<&SsrfDnsCache>,
) -> Result<CachedProxyClient, HttpError> {
    let connector = build_proxy_connector(
        proxy,
        connect_timeouts,
        None,
        block_private_ips,
        false,
        dns_cache,
    )?;
    match proxy {
        ProxyDescriptor::Http { url } => {
            let http_forward = HttpForwardProxyConn::new(url).map_err(|e| {
                HttpError::config_error(format!("invalid HTTP proxy URL: {e}")).with_cause(e)
            })?;
            let cfg = build_shared_client_cfg(if block_private_ips {
                "CORDIS-HTTP-PROXY-GUARDED"
            } else {
                "CORDIS-HTTP-PROXY"
            });
            let client = Client::builder()
                .connector(connector.clone())
                .tls_connector(
                    RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector.clone()),
                )
                .build(cfg);
            Ok(CachedProxyClient {
                client,
                connector,
                http_forward: Some(Rc::new(http_forward)),
            })
        }
        ProxyDescriptor::Socks(_) => {
            let cfg = build_shared_client_cfg(if block_private_ips {
                "CORDIS-SOCKS-PROXY-GUARDED"
            } else {
                "CORDIS-SOCKS-PROXY"
            });
            let client = Client::builder()
                .connector(connector.clone())
                .tls_connector(
                    RustlsTlsConnector::from(Arc::clone(http_tls)).connector(connector.clone()),
                )
                .build(cfg);
            Ok(CachedProxyClient {
                client,
                connector,
                http_forward: None,
            })
        }
        ProxyDescriptor::Custom { kind, .. } => Err(HttpError::config_error(format!(
            "Unsupported proxy type: {kind}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::RequestBody;
    use crate::config::{HttpHeaders, RedirectMode};
    use crate::events::FetchInit;
    use crate::transport::{HttpTransport, NtexHttpTransport};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    #[test]
    fn pinned_addr_registry_raii_cleanup_and_normalization() {
        let registry = PinnedAddrRegistry::new();
        let addr1: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:9090".parse().unwrap();

        assert!(registry.lookup("Example.COM", 443).is_none());

        let g1 = registry.register("Example.COM", 443, vec![addr1]);
        assert_eq!(registry.lookup("example.com", 443), Some(vec![addr1]));
        assert_eq!(registry.lookup("EXAMPLE.COM", 443), Some(vec![addr1]));
        assert!(registry.lookup("example.com", 80).is_none());

        let g2 = registry.register("example.com", 443, vec![addr2]);
        // FIFO ordering: first active guard wins until dropped.
        assert_eq!(registry.lookup("example.com", 443), Some(vec![addr1]));

        drop(g1);
        assert_eq!(registry.lookup("example.com", 443), Some(vec![addr2]));

        drop(g2);
        assert!(registry.lookup("example.com", 443).is_none());

        // IPv6 bracket normalization
        let v6_addr: SocketAddr = "[::1]:8443".parse().unwrap();
        let g3 = registry.register("[::1]", 8443, vec![v6_addr]);
        assert_eq!(registry.lookup("::1", 8443), Some(vec![v6_addr]));
        assert_eq!(registry.lookup("[::1]", 8443), Some(vec![v6_addr]));
        drop(g3);
        assert!(registry.lookup("::1", 8443).is_none());
    }

    async fn spawn_echo_host_server(
        body_prefix: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let host_header = req
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let body = format!("{body_prefix}|host={host_header}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn pinned_addrs_dials_target_directly_preserves_host_and_isolates_pool() {
        let (addr_a, handle_a) = spawn_echo_host_server("server-a").await;
        let (addr_b, handle_b) = spawn_echo_host_server("server-b").await;

        let transport = NtexHttpTransport::with_workers(1);
        let url = Url::parse(&format!(
            "http://rebind.cordis.invalid:{}/probe",
            addr_a.port()
        ))
        .unwrap();

        // Hop 1: dial unresolvable domain pinned to server A.
        let resp_a = transport
            .fetch(
                url.clone(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: None,
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: Some(vec![addr_a]),
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .expect("pinned request to server A must succeed without DNS");
        let text_a = resp_a.text().await.unwrap();
        assert_eq!(
            text_a,
            format!("server-a|host=rebind.cordis.invalid:{}", addr_a.port())
        );

        // Hop 2: same URL but pinned to server B must NOT reuse any pooled socket from server A.
        let resp_b = transport
            .fetch(
                url.clone(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: None,
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: Some(vec![addr_b]),
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .expect("pinned request to server B must dial server B directly");
        let text_b = resp_b.text().await.unwrap();
        assert_eq!(
            text_b,
            format!("server-b|host=rebind.cordis.invalid:{}", addr_a.port())
        );

        // Empty pinned_addrs must fail without falling back to DNS.
        let empty_err = transport
            .fetch(
                Url::parse(&format!("http://127.0.0.1:{}/empty", addr_a.port())).unwrap(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: None,
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: Some(Vec::new()),
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await;
        assert!(empty_err.is_err(), "empty pinned_addrs must fail");

        transport.close();
        handle_a.abort();
        handle_b.abort();
    }

    #[tokio::test]
    async fn pinned_addrs_streams_large_response_without_premature_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = vec![b'x'; INLINE_BUFFER_MAX_BYTES + 16 * 1024];
        let payload_len = payload.len();
        let server_payload = payload.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&server_payload).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let transport = NtexHttpTransport::with_workers(1);
        let resp = transport
            .fetch(
                Url::parse(&format!("http://stream.cordis.invalid:{}/big", addr.port())).unwrap(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: None,
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: Some(vec![addr]),
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .unwrap();
        let bytes = resp.bytes().await.unwrap();
        assert_eq!(bytes.len(), payload.len());
        assert_eq!(bytes.as_ref(), payload.as_slice());

        transport.close();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn block_private_ips_isolates_pool_and_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let _ = n;
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let transport = NtexHttpTransport::with_workers(1);
        let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();

        // 1. Unguarded keep-alive request populates `default_client`'s pool.
        let ok_resp = transport
            .fetch(
                loopback_url.clone(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: Some(true),
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: None,
                    block_private_ips: false,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .expect("unguarded loopback request must succeed");
        assert_eq!(ok_resp.text().await.unwrap(), "ok");

        // 2. Guarded request to the exact same URL must NOT reuse the unguarded keep-alive socket.
        for blocked_url in [
            loopback_url.clone(),
            Url::parse(&format!("http://localhost:{}/probe", addr.port())).unwrap(),
            Url::parse(&format!(
                "http://nonexistent.cordis.invalid:{}/probe",
                addr.port()
            ))
            .unwrap(),
        ] {
            let err = transport
                .fetch(
                    blocked_url.clone(),
                    FetchInit {
                        method: "GET".to_owned(),
                        headers: HttpHeaders::new(),
                        body: RequestBody::Empty,
                        keep_alive: Some(true),
                        redirect: RedirectMode::Manual,
                        max_redirects: None,
                        connect_timeout: Some(2_000),
                        headers_timeout: Some(2_000),
                        body_timeout: None,
                        signal: None,
                        proxy: None,
                        pinned_addrs: None,
                        block_private_ips: true,
                        allow_loopback: false,
                    },
                    None,
                )
                .await
                .expect_err("guarded request must fail closed");
            assert_eq!(
                err.code(),
                Some(crate::error::HttpErrorCode::ConfigError),
                "expected ConfigError for {blocked_url}, got {err:?}"
            );
            assert!(
                err.message().contains(SSRF_BLOCKED_PREFIX),
                "expected SSRF error message for {blocked_url}, got: {}",
                err.message()
            );
        }

        // 3. Defense-in-depth: pinned private addr with block_private_ips=true also fails closed.
        let pinned_err = transport
            .fetch(
                Url::parse(&format!("http://example.com:{}/probe", addr.port())).unwrap(),
                FetchInit {
                    method: "GET".to_owned(),
                    headers: HttpHeaders::new(),
                    body: RequestBody::Empty,
                    keep_alive: None,
                    redirect: RedirectMode::Manual,
                    max_redirects: None,
                    connect_timeout: Some(2_000),
                    headers_timeout: Some(2_000),
                    body_timeout: None,
                    signal: None,
                    proxy: None,
                    pinned_addrs: Some(vec![addr]),
                    block_private_ips: true,
                    allow_loopback: false,
                },
                None,
            )
            .await
            .expect_err("pinned private addr with block_private_ips=true must fail closed");
        assert_eq!(
            pinned_err.code(),
            Some(crate::error::HttpErrorCode::ConfigError)
        );
        assert!(pinned_err.message().contains(SSRF_BLOCKED_PREFIX));

        transport.close();
        server.abort();
    }

    #[tokio::test]
    async fn websocket_pinned_addrs_and_block_private_ips() {
        use crate::events::WebSocketInit;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_host = Arc::new(Mutex::new(String::new()));
        let seen_host_srv = Arc::clone(&seen_host);
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("host")
                {
                    *lock(&seen_host_srv) = v.trim().to_owned();
                }
            }
            // Reject upgrade with 403 after recording Host header so we prove TCP dial + Host preservation.
            let _ = sock
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = sock.shutdown().await;
        });

        let transport = NtexHttpTransport::with_workers(1);

        // 1. Pinned WebSocket dials `addr` directly without DNS and preserves original Host header.
        let ws = transport
            .open_websocket(
                Url::parse(&format!("ws://ws-pin.cordis.invalid:{}/ws", addr.port())).unwrap(),
                WebSocketInit {
                    timeout: Some(2_000),
                    pinned_addrs: Some(vec![addr]),
                    ..WebSocketInit::default()
                },
                None,
            )
            .unwrap();
        let _ = ws.ready().await;
        server.await.unwrap();
        assert_eq!(
            *lock(&seen_host),
            format!("ws-pin.cordis.invalid:{}", addr.port())
        );

        // 2. Guarded WebSocket rejects loopback and unresolvable domains fail-closed.
        for blocked_url in [
            format!("ws://127.0.0.1:{}/ws", addr.port()),
            format!("ws://localhost:{}/ws", addr.port()),
            format!("ws://nonexistent.cordis.invalid:{}/ws", addr.port()),
        ] {
            let ws_blocked = transport
                .open_websocket(
                    Url::parse(&blocked_url).unwrap(),
                    WebSocketInit {
                        timeout: Some(2_000),
                        block_private_ips: true,
                        ..WebSocketInit::default()
                    },
                    None,
                )
                .unwrap();
            let err = ws_blocked
                .ready()
                .await
                .expect_err("guarded WS must fail closed");
            assert_eq!(
                err.code(),
                Some(crate::error::HttpErrorCode::ConfigError),
                "expected ConfigError for {blocked_url}, got {err:?}"
            );
            assert!(err.message().contains(SSRF_BLOCKED_PREFIX));
        }

        transport.close();
    }
}
