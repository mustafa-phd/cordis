use std::io;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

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

/// Direct TCP connector for the pooled default `ntex::client::Client` that enforces
/// per-request `connect_timeout` overrides without rebuilding the pooled client.
#[derive(Clone)]
pub(super) struct DirectConnector {
    pub(super) connect_timeouts: ConnectTimeoutRegistry,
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

        let stream = if timeout_ms == 0 {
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

pub(super) fn build_cached_proxy_client(
    proxy: &ProxyDescriptor,
    connect_timeouts: &ConnectTimeoutRegistry,
    http_tls: &Arc<RustlsClientConfig>,
) -> Result<CachedProxyClient, HttpError> {
    match proxy {
        ProxyDescriptor::Http { url } => {
            let connector = ProxyConnector::http_connect(url)
                .map_err(|e| {
                    HttpError::config_error(format!("invalid HTTP proxy descriptor: {e}"))
                        .with_cause(e)
                })?
                .with_connect_timeouts(connect_timeouts.clone());
            let http_forward = HttpForwardProxyConn::new(url).map_err(|e| {
                HttpError::config_error(format!("invalid HTTP proxy URL: {e}")).with_cause(e)
            })?;
            let cfg = build_shared_client_cfg("CORDIS-HTTP-PROXY");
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
        ProxyDescriptor::Socks(socks) => {
            let connector = ProxyConnector::socks(socks.clone())
                .with_connect_timeouts(connect_timeouts.clone());
            let cfg = build_shared_client_cfg("CORDIS-SOCKS-PROXY");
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
