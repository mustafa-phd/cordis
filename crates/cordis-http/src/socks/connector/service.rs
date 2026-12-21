use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Io};
use ntex::service::{Ctx, Service};
use ntex::{Error as NtexError, SharedCfg};

use tokio::net::TcpStream;

use crate::config::{SocksProxyDescriptor, SocksVersion};

use super::handshake::{
    negotiate_socks4, negotiate_socks5, open_socks_stream, validate_socks4_inputs,
};
use super::http_connect::{
    format_host_port, negotiate_http_connect, open_http_connect_stream, parse_http_proxy_url,
    strip_ipv6_brackets, validate_connect_inputs,
};

pub(crate) const DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

type ConnectTimeoutKey = (String, u16);
type ConnectTimeoutEntry = (u64, u64);
type ConnectTimeoutMap = HashMap<ConnectTimeoutKey, VecDeque<ConnectTimeoutEntry>>;

/// Shared O(1) registry of active per-request connect timeout overrides keyed by `(host, port)`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectTimeoutRegistry {
    inner: Arc<Mutex<ConnectTimeoutMap>>,
    next_id: Arc<AtomicU64>,
}

/// RAII guard that removes a registered per-request connect timeout override on drop.
pub(crate) struct ConnectTimeoutGuard {
    registry: ConnectTimeoutRegistry,
    key: ConnectTimeoutKey,
    id: u64,
}

impl Drop for ConnectTimeoutGuard {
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

impl ConnectTimeoutRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(&self, host: &str, port: u16, timeout_ms: u64) -> ConnectTimeoutGuard {
        let key = (strip_ipv6_brackets(host).to_ascii_lowercase(), port);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        lock(&self.inner)
            .entry(key.clone())
            .or_default()
            .push_back((id, timeout_ms));
        ConnectTimeoutGuard {
            registry: self.clone(),
            key,
            id,
        }
    }

    pub(crate) fn lookup(&self, host: &str, port: u16) -> Option<u64> {
        let key = (strip_ipv6_brackets(host).to_ascii_lowercase(), port);
        lock(&self.inner)
            .get(&key)
            .and_then(|q| q.front().map(|(_, ms)| *ms))
    }
}

/// Target proxy protocol for [`ProxyConnector`].
#[derive(Debug, Clone)]
pub enum ProxyConnectorKind {
    /// HTTP `CONNECT host:port HTTP/1.1` tunnel through an HTTP proxy URL.
    HttpConnect {
        proxy_host: String,
        proxy_port: u16,
        proxy_auth: Option<String>,
        timeout_ms: u64,
    },
    /// SOCKS4, SOCKS4a, SOCKS5, or SOCKS5h tunnel.
    Socks(SocksProxyDescriptor),
}

/// Custom `ntex` connector implementing `Service<SharedCfg, Connect<ntex::url::Url>>`
/// for HTTP CONNECT and SOCKS4/4a/5/5h proxy tunneling.
#[derive(Debug, Clone)]
pub struct ProxyConnector {
    kind: ProxyConnectorKind,
    connect_timeouts: Option<ConnectTimeoutRegistry>,
}

impl ProxyConnector {
    /// Creates an HTTP CONNECT proxy connector from a proxy URL (e.g. `http://user:pass@127.0.0.1:8080`).
    pub fn http_connect(proxy_url: &str) -> Result<Self, io::Error> {
        let parsed = parse_http_proxy_url(proxy_url)?;
        Ok(Self {
            kind: ProxyConnectorKind::HttpConnect {
                proxy_host: parsed.host,
                proxy_port: parsed.port,
                proxy_auth: parsed.auth,
                timeout_ms: DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS,
            },
            connect_timeouts: None,
        })
    }

    /// Creates a SOCKS4/4a/5/5h proxy connector from a [`SocksProxyDescriptor`].
    pub fn socks(descriptor: SocksProxyDescriptor) -> Self {
        Self {
            kind: ProxyConnectorKind::Socks(descriptor),
            connect_timeouts: None,
        }
    }

    /// Attaches a shared per-request connect timeout override registry to this connector.
    pub(crate) fn with_connect_timeouts(mut self, registry: ConnectTimeoutRegistry) -> Self {
        self.connect_timeouts = Some(registry);
        self
    }

    /// Opens a tunneled [`TcpStream`] to `dest_host:dest_port`.
    pub async fn connect_tcp(
        &self,
        dest_host: &str,
        dest_port: u16,
    ) -> Result<TcpStream, io::Error> {
        self.connect_tcp_with_timeout(dest_host, dest_port, None)
            .await
    }

    /// Opens a tunneled [`TcpStream`] to `dest_host:dest_port` with an optional per-request
    /// connect timeout override (`Some(0)` disables the handshake timeout).
    pub(crate) async fn connect_tcp_with_timeout(
        &self,
        dest_host: &str,
        dest_port: u16,
        timeout_override: Option<u64>,
    ) -> Result<TcpStream, io::Error> {
        match &self.kind {
            ProxyConnectorKind::HttpConnect {
                proxy_host,
                proxy_port,
                proxy_auth,
                timeout_ms,
            } => {
                let effective_ms = timeout_override.unwrap_or(*timeout_ms);
                if effective_ms == 0 {
                    validate_connect_inputs(dest_host, proxy_auth.as_deref())?;
                    let addr = format_host_port(proxy_host, *proxy_port);
                    let stream = TcpStream::connect(&addr).await?;
                    negotiate_http_connect(stream, proxy_auth.as_deref(), dest_host, dest_port)
                        .await
                } else {
                    open_http_connect_stream(
                        proxy_host,
                        *proxy_port,
                        proxy_auth.as_deref(),
                        dest_host,
                        dest_port,
                        Duration::from_millis(effective_ms),
                    )
                    .await
                }
            }
            ProxyConnectorKind::Socks(desc) => {
                let effective_ms = timeout_override
                    .or(desc.timeout)
                    .unwrap_or(DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS);
                if effective_ms == 0 {
                    if desc.version == SocksVersion::V4 {
                        validate_socks4_inputs(desc, dest_host)?;
                    }
                    let addr = format_host_port(&desc.host, desc.port);
                    let mut stream = TcpStream::connect(&addr).await?;
                    match desc.version {
                        SocksVersion::V4 => {
                            negotiate_socks4(&mut stream, desc, dest_host, dest_port).await?
                        }
                        SocksVersion::V5 => {
                            negotiate_socks5(&mut stream, desc, dest_host, dest_port).await?
                        }
                    }
                    Ok(stream)
                } else {
                    open_socks_stream(
                        desc,
                        dest_host,
                        dest_port,
                        Duration::from_millis(effective_ms),
                    )
                    .await
                }
            }
        }
    }
}

impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;

    async fn call(
        &self,
        req: Connect<ntex::url::Url>,
        ctx: Ctx<'_, Self, SharedCfg>,
    ) -> Result<Self::Res, Self::Error> {
        let host = req.host().to_owned();
        let port = req.port();
        let timeout_override = self
            .connect_timeouts
            .as_ref()
            .and_then(|reg| reg.lookup(&host, port));

        let stream = self
            .connect_tcp_with_timeout(&host, port, timeout_override)
            .await
            .map_err(|e| NtexError::from(ConnectError::Io(e)))?;

        let _ = stream.set_nodelay(true);
        let std_stream = stream
            .into_std()
            .map_err(|e| NtexError::from(ConnectError::Io(e)))?;
        ntex::rt::from_tcp_stream(std_stream, ctx.st().clone())
            .map_err(|e| NtexError::from(ConnectError::Io(e)))
    }
}
