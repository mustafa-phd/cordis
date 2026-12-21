use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_core::lock::lock;
use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Io};
use ntex::service::{Ctx, Service};
use ntex::{Error as NtexError, SharedCfg};

use tokio::net::TcpStream;

use crate::config::{SocksProxyDescriptor, SocksVersion};
use crate::ssrf::{SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
use crate::transport::PinnedAddrRegistry;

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
/// for HTTP CONNECT and SOCKS4/4a/5/5h proxy tunneling with optional fail-closed SSRF
/// filtering and IP-pinned dialing.
#[derive(Debug, Clone)]
pub struct ProxyConnector {
    kind: ProxyConnectorKind,
    connect_timeouts: Option<ConnectTimeoutRegistry>,
    pinned_addrs: Option<PinnedAddrRegistry>,
    block_private_ips: bool,
    allow_loopback: bool,
    dns_cache: Option<SsrfDnsCache>,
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
            pinned_addrs: None,
            block_private_ips: false,
            allow_loopback: false,
            dns_cache: None,
        })
    }

    /// Creates a SOCKS4/4a/5/5h proxy connector from a [`SocksProxyDescriptor`].
    pub fn socks(descriptor: SocksProxyDescriptor) -> Self {
        Self {
            kind: ProxyConnectorKind::Socks(descriptor),
            connect_timeouts: None,
            pinned_addrs: None,
            block_private_ips: false,
            allow_loopback: false,
            dns_cache: None,
        }
    }

    /// Attaches a shared per-request connect timeout override registry to this connector.
    pub(crate) fn with_connect_timeouts(mut self, registry: ConnectTimeoutRegistry) -> Self {
        self.connect_timeouts = Some(registry);
        self
    }

    /// Attaches a per-request pinned address registry to this connector.
    pub(crate) fn with_pinned_addrs(mut self, registry: PinnedAddrRegistry) -> Self {
        self.pinned_addrs = Some(registry);
        self
    }

    /// Enables or disables fail-closed SSRF private-IP blocking before proxy tunneling.
    pub(crate) fn with_block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    /// Permits native loopback targets (`127.0.0.0/8`, `::1`) when `block_private_ips` is enabled.
    pub(crate) fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Attaches a shared [`SsrfDnsCache`] used for fail-closed pre-tunnel DNS resolution.
    pub(crate) fn with_dns_cache(mut self, cache: SsrfDnsCache) -> Self {
        self.dns_cache = Some(cache);
        self
    }

    fn select_validated_targets(
        &self,
        addrs: &[SocketAddr],
    ) -> Result<Vec<(String, u16)>, io::Error> {
        let socks4 = matches!(
            &self.kind,
            ProxyConnectorKind::Socks(desc) if desc.version == SocksVersion::V4
        );
        let mut targets = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if socks4 && !matches!(addr.ip(), IpAddr::V4(_)) {
                continue;
            }
            targets.push((addr.ip().to_string(), addr.port()));
        }
        if targets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                if socks4 {
                    "no IPv4 address available for SOCKS4 proxy"
                } else {
                    "pinned address list is empty"
                },
            ));
        }
        Ok(targets)
    }

    async fn resolve_tunnel_targets(
        &self,
        dest_host: &str,
        dest_port: u16,
    ) -> Result<Vec<(String, u16)>, io::Error> {
        let pinned = self
            .pinned_addrs
            .as_ref()
            .and_then(|reg| reg.lookup(dest_host, dest_port));

        match pinned {
            Some(addrs) => {
                if addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "pinned address list is empty",
                    ));
                }
                if self.block_private_ips
                    && addrs
                        .iter()
                        .any(|addr| is_blocked_ip(addr.ip(), self.allow_loopback))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{SSRF_BLOCKED_PREFIX} blocked IP address"),
                    ));
                }
                self.select_validated_targets(&addrs)
            }
            None if self.block_private_ips => {
                let clean_host = strip_ipv6_brackets(dest_host);
                let cache = self.dns_cache.clone().unwrap_or_default();
                let validated = cache
                    .resolve_host_port_with_loopback(clean_host, dest_port, self.allow_loopback)
                    .await
                    .map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{SSRF_BLOCKED_PREFIX} {}", err.sanitized_reason()),
                        )
                    })?;
                self.select_validated_targets(validated.as_ref())
            }
            None => Ok(vec![(dest_host.to_owned(), dest_port)]),
        }
    }

    async fn open_single_tunnel(
        &self,
        target_host: &str,
        target_port: u16,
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
                    validate_connect_inputs(target_host, proxy_auth.as_deref())?;
                    let addr = format_host_port(proxy_host, *proxy_port);
                    let stream = TcpStream::connect(&addr).await?;
                    negotiate_http_connect(stream, proxy_auth.as_deref(), target_host, target_port)
                        .await
                } else {
                    open_http_connect_stream(
                        proxy_host,
                        *proxy_port,
                        proxy_auth.as_deref(),
                        target_host,
                        target_port,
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
                        validate_socks4_inputs(desc, target_host)?;
                    }
                    let addr = format_host_port(&desc.host, desc.port);
                    let mut stream = TcpStream::connect(&addr).await?;
                    match desc.version {
                        SocksVersion::V4 => {
                            negotiate_socks4(&mut stream, desc, target_host, target_port).await?
                        }
                        SocksVersion::V5 => {
                            negotiate_socks5(&mut stream, desc, target_host, target_port).await?
                        }
                    }
                    Ok(stream)
                } else {
                    open_socks_stream(
                        desc,
                        target_host,
                        target_port,
                        Duration::from_millis(effective_ms),
                    )
                    .await
                }
            }
        }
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
        let targets = self.resolve_tunnel_targets(dest_host, dest_port).await?;
        if targets.len() == 1 {
            let (ref target_host, target_port) = targets[0];
            return self
                .open_single_tunnel(target_host, target_port, timeout_override)
                .await;
        }

        let effective_ms = match &self.kind {
            ProxyConnectorKind::HttpConnect { timeout_ms, .. } => {
                timeout_override.unwrap_or(*timeout_ms)
            }
            ProxyConnectorKind::Socks(desc) => timeout_override
                .or(desc.timeout)
                .unwrap_or(DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS),
        };
        let deadline =
            (effective_ms > 0).then(|| Instant::now() + Duration::from_millis(effective_ms));

        let mut last_err = None;
        for (target_host, target_port) in &targets {
            let attempt_timeout = match deadline {
                Some(dl) => {
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "proxy handshake timeout",
                        ));
                    }
                    Some(remaining.as_millis().clamp(1, u64::MAX as u128) as u64)
                }
                None => Some(0),
            };
            match self
                .open_single_tunnel(target_host, *target_port, attempt_timeout)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no tunnel target available",
            )
        }))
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
