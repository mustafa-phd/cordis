//! Custom `ntex::connect::Connector` supporting HTTP CONNECT tunneling and
//! SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h handshakes (local/remote DNS modes and
//! optional RFC 1929 username/password authentication).

use cordis_core::lock::lock;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Io};
use ntex::service::{Ctx, Service};
use ntex::{Error as NtexError, SharedCfg};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::config::{SocksDnsMode, SocksProxyDescriptor, SocksVersion};
use crate::wire::{
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, is_valid_http_field_value,
    is_valid_http_host,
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

/// Parsed components of an HTTP proxy URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpProxy {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) auth: Option<String>,
}

/// Parses an HTTP proxy URL into host, port (falling back to scheme default or `8080`),
/// and an optional `Basic` `Proxy-Authorization` header value with percent-decoded credentials.
pub(crate) fn parse_http_proxy_url(proxy_url: &str) -> Result<ParsedHttpProxy, io::Error> {
    let parsed = Url::parse(proxy_url).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid proxy URL: {e}"),
        )
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy URL missing host"))?
        .to_owned();
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let auth = if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = percent_decode_str(parsed.username())
            .decode_utf8_lossy()
            .into_owned();
        let pass = parsed
            .password()
            .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
            .unwrap_or_default();
        let token = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        Some(format!("Basic {token}"))
    } else {
        None
    };
    Ok(ParsedHttpProxy { host, port, auth })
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

/// Opens a TCP connection to an HTTP proxy and negotiates `CONNECT dest_host:dest_port HTTP/1.1`.
pub async fn open_http_connect_stream(
    proxy_host: &str,
    proxy_port: u16,
    proxy_auth: Option<&str>,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, io::Error> {
    validate_connect_inputs(dest_host, proxy_auth)?;
    let fut = async {
        let addr = format_host_port(proxy_host, proxy_port);
        let stream = TcpStream::connect(&addr).await?;
        negotiate_http_connect(stream, proxy_auth, dest_host, dest_port).await
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT proxy timeout"))?
}

fn validate_connect_inputs(dest_host: &str, proxy_auth: Option<&str>) -> Result<(), io::Error> {
    if !is_valid_http_host(dest_host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT destination host",
        ));
    }
    if let Some(auth) = proxy_auth
        && !is_valid_http_field_value(auth)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT Proxy-Authorization value",
        ));
    }
    Ok(())
}

/// Reads a single `\n`-terminated UTF-8 line directly from `stream` without exceeding
/// `max_bytes` and without consuming any bytes past `\n` (preserving pipelined bytes
/// queued immediately after the HTTP CONNECT header terminator).
async fn read_line_bounded_exact(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<Option<String>, io::Error> {
    let mut line = Vec::new();
    let mut peek_buf = [0u8; 1024];
    loop {
        let n = stream.peek(&mut peek_buf).await?;
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let chunk = &peek_buf[..n];
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if line.len().saturating_add(take_len) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response line exceeds maximum length",
                ));
            }
            let start = line.len();
            line.resize(start + take_len, 0);
            stream.read_exact(&mut line[start..]).await?;
            break;
        }
        if line.len().saturating_add(n) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response line exceeds maximum length",
            ));
        }
        let start = line.len();
        line.resize(start + n, 0);
        stream.read_exact(&mut line[start..]).await?;
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP/1.1 line"))
}

/// Negotiates an HTTP `CONNECT` tunnel on an already-connected proxy TCP stream.
pub async fn negotiate_http_connect(
    mut stream: TcpStream,
    proxy_auth: Option<&str>,
    dest_host: &str,
    dest_port: u16,
) -> Result<TcpStream, io::Error> {
    validate_connect_inputs(dest_host, proxy_auth)?;
    let authority = format_host_port(dest_host, dest_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy_auth {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let Some(status_line) = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES).await?
    else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HTTP CONNECT proxy closed connection unexpectedly",
        ));
    };

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP CONNECT response: {}", status_line.trim()),
            )
        })?;

    // Drain remaining response headers until blank line with strict bounds and zero over-read.
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    loop {
        let Some(line) = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP CONNECT proxy closed connection before end of headers",
            ));
        };
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_HTTP1_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response headers exceed maximum size",
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP1_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response exceeds maximum header count",
            ));
        }
    }

    if !(200..300).contains(&status_code) {
        return Err(io::Error::other(format!(
            "HTTP CONNECT proxy rejected tunnel with status {status_code}"
        )));
    }

    Ok(stream)
}

/// Opens a TCP connection to a SOCKS proxy and completes the SOCKS4/4a or SOCKS5/5h handshake.
pub async fn open_socks_stream(
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, io::Error> {
    if proxy.version == SocksVersion::V4 {
        validate_socks4_inputs(proxy, dest_host)?;
    }
    let fut = async {
        let addr = format_host_port(&proxy.host, proxy.port);
        let mut stream = TcpStream::connect(&addr).await?;
        match proxy.version {
            SocksVersion::V4 => negotiate_socks4(&mut stream, proxy, dest_host, dest_port).await?,
            SocksVersion::V5 => negotiate_socks5(&mut stream, proxy, dest_host, dest_port).await?,
        }
        Ok::<TcpStream, io::Error>(stream)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS proxy handshake timeout"))?
}

fn validate_socks4_inputs(proxy: &SocksProxyDescriptor, dest_host: &str) -> Result<(), io::Error> {
    let user_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
    if user_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 username must not contain NUL bytes",
        ));
    }
    let clean_host = strip_ipv6_brackets(dest_host);
    if clean_host.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 destination host must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Performs a SOCKS4 or SOCKS4a handshake on `stream`.
pub async fn negotiate_socks4(
    stream: &mut TcpStream,
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), io::Error> {
    validate_socks4_inputs(proxy, dest_host)?;
    let clean_host = strip_ipv6_brackets(dest_host);
    let user_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
    let (ip_bytes, domain_bytes): ([u8; 4], Option<Vec<u8>>) =
        if let Ok(ipv4) = clean_host.parse::<Ipv4Addr>() {
            (ipv4.octets(), None)
        } else if proxy.dns == SocksDnsMode::Local {
            let resolved = resolve_ipv4(clean_host, dest_port).await?;
            (resolved.octets(), None)
        } else {
            // SOCKS4a: 0.0.0.1 signals a domain name follows the userId NUL terminator.
            ([0, 0, 0, 1], Some(clean_host.as_bytes().to_vec()))
        };

    let mut req =
        Vec::with_capacity(9 + user_bytes.len() + domain_bytes.as_ref().map_or(0, |d| d.len() + 1));
    req.push(0x04);
    req.push(0x01); // CONNECT
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&ip_bytes);
    req.extend_from_slice(user_bytes);
    req.push(0x00);
    if let Some(domain) = domain_bytes {
        req.extend_from_slice(&domain);
        req.push(0x00);
    }

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x00 || reply[1] != 0x5a {
        let code = reply[1];
        let reason = socks4_reply_reason(code);
        return Err(io::Error::other(format!(
            "SOCKS4 proxy rejected connection: 0x{code:02x} ({reason})"
        )));
    }
    Ok(())
}

/// Maps a SOCKS4/4a reply status byte to its human-readable reason string.
pub(crate) fn socks4_reply_reason(code: u8) -> &'static str {
    match code {
        0x5b => "request rejected or failed",
        0x5c => "request rejected because SOCKS server cannot connect to identd on the client",
        0x5d => "request rejected because the client program and identd report different user-ids",
        _ => "unknown error",
    }
}

/// Maps an RFC 1928 SOCKS5 reply field byte (`REP`) to its human-readable reason string.
pub(crate) fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned error",
    }
}

/// Performs a SOCKS5 or SOCKS5h handshake (including optional RFC 1929 auth) on `stream`.
pub async fn negotiate_socks5(
    stream: &mut TcpStream,
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), io::Error> {
    let has_auth = proxy.username.is_some() || proxy.password.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Invalid SOCKS5 version in greeting reply: {}",
                method_reply[0]
            ),
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let u_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
            let p_bytes = proxy.password.as_deref().unwrap_or("").as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials exceed maximum length",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(0x01);
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication failed",
                ));
            }
        }
        0xff => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected authentication methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Unsupported SOCKS5 authentication method: {other}"),
            ));
        }
    }

    let clean_host = strip_ipv6_brackets(dest_host);
    let resolved_ip: Option<IpAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        Some(ip)
    } else if proxy.dns == SocksDnsMode::Local {
        Some(resolve_any_ip(clean_host, dest_port).await?)
    } else {
        None
    };

    let mut connect_req = Vec::with_capacity(6 + clean_host.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match resolved_ip {
        Some(IpAddr::V4(v4)) => {
            connect_req.push(0x01);
            connect_req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            connect_req.push(0x04);
            connect_req.extend_from_slice(&v6.octets());
        }
        None => {
            let host_bytes = clean_host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 destination hostname exceeds maximum length",
                ));
            }
            connect_req.push(0x03);
            connect_req.push(host_bytes.len() as u8);
            connect_req.extend_from_slice(host_bytes);
        }
    }
    connect_req.extend_from_slice(&dest_port.to_be_bytes());

    stream.write_all(&connect_req).await?;
    stream.flush().await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid SOCKS5 version in connect reply: {}", header[0]),
        ));
    }
    if header[1] != 0x00 {
        let code = header[1];
        let reason = socks5_reply_reason(code);
        return Err(io::Error::other(format!(
            "SOCKS5 proxy rejected connection: 0x{code:02x} ({reason})"
        )));
    }

    match header[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut skip = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid SOCKS5 address type: {atyp}"),
            ));
        }
    }

    Ok(())
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr, io::Error> {
    let addrs = tokio::net::lookup_host((host, port)).await?;
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("no IPv4 address found for {host}"),
    ))
}

async fn resolve_any_ip(host: &str, port: u16) -> Result<IpAddr, io::Error> {
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs.next().map(|a| a.ip()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no address for {host}"),
        )
    })
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_ipv6_brackets(host);
    if clean.parse::<Ipv6Addr>().is_ok() {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_proxy_url_explicit_ports() {
        let ipv4 = parse_http_proxy_url("http://127.0.0.1:8888").unwrap();
        assert_eq!(
            ipv4,
            ParsedHttpProxy {
                host: "127.0.0.1".to_owned(),
                port: 8888,
                auth: None,
            }
        );

        let ipv6 = parse_http_proxy_url("http://[::1]:3128").unwrap();
        assert_eq!(
            ipv6,
            ParsedHttpProxy {
                host: "[::1]".to_owned(),
                port: 3128,
                auth: None,
            }
        );
    }

    #[test]
    fn parse_http_proxy_url_default_scheme_ports() {
        let http = parse_http_proxy_url("http://proxy.example.com").unwrap();
        assert_eq!(http.host, "proxy.example.com");
        assert_eq!(http.port, 80);
        assert_eq!(http.auth, None);

        let https = parse_http_proxy_url("https://proxy.example.com").unwrap();
        assert_eq!(https.host, "proxy.example.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.auth, None);
    }

    #[test]
    fn parse_http_proxy_url_port_8080_fallback() {
        let unknown_scheme = parse_http_proxy_url("proxy://proxy.example.com").unwrap();
        assert_eq!(unknown_scheme.host, "proxy.example.com");
        assert_eq!(unknown_scheme.port, 8080);
        assert_eq!(unknown_scheme.auth, None);
    }

    #[test]
    fn parse_http_proxy_url_percent_decoded_credentials() {
        let parsed =
            parse_http_proxy_url("http://alice%40example.com:p%3Ass%20word@127.0.0.1:8080")
                .unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8080);
        assert_eq!(
            parsed.auth,
            Some(format!(
                "Basic {}",
                BASE64_STANDARD.encode("alice@example.com:p:ss word")
            ))
        );
    }

    #[test]
    fn parse_http_proxy_url_username_only_and_password_only_auth() {
        let user_only = parse_http_proxy_url("http://alice@127.0.0.1:8080").unwrap();
        assert_eq!(
            user_only.auth,
            Some(format!("Basic {}", BASE64_STANDARD.encode("alice:")))
        );

        let pass_only = parse_http_proxy_url("http://:secret@127.0.0.1:8080").unwrap();
        assert_eq!(
            pass_only.auth,
            Some(format!("Basic {}", BASE64_STANDARD.encode(":secret")))
        );

        let empty_pass = parse_http_proxy_url("http://alice:@127.0.0.1:8080").unwrap();
        assert_eq!(
            empty_pass.auth,
            Some(format!("Basic {}", BASE64_STANDARD.encode("alice:")))
        );
    }

    #[test]
    fn parse_http_proxy_url_missing_host_error() {
        let err = parse_http_proxy_url("mailto:user@example.com").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "proxy URL missing host");
    }

    #[test]
    fn parse_http_proxy_url_invalid_url_error() {
        let err = parse_http_proxy_url("not a valid url").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().starts_with("invalid proxy URL: "),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn socks4_and_socks5_reply_reasons_cover_standard_codes() {
        assert_eq!(socks4_reply_reason(0x5b), "request rejected or failed");
        assert!(socks4_reply_reason(0x5c).contains("identd"));
        assert!(socks4_reply_reason(0x5d).contains("user-ids"));
        assert_eq!(socks4_reply_reason(0x99), "unknown error");

        assert_eq!(socks5_reply_reason(0x01), "general SOCKS server failure");
        assert_eq!(
            socks5_reply_reason(0x02),
            "connection not allowed by ruleset"
        );
        assert_eq!(socks5_reply_reason(0x03), "network unreachable");
        assert_eq!(socks5_reply_reason(0x04), "host unreachable");
        assert_eq!(socks5_reply_reason(0x05), "connection refused");
        assert_eq!(socks5_reply_reason(0x06), "TTL expired");
        assert_eq!(socks5_reply_reason(0x07), "command not supported");
        assert_eq!(socks5_reply_reason(0x08), "address type not supported");
        assert_eq!(socks5_reply_reason(0xff), "unassigned error");
    }

    #[tokio::test]
    async fn negotiate_socks4_and_socks5_include_hex_code_and_reason_text() {
        use tokio::net::TcpListener;

        // SOCKS4 rejection with 0x5b
        let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr4 = listener4.local_addr().unwrap();
        let server4 = tokio::spawn(async move {
            let (mut sock, _) = listener4.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(&[0x00, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await;
        });

        let desc4 = SocksProxyDescriptor {
            version: SocksVersion::V4,
            host: "127.0.0.1".to_owned(),
            port: addr4.port(),
            dns: SocksDnsMode::Remote,
            username: None,
            password: None,
            timeout: Some(2000),
        };
        let mut client4 = TcpStream::connect(addr4).await.unwrap();
        let err4 = negotiate_socks4(&mut client4, &desc4, "127.0.0.1", 80)
            .await
            .unwrap_err();
        assert_eq!(
            err4.to_string(),
            "SOCKS4 proxy rejected connection: 0x5b (request rejected or failed)"
        );
        server4.await.unwrap();

        // SOCKS5 rejection with 0x05 (connection refused)
        let listener5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr5 = listener5.local_addr().unwrap();
        let server5 = tokio::spawn(async move {
            let (mut sock, _) = listener5.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 64];
            let _ = sock.read(&mut req).await;
            sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let desc5 = SocksProxyDescriptor {
            version: SocksVersion::V5,
            host: "127.0.0.1".to_owned(),
            port: addr5.port(),
            dns: SocksDnsMode::Remote,
            username: None,
            password: None,
            timeout: Some(2000),
        };
        let mut client5 = TcpStream::connect(addr5).await.unwrap();
        let err5 = negotiate_socks5(&mut client5, &desc5, "127.0.0.1", 80)
            .await
            .unwrap_err();
        assert_eq!(
            err5.to_string(),
            "SOCKS5 proxy rejected connection: 0x05 (connection refused)"
        );
        server5.await.unwrap();
    }

    #[tokio::test]
    async fn negotiate_http_connect_preserves_pipelined_bytes_after_header_terminator() {
        use tokio::net::TcpListener;

        for (label, terminator) in [("CRLFCRLF", "\r\n\r\n"), ("LFLF", "\n\n")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let pipelined_payload = b"PIPELINED-TLS-OR-BANNER-BYTES-0123456789";

            let server =
                tokio::spawn(async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = sock.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                    }
                    let mut combined =
                    format!(
                    "HTTP/1.1 200 Connection Established{sep}Proxy-Agent: cordis-test{terminator}",
                    sep = if terminator == "\r\n\r\n" { "\r\n" } else { "\n" },
                )
                    .into_bytes();
                    combined.extend_from_slice(pipelined_payload);
                    sock.write_all(&combined).await.unwrap();
                    sock.flush().await.unwrap();
                });

            let stream = TcpStream::connect(addr).await.unwrap();
            let mut tunneled = negotiate_http_connect(stream, None, "example.invalid", 443)
                .await
                .unwrap_or_else(|e| panic!("CONNECT failed for {label}: {e}"));

            let mut received = vec![0u8; pipelined_payload.len()];
            tunneled
                .read_exact(&mut received)
                .await
                .unwrap_or_else(|e| panic!("failed reading pipelined bytes for {label}: {e}"));
            assert_eq!(
                received.as_slice(),
                pipelined_payload,
                "pipelined bytes after {label} must not be dropped"
            );

            server.await.unwrap();
        }
    }
}
