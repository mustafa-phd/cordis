use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Io};
use ntex::service::{Ctx, Service};
use ntex::{Error as NtexError, SharedCfg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::config::{SocksDnsMode, SocksProxyDescriptor, SocksVersion};
use crate::ssrf::{SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
use crate::transport::PinnedTarget;
use crate::wire::{
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, is_valid_http_field_value,
    is_valid_http_host,
};

pub(crate) const DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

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

/// Parsed components of an HTTP proxy URL.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpProxy {
    pub host: String,
    pub port: u16,
    pub auth: Option<String>,
}

/// Parses an HTTP proxy URL into host, port, and optional Basic `Proxy-Authorization`.
#[doc(hidden)]
pub fn parse_http_proxy_url(proxy_url: &str) -> Result<ParsedHttpProxy, io::Error> {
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
    let auth = (!parsed.username().is_empty() || parsed.password().is_some()).then(|| {
        let user = crate::http_util::decode_percent_lossy(parsed.username());
        let pass = parsed
            .password()
            .map(crate::http_util::decode_percent_lossy)
            .unwrap_or_default();
        format!(
            "Basic {}",
            crate::protocol::encode_base64(format!("{user}:{pass}").as_bytes())
        )
    });
    Ok(ParsedHttpProxy { host, port, auth })
}

fn validate_connect_inputs(dest_host: &str, proxy_auth: Option<&str>) -> Result<(), io::Error> {
    if !is_valid_http_host(dest_host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT destination host",
        ));
    }
    if proxy_auth.is_some_and(|auth| !is_valid_http_field_value(auth)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT Proxy-Authorization value",
        ));
    }
    Ok(())
}

async fn read_line_bounded_exact(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<Option<String>, io::Error> {
    let mut line = Vec::new();
    let mut peek_buf = [0u8; 1024];
    loop {
        let n = stream.peek(&mut peek_buf).await?;
        if n == 0 {
            return if line.is_empty() {
                Ok(None)
            } else {
                break;
            };
        }
        let pos = peek_buf[..n].iter().position(|&b| b == b'\n');
        let take = pos.map_or(n, |p| p + 1);
        if line.len().saturating_add(take) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response line exceeds maximum length",
            ));
        }
        let start = line.len();
        line.resize(start + take, 0);
        stream.read_exact(&mut line[start..]).await?;
        if pos.is_some() {
            break;
        }
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP/1.1 line"))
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
        let stream = TcpStream::connect(&format_host_port(proxy_host, proxy_port)).await?;
        negotiate_http_connect(stream, proxy_auth, dest_host, dest_port).await
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT proxy timeout"))?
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

    let status_line = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES)
        .await?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP CONNECT proxy closed connection unexpectedly",
            )
        })?;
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

    let (mut header_count, mut total_header_bytes) = (0usize, 0usize);
    loop {
        let line = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES)
            .await?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP CONNECT proxy closed connection before end of headers",
                )
            })?;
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

fn validate_socks4_inputs(proxy: &SocksProxyDescriptor, dest_host: &str) -> Result<(), io::Error> {
    if proxy
        .username
        .as_deref()
        .unwrap_or("")
        .as_bytes()
        .contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 username must not contain NUL bytes",
        ));
    }
    if strip_ipv6_brackets(dest_host).as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 destination host must not contain NUL bytes",
        ));
    }
    Ok(())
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
        let mut stream = TcpStream::connect(&format_host_port(&proxy.host, proxy.port)).await?;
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
    let (ip_bytes, domain_bytes) = if let Ok(ipv4) = clean_host.parse::<Ipv4Addr>() {
        (ipv4.octets(), None)
    } else if proxy.dns == SocksDnsMode::Local {
        let resolved = tokio::net::lookup_host((clean_host, dest_port))
            .await?
            .find_map(|a| match a.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no IPv4 address found for {clean_host}"),
                )
            })?;
        (resolved.octets(), None)
    } else {
        ([0, 0, 0, 1], Some(clean_host.as_bytes()))
    };

    let mut req =
        Vec::with_capacity(9 + user_bytes.len() + domain_bytes.map_or(0, |d| d.len() + 1));
    req.extend_from_slice(&[0x04, 0x01]);
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&ip_bytes);
    req.extend_from_slice(user_bytes);
    req.push(0x00);
    if let Some(domain) = domain_bytes {
        req.extend_from_slice(domain);
        req.push(0x00);
    }
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x00 || reply[1] != 0x5a {
        let code = reply[1];
        return Err(io::Error::other(format!(
            "SOCKS4 proxy rejected connection: 0x{code:02x} ({})",
            socks4_reply_reason(code)
        )));
    }
    Ok(())
}

#[doc(hidden)]
pub fn socks4_reply_reason(code: u8) -> &'static str {
    match code {
        0x5b => "request rejected or failed",
        0x5c => "request rejected because SOCKS server cannot connect to identd on the client",
        0x5d => "request rejected because the client program and identd report different user-ids",
        _ => "unknown error",
    }
}

#[doc(hidden)]
pub fn socks5_reply_reason(code: u8) -> &'static str {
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
    let greeting: &[u8] = if proxy.username.is_some() || proxy.password.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await?;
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
            let u = proxy.username.as_deref().unwrap_or("").as_bytes();
            let p = proxy.password.as_deref().unwrap_or("").as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials exceed maximum length",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
            auth_req.push(0x01);
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u);
            auth_req.push(p.len() as u8);
            auth_req.extend_from_slice(p);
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
    let resolved_ip = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        Some(ip)
    } else if proxy.dns == SocksDnsMode::Local {
        let ip = tokio::net::lookup_host((clean_host, dest_port))
            .await?
            .next()
            .map(|a| a.ip())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no address for {clean_host}"),
                )
            })?;
        Some(ip)
    } else {
        None
    };

    let mut req = Vec::with_capacity(6 + clean_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match resolved_ip {
        Some(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        None => {
            let hb = clean_host.as_bytes();
            if hb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 destination hostname exceeds maximum length",
                ));
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
        }
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await?;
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
        return Err(io::Error::other(format!(
            "SOCKS5 proxy rejected connection: 0x{code:02x} ({})",
            socks5_reply_reason(code)
        )));
    }
    let skip_len = match header[3] {
        0x01 => 6,
        0x03 => {
            let mut lb = [0u8; 1];
            stream.read_exact(&mut lb).await?;
            usize::from(lb[0]) + 2
        }
        0x04 => 18,
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid SOCKS5 address type: {atyp}"),
            ));
        }
    };
    let mut skip = [0u8; 257];
    stream.read_exact(&mut skip[..skip_len]).await?;
    Ok(())
}

/// Target proxy protocol for [`ProxyConnector`].
#[derive(Debug, Clone)]
pub enum ProxyConnectorKind {
    HttpConnect {
        proxy_host: String,
        proxy_port: u16,
        proxy_auth: Option<String>,
        timeout_ms: u64,
    },
    Socks(SocksProxyDescriptor),
}

/// Custom `ntex` connector supporting HTTP CONNECT and SOCKS4/4a/5/5h tunneling with
/// optional fail-closed SSRF filtering and IP-pinned dialing.
#[derive(Debug, Clone)]
pub struct ProxyConnector {
    kind: ProxyConnectorKind,
    connect_timeout_ms: Option<u64>,
    pinned_target: Option<PinnedTarget>,
    block_private_ips: bool,
    allow_loopback: bool,
    dns_cache: Option<SsrfDnsCache>,
}

impl ProxyConnector {
    fn new(kind: ProxyConnectorKind) -> Self {
        Self {
            kind,
            connect_timeout_ms: None,
            pinned_target: None,
            block_private_ips: false,
            allow_loopback: false,
            dns_cache: None,
        }
    }

    /// Creates an HTTP CONNECT proxy connector from a proxy URL.
    pub fn http_connect(proxy_url: &str) -> Result<Self, io::Error> {
        let parsed = parse_http_proxy_url(proxy_url)?;
        Ok(Self::new(ProxyConnectorKind::HttpConnect {
            proxy_host: parsed.host,
            proxy_port: parsed.port,
            proxy_auth: parsed.auth,
            timeout_ms: DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS,
        }))
    }

    /// Creates a SOCKS4/4a/5/5h proxy connector from a [`SocksProxyDescriptor`].
    pub fn socks(descriptor: SocksProxyDescriptor) -> Self {
        Self::new(ProxyConnectorKind::Socks(descriptor))
    }

    pub(crate) fn with_connect_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.connect_timeout_ms = timeout_ms;
        self
    }

    pub(crate) fn with_pinned_target(mut self, target: PinnedTarget) -> Self {
        self.pinned_target = Some(target);
        self
    }

    pub(crate) fn with_block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    pub(crate) fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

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
        let targets: Vec<_> = addrs
            .iter()
            .filter(|a| !socks4 || a.is_ipv4())
            .map(|a| (a.ip().to_string(), a.port()))
            .collect();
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
            .pinned_target
            .as_ref()
            .filter(|t| t.matches(dest_host, dest_port))
            .map(PinnedTarget::addrs);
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
                        .any(|a| is_blocked_ip(a.ip(), self.allow_loopback))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{SSRF_BLOCKED_PREFIX} blocked IP address"),
                    ));
                }
                self.select_validated_targets(addrs)
            }
            None if self.block_private_ips => {
                let cache = self.dns_cache.clone().unwrap_or_default();
                let validated = cache
                    .resolve_host_port_with_loopback(
                        strip_ipv6_brackets(dest_host),
                        dest_port,
                        self.allow_loopback,
                    )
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

    fn effective_timeout_ms(&self, timeout_override: Option<u64>) -> u64 {
        match &self.kind {
            ProxyConnectorKind::HttpConnect { timeout_ms, .. } => {
                timeout_override.unwrap_or(*timeout_ms)
            }
            ProxyConnectorKind::Socks(desc) => timeout_override
                .or(desc.timeout)
                .unwrap_or(DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS),
        }
    }

    async fn open_single_tunnel(
        &self,
        target_host: &str,
        target_port: u16,
        timeout_override: Option<u64>,
    ) -> Result<TcpStream, io::Error> {
        let effective_ms = self.effective_timeout_ms(timeout_override);
        match &self.kind {
            ProxyConnectorKind::HttpConnect {
                proxy_host,
                proxy_port,
                proxy_auth,
                ..
            } => {
                if effective_ms == 0 {
                    validate_connect_inputs(target_host, proxy_auth.as_deref())?;
                    let stream =
                        TcpStream::connect(&format_host_port(proxy_host, *proxy_port)).await?;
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
                if effective_ms == 0 {
                    if desc.version == SocksVersion::V4 {
                        validate_socks4_inputs(desc, target_host)?;
                    }
                    let mut stream =
                        TcpStream::connect(&format_host_port(&desc.host, desc.port)).await?;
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

    pub(crate) async fn connect_tcp_with_timeout(
        &self,
        dest_host: &str,
        dest_port: u16,
        timeout_override: Option<u64>,
    ) -> Result<TcpStream, io::Error> {
        let targets = self.resolve_tunnel_targets(dest_host, dest_port).await?;
        if targets.len() == 1 {
            return self
                .open_single_tunnel(&targets[0].0, targets[0].1, timeout_override)
                .await;
        }
        let effective_ms = self.effective_timeout_ms(timeout_override);
        let deadline =
            (effective_ms > 0).then(|| Instant::now() + Duration::from_millis(effective_ms));
        let mut last_err = None;
        for (target_host, target_port) in &targets {
            let attempt_timeout = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "proxy handshake timeout",
                        ));
                    }
                    Some(rem.as_millis().clamp(1, u64::MAX as u128) as u64)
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
        let stream = self
            .connect_tcp_with_timeout(req.host(), req.port(), self.connect_timeout_ms)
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
