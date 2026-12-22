//! Canonical `ProxyKey`, `LruProxyPool`, SOCKS plugin, HTTP CONNECT (`httparse`), and SOCKS4/5.

use std::fmt;
use url::Url;

use crate::LruCache;
use crate::config::{HttpProxyScope, ProxyDescriptor, SocksProxyDescriptor};

macro_rules! fns { ($($it:item)*) => { $($it)* }; }

pub const PROXY_DISPATCHER_CACHE_LIMIT: usize = 64;
pub type ProxyScopeKey = HttpProxyScope;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ProxyTargetKey {
    Direct,
    Http(String),
    Socks(SocksProxyDescriptor),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyKey {
    target: ProxyTargetKey,
    scope: Option<ProxyScopeKey>,
    tls_digest: Option<[u8; 32]>,
}
impl ProxyKey {
    fns! {
        pub fn from_descriptor(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>) -> Self { Self::from_descriptor_with_tls(proxy, scope, None) }
        pub fn from_descriptor_with_tls(proxy: &ProxyDescriptor, scope: Option<&HttpProxyScope>, tls_digest: Option<[u8; 32]>) -> Self {
            let target = match proxy {
                ProxyDescriptor::Direct => ProxyTargetKey::Direct,
                ProxyDescriptor::Http { url } => ProxyTargetKey::Http(Url::parse(url).map(|mut u| { u.set_fragment(None); u.to_string() }).unwrap_or_else(|_| url.clone())),
                ProxyDescriptor::Socks(d) => {
                    let mut d = d.clone();
                    d.host = d.host.to_ascii_lowercase();
                    ProxyTargetKey::Socks(d)
                }
            };
            Self { target, scope: scope.cloned(), tls_digest }
        }
        pub fn matches_scope(&self, id: u64, scheme: Option<&str>) -> bool { self.scope.as_ref().is_some_and(|s| s.registration_id == id && scheme.is_none_or(|sc| s.scheme.eq_ignore_ascii_case(sc))) }
    }
}
fns! {
    impl fmt::Display for ProxyKey { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match &self.target { ProxyTargetKey::Direct => f.write_str("direct")?, ProxyTargetKey::Http(u) => write!(f, "http:{u}")?, ProxyTargetKey::Socks(d) => write!(f, "socks:{:?}:{}:{}", d.version, d.host, d.port)? } if let Some(s) = &self.scope { write!(f, "@scope:{}:{}", s.registration_id, s.scheme)?; } Ok(()) } }
    pub fn proxy_cache_key(p: &ProxyDescriptor, s: Option<&HttpProxyScope>) -> String { ProxyKey::from_descriptor(p, s).to_string() }
}

pub struct LruProxyPool<V> {
    cache: LruCache<ProxyKey, V>,
}
impl<V> Default for LruProxyPool<V> {
    fn default() -> Self {
        Self::new()
    }
}
impl<V> LruProxyPool<V> {
    fns! {
        pub fn new() -> Self { Self::with_capacity(PROXY_DISPATCHER_CACHE_LIMIT) }
        pub fn with_capacity(max: usize) -> Self { Self { cache: LruCache::with_capacity(max.max(1)) } }
        pub fn len(&self) -> usize { self.cache.len() }
        pub fn is_empty(&self) -> bool { self.cache.is_empty() }
        pub fn get(&mut self, p: &ProxyDescriptor, s: Option<&HttpProxyScope>) -> Option<&V> { self.get_with_tls(p, s, None) }
        pub fn get_with_tls(&mut self, p: &ProxyDescriptor, s: Option<&HttpProxyScope>, t: Option<[u8; 32]>) -> Option<&V> { self.cache.get(&ProxyKey::from_descriptor_with_tls(p, s, t)) }
        pub fn get_or_insert_with<F: FnOnce() -> Result<V, E>, E, C: FnMut(V)>(&mut self, p: &ProxyDescriptor, s: Option<&HttpProxyScope>, c: F, e: C) -> Result<&V, E> { self.get_or_insert_with_tls(p, s, None, c, e) }
        pub fn evict_scope(&mut self, id: u64, sc: Option<&str>) -> Vec<V> { self.cache.evict_where(|k| k.matches_scope(id, sc)) }
        pub fn drain_all(&mut self) -> Vec<V> { self.cache.drain_all() }
    }
    pub fn get_or_insert_with_tls<F: FnOnce() -> Result<V, E>, E, C: FnMut(V)>(
        &mut self,
        p: &ProxyDescriptor,
        s: Option<&HttpProxyScope>,
        t: Option<[u8; 32]>,
        create: F,
        mut on_evict: C,
    ) -> Result<&V, E> {
        let key = ProxyKey::from_descriptor_with_tls(p, s, t);
        if self.cache.peek(&key).is_some() {
            return Ok(self.cache.get(&key).expect("present"));
        }
        let val = create()?;
        if let Some(evicted) = self.cache.insert(key.clone(), val) {
            on_evict(evicted);
        }
        Ok(self.cache.peek(&key).expect("inserted"))
    }
}

#[cfg(feature = "socks")]
mod socks_plugin {
    use crate::config::{
        ProxyDescriptor, SocksDnsMode, SocksProxyDescriptor, SocksVersion, decode_percent_lossy,
    };
    use crate::service::Http;
    use cordis_core::{Component, Context, CoreError, Disposable};
    use url::Url;

    pub const DEFAULT_SOCKS_PORT: u16 = 1080;
    pub const SOCKS_SCHEMES: &[&str] = &["socks", "socks4", "socks4a", "socks5", "socks5h"];

    fns! {
        pub fn resolve_socks_descriptor(url: &Url) -> SocksProxyDescriptor { resolve_socks_descriptor_with_timeout(url, None) }
        pub fn resolve_socks_descriptor_with_timeout(url: &Url, timeout: Option<u64>) -> SocksProxyDescriptor {
            let (version, dns) = match url.scheme() { "socks4" => (SocksVersion::V4, SocksDnsMode::Local), "socks4a" => (SocksVersion::V4, SocksDnsMode::Remote), "socks5" => (SocksVersion::V5, SocksDnsMode::Local), _ => (SocksVersion::V5, SocksDnsMode::Remote) };
            let dec = |s: &str| (!s.is_empty()).then(|| decode_percent_lossy(s));
            SocksProxyDescriptor { version, host: url.host_str().unwrap_or("").to_owned(), port: url.port().unwrap_or(DEFAULT_SOCKS_PORT), dns, username: dec(url.username()), password: url.password().and_then(dec), timeout }
        }
        pub fn register_http_socks(ctx: &Context) -> Result<Disposable, CoreError> { let http = ctx.get_named::<Http>(<Http as cordis_core::Service>::NAME).ok_or_else(|| CoreError::custom("std:http service is not registered"))?; http.proxy_in(ctx, SOCKS_SCHEMES, |u| ProxyDescriptor::Socks(resolve_socks_descriptor(u))) }
        pub fn http_socks_component() -> Component { Component::new(|ctx| { register_http_socks(&ctx)?; Ok(cordis_core::EffectOutput::None) }).with_name("http-socks").with_inject(cordis_core::Inject::empty().require::<Http>()) }
    }
}
#[cfg(feature = "socks")]
pub use socks_plugin::{
    DEFAULT_SOCKS_PORT, SOCKS_SCHEMES, http_socks_component, register_http_socks,
    resolve_socks_descriptor, resolve_socks_descriptor_with_timeout,
};

#[cfg(not(target_arch = "wasm32"))]
mod native_connector {
    use std::io::{self, ErrorKind};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
    use std::time::Duration;

    use ntex::connect::{Connect, ConnectError};
    use ntex::io::{Base, Io};
    use ntex::service::{Ctx, Service};
    use ntex::time::timeout;
    use ntex::util::{Bytes, BytesMut};
    use ntex::{Error as NtexError, SharedCfg};
    use url::Url;

    use crate::config::{
        SocksDnsMode, SocksProxyDescriptor, SocksVersion, decode_percent_lossy, encode_basic_auth,
    };

    pub(crate) const DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS: u64 = 15_000;
    const MAX_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ParsedHttpProxy {
        pub host: String,
        pub port: u16,
        pub is_tls: bool,
        pub authorization: Option<String>,
    }

    fn io_err(kind: ErrorKind, msg: impl Into<String>) -> io::Error {
        io::Error::new(kind, msg.into())
    }

    pub fn parse_http_proxy_url(proxy_url: &str) -> Result<ParsedHttpProxy, io::Error> {
        let p = Url::parse(proxy_url)
            .map_err(|e| io_err(ErrorKind::InvalidInput, format!("invalid proxy URL: {e}")))?;
        let (is_tls, dp) = match p.scheme() {
            "http" => (false, 80),
            "https" => (true, 443),
            o => {
                return Err(io_err(
                    ErrorKind::InvalidInput,
                    format!("unsupported proxy scheme '{o}'"),
                ));
            }
        };
        let host = p
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| io_err(ErrorKind::InvalidInput, "proxy URL missing host"))?
            .to_owned();
        let authorization = (!p.username().is_empty() || p.password().is_some()).then(|| {
            encode_basic_auth(
                &decode_percent_lossy(p.username()),
                &p.password().map(decode_percent_lossy).unwrap_or_default(),
            )
        });
        Ok(ParsedHttpProxy {
            host,
            port: p.port().unwrap_or(dp),
            is_tls,
            authorization,
        })
    }

    async fn read_exact(io: &Io<Base>, buf: &mut BytesMut, need: usize) -> io::Result<()> {
        while buf.len() < need {
            match io.recv(&ntex::codec::BytesCodec).await {
                Ok(Some(c)) if !c.is_empty() => buf.extend_from_slice(&c),
                Ok(_) => return Err(io_err(ErrorKind::UnexpectedEof, "proxy closed early")),
                Err(e) => return Err(io::Error::other(format!("proxy read: {e:?}"))),
            }
        }
        Ok(())
    }
    fns! {
        pub(crate) async fn write_all(io: &Io<Base>, data: &[u8]) -> io::Result<()> { io.send(Bytes::copy_from_slice(data), &ntex::codec::BytesCodec).await.map_err(|e| io::Error::other(format!("proxy write: {e:?}"))) }
        pub(crate) async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> { if let Ok(ip) = host.parse::<IpAddr>() { return Ok(vec![SocketAddr::new(ip, port)]); } let h = host.to_owned(); ntex::rt::spawn_blocking(move || (h.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))? }
        pub(crate) async fn connect_tcp(host: &str, port: u16, cfg: SharedCfg) -> io::Result<Io<Base>> { let addr = resolve_addrs(host, port).await?.into_iter().next().ok_or_else(|| io_err(ErrorKind::NotFound, format!("cannot resolve {host}")))?; ntex::rt::tcp_connect(addr, cfg).await.map_err(|e| io::Error::other(format!("TCP connect to proxy failed: {e}"))) }
    }

    fn validate_connect_inputs(host: &str, auth: Option<&str>) -> io::Result<()> {
        if host.is_empty()
            || host == "[]"
            || host
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b"/?#@".contains(&b))
        {
            return Err(io_err(ErrorKind::InvalidInput, "invalid CONNECT host"));
        }
        if let Some(a) = auth
            && !crate::config::is_valid_http_field_value(a)
        {
            return Err(io_err(
                ErrorKind::InvalidInput,
                "invalid Proxy-Authorization",
            ));
        }
        Ok(())
    }

    fns! { pub async fn negotiate_http_connect( io: &Io<Base>, host: &str, port: u16, auth: Option<&str>, ) -> io::Result<()> { validate_connect_inputs(host, auth)?; let authority = if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }; let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"); if let Some(a) = auth { req.push_str(&format!("Proxy-Authorization: {a}\r\n")); } req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n"); write_all(io, req.as_bytes()).await?; let mut buf = BytesMut::new(); loop { if buf.split(|&b| b == b'\n').any(|l| l.len() > 8192) || buf.len() > 65_536 { return Err(io_err(ErrorKind::InvalidData, "CONNECT response too large")); } let mut headers = [httparse::EMPTY_HEADER; 128]; let mut resp = httparse::Response::new(&mut headers); match resp.parse(&buf) { Ok(httparse::Status::Complete(_)) => { let code = resp.code.unwrap_or(0); return (200..300).contains(&code).then_some(()).ok_or_else(|| { io_err( ErrorKind::ConnectionRefused, format!( "HTTP CONNECT rejected: {code} {}", resp.reason.unwrap_or("Proxy Error") ), ) }); } Ok(httparse::Status::Partial) => { if buf.len() >= MAX_CONNECT_RESPONSE_BYTES { return Err(io_err( ErrorKind::InvalidData, "HTTP CONNECT header > 16 KiB", )); } let next = buf.len() + 1; read_exact(io, &mut buf, next).await?; } Err(e) => { return Err(io_err( ErrorKind::InvalidData, format!("invalid HTTP CONNECT: {e}"), )); } } } } }

    fns! { pub async fn negotiate_socks4( io: &Io<Base>, d: &SocksProxyDescriptor, host: &str, port: u16, ) -> io::Result<()> { let mut req = vec![0x04, 0x01]; req.extend_from_slice(&port.to_be_bytes()); let use_4a = d.dns == SocksDnsMode::Remote && host.parse::<Ipv4Addr>().is_err(); if use_4a { req.extend_from_slice(&[0, 0, 0, 1]); } else { let v4 = resolve_addrs(host, port) .await? .into_iter() .find_map(|sa| match sa.ip() { IpAddr::V4(v) => Some(v), IpAddr::V6(_) => None, }) .ok_or_else(|| io_err(ErrorKind::NotFound, format!("no IPv4 for {host}")))?; req.extend_from_slice(&v4.octets()); }
    if let Some(u) = &d.username { req.extend_from_slice(u.as_bytes()); } req.push(0); if use_4a { req.extend_from_slice(host.as_bytes()); req.push(0); } write_all(io, &req).await?; let mut resp = BytesMut::new(); read_exact(io, &mut resp, 8).await?; (resp[1] == 0x5A).then_some(()).ok_or_else(|| { io_err( ErrorKind::ConnectionRefused, format!("SOCKS4 rejected: 0x{:02x}", resp[1]), ) }) } }

    fn push_s5_ip(req: &mut Vec<u8>, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    }

    fns! { pub async fn negotiate_socks5( io: &Io<Base>, d: &SocksProxyDescriptor, host: &str, port: u16, ) -> io::Result<()> { let has_auth = d.username.is_some() || d.password.is_some(); write_all(io, if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?; let mut buf = BytesMut::new(); read_exact(io, &mut buf, 2).await?; let method = buf[1]; buf.clear(); if method == 0x02 { let (u, p) = ( d.username.as_deref().unwrap_or(""), d.password.as_deref().unwrap_or(""), ); if u.len() > 255 || p.len() > 255 { return Err(io_err(ErrorKind::InvalidInput, "SOCKS5 credentials > 255B")); } let mut auth = vec![0x01, u.len() as u8]; auth.extend_from_slice(u.as_bytes()); auth.push(p.len() as u8); auth.extend_from_slice(p.as_bytes()); write_all(io, &auth).await?; read_exact(io, &mut buf, 2).await?; if buf[1] != 0x00 { return Err(io_err(ErrorKind::PermissionDenied, "SOCKS5 auth failed")); } buf.clear(); } else if method != 0x00 { return Err(io_err( ErrorKind::PermissionDenied, "SOCKS5 no acceptable auth", )); } let mut req = vec![0x05, 0x01, 0x00]; if let Ok(ip) = host.parse::<IpAddr>() { push_s5_ip(&mut req, ip); } else if d.dns == SocksDnsMode::Remote { if host.len() > 255 { return Err(io_err(ErrorKind::InvalidInput, "SOCKS5 hostname > 255B")); } req.extend_from_slice(&[0x03, host.len() as u8]); req.extend_from_slice(host.as_bytes()); } else { let ip = resolve_addrs(host, port) .await? .first() .map(SocketAddr::ip) .ok_or_else(|| io_err(ErrorKind::NotFound, format!("no IP for {host}")))?; push_s5_ip(&mut req, ip); } req.extend_from_slice(&port.to_be_bytes()); write_all(io, &req).await?; read_exact(io, &mut buf, 4).await?; if buf[1] != 0x00 { return Err(io_err( ErrorKind::ConnectionRefused, format!("SOCKS5 connect rejected: 0x{:02x}", buf[1]), )); } let need = match buf[3] { 0x01 => 10, 0x04 => 22, 0x03 => { read_exact(io, &mut buf, 5).await?; 7 + buf[4] as usize } _ => return Err(io_err(ErrorKind::InvalidData, "invalid SOCKS5 ATYP")), }; read_exact(io, &mut buf, need).await } }

    #[derive(Debug, Clone)]
    pub enum ProxyConnectorKind {
        HttpConnect(ParsedHttpProxy),
        Socks(SocksProxyDescriptor),
    }

    thread_local! {
        pub(crate) static CONNECT_TIMEOUT_OVERRIDE: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
    }
    #[derive(Debug, Clone)]
    pub struct ProxyConnector {
        kind: ProxyConnectorKind,
        handshake_timeout: Duration,
        pinned_target: Option<SocketAddr>,
    }
    impl ProxyConnector {
        fns! {
            pub fn http_connect(url: &str) -> Result<Self, io::Error> { Ok(Self { kind: ProxyConnectorKind::HttpConnect(parse_http_proxy_url(url)?), handshake_timeout: Duration::from_millis(DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS), pinned_target: None }) }
            pub fn socks(d: SocksProxyDescriptor) -> Self { Self { handshake_timeout: Duration::from_millis(d.timeout.unwrap_or(DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS)), kind: ProxyConnectorKind::Socks(d), pinned_target: None } }
            pub fn with_timeout(mut self, t: Option<Duration>) -> Self { if let Some(t) = t { self.handshake_timeout = t; } self }
            pub fn with_pinned_target(mut self, target: Option<SocketAddr>) -> Self { self.pinned_target = target; self }
        }
        fns! { pub async fn connect_tcp( &self, host: &str, port: u16, cfg: SharedCfg, ) -> io::Result<Io<Base>> { let dur = CONNECT_TIMEOUT_OVERRIDE .with(|c| c.get()) .unwrap_or(self.handshake_timeout); let (dial_host_owned, dial_port) = match self.pinned_target { Some(sa) => (sa.ip().to_string(), sa.port()), None => (host.to_owned(), port), }; let dial_host = dial_host_owned.as_str(); timeout(dur, async { match &self.kind { ProxyConnectorKind::HttpConnect(px) => { validate_connect_inputs(dial_host, px.authorization.as_deref())?; let io = connect_tcp(&px.host, px.port, cfg).await?; negotiate_http_connect(&io, dial_host, dial_port, px.authorization.as_deref()) .await?; Ok(io) } ProxyConnectorKind::Socks(d) => { let io = connect_tcp(&d.host, d.port, cfg).await?; match d.version { SocksVersion::V4 => negotiate_socks4(&io, d, dial_host, dial_port).await?, SocksVersion::V5 => negotiate_socks5(&io, d, dial_host, dial_port).await?, } Ok(io) } } }) .await .map_err(|_| io_err(ErrorKind::TimedOut, "proxy handshake timed out"))? } }
    }
    impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnector {
        type Res = Io<Base>;
        type Error = NtexError<ConnectError>;
        async fn call(
            &self,
            req: Connect<ntex::url::Url>,
            ctx: Ctx<'_, Self, SharedCfg>,
        ) -> Result<Self::Res, Self::Error> {
            self.connect_tcp(req.host(), req.port(), ctx.st().clone())
                .await
                .map_err(|e| NtexError::from(ConnectError::Io(e)))
        }
    }
    fns! {
        pub async fn open_socks_stream(d: &SocksProxyDescriptor, host: &str, port: u16, t: Duration) -> io::Result<Io<Base>> { if d.version == SocksVersion::V4 && (d.username.as_deref().is_some_and(|u| u.as_bytes().contains(&0)) || host.as_bytes().contains(&0)) { return Err(io_err(ErrorKind::InvalidInput, "SOCKS4 NUL byte")); } ProxyConnector::socks(d.clone()).with_timeout(Some(t)).connect_tcp(host, port, SharedCfg::default()).await }
        pub async fn open_http_connect_stream(proxy_url: &str, host: &str, port: u16, t: Duration) -> io::Result<Io<Base>> { ProxyConnector::http_connect(proxy_url)?.with_timeout(Some(t)).connect_tcp(host, port, SharedCfg::default()).await }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native_connector::{
    CONNECT_TIMEOUT_OVERRIDE, connect_tcp, resolve_addrs, write_all,
};
#[cfg(not(target_arch = "wasm32"))]
pub use native_connector::{
    ParsedHttpProxy, ProxyConnector, ProxyConnectorKind, negotiate_http_connect, negotiate_socks4,
    negotiate_socks5, open_http_connect_stream, open_socks_stream, parse_http_proxy_url,
};
