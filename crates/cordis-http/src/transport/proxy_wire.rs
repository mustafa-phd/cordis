use super::h1_wire::{
  CursorBuf, FramingError, H1FramingError, H1FramingHooks, H1Phase, HeadParseError, HeadStep, ReadBufs, WriteBufs, drive_h1_framing, has_bare_lf, move_read_bytes, parse_h1_request_head,
  parse_h1_response_head,
};
use super::native::{TcpSocketOptions, connect_tcp_addrs, filter_addrs_for_local_address};
use crate::{error::HttpErrorCode, headers::is_valid_http_field_value, proxy::ProxyScheme, proxy::ResolvedProxy, security::SSRF_BLOCKED_PREFIX, security::is_blocked_ip};
use ntex::{Error as NtexError, SharedCfg, codec::Decoder, connect::Connect, connect::ConnectError, http::StatusCode, util::BytePages, util::BytesMut as NtexBytesMut};
use ntex::{io::Base, io::FilterBuf, io::FilterLayer, io::Io, io::Layer, io::Sealed, service::Ctx, service::Service};
use std::{borrow::Cow, cell::RefCell, collections::VecDeque, convert::Infallible, fmt, io, net::IpAddr, net::SocketAddr, sync::Arc};
#[cfg(feature = "tls")]
pub(super) type TlsArg = Arc<rustls::ClientConfig>;
#[cfg(not(feature = "tls"))]
pub(super) type TlsArg = ();
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_RESP_HEAD_BYTES: usize = 64 * 1024;
const MAX_RESP_HEADERS: usize = 1024;
#[derive(Debug)]
pub(super) struct WireTypedError {
  pub(super) code: HttpErrorCode,
  pub(super) msg: Cow<'static, str>,
}
impl fmt::Display for WireTypedError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.msg)
  }
}
impl std::error::Error for WireTypedError {}
fn wire_io_err(kind: io::ErrorKind, code: HttpErrorCode, msg: impl Into<Cow<'static, str>>) -> io::Error {
  io::Error::new(kind, WireTypedError { code, msg: msg.into() })
}
pub(super) fn typed_conn_err(kind: io::ErrorKind, code: HttpErrorCode, msg: impl Into<Cow<'static, str>>) -> NtexError<ConnectError> {
  ConnectError::Io(wire_io_err(kind, code, msg)).into()
}
pub(super) fn conn_err(kind: io::ErrorKind, msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NtexError<ConnectError> {
  ConnectError::Io(io::Error::new(kind, msg)).into()
}
fn inv(m: &'static str) -> io::Error {
  wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, m)
}
async fn write_flush(io: &Io<Sealed>, bytes: &[u8]) -> Result<(), NtexError<ConnectError>> {
  io.encode_slice(bytes).map_err(|e| NtexError::from(ConnectError::Io(e)))?;
  io.flush(true).await.map_err(|e| NtexError::from(ConnectError::Io(e)))
}
async fn write_flush_zeroizing<T: zeroize::Zeroize + AsRef<[u8]>>(io: &Io<Sealed>, buf: zeroize::Zeroizing<T>) -> Result<(), NtexError<ConnectError>> {
  let res = io.encode_slice(buf.as_ref());
  drop(buf);
  res.map_err(|e| NtexError::from(ConnectError::Io(e)))?;
  io.flush(true).await.map_err(|e| NtexError::from(ConnectError::Io(e)))
}
async fn recv_or_eof<D: Decoder<Error = io::Error>>(io: &Io<Sealed>, codec: &D, eof_msg: &'static str) -> Result<D::Item, NtexError<ConnectError>> {
  io.recv(codec).await.map_err(|e| NtexError::from(ConnectError::Io(e.into_inner())))?.ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, eof_msg))
}
fn fmt_host(host: &str) -> String {
  if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
}
fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, allow_loopback: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> {
  let mut addrs = req.addrs();
  if let Some(first) = addrs.next() {
    if bp {
      for addr in std::iter::once(first).chain(addrs) {
        ensure!(
          !is_blocked_ip(addr.ip(), allow_loopback),
          typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address"))
        );
      }
    }
    return Ok((first.ip().to_string(), first.port()));
  }
  ensure!(!bp, typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}")));
  Ok((req.host().to_owned(), req.port()))
}
fn framing_err_to_io(err: FramingError) -> io::Error {
  match err {
    FramingError::ForbiddenContentLength => inv("forbidden Content-Length in 2xx proxy CONNECT response"),
    FramingError::InvalidContentLength => inv("invalid Content-Length"),
    FramingError::ConflictingContentLength => inv("conflicting Content-Length"),
    FramingError::ForbiddenTransferEncoding => inv("forbidden Transfer-Encoding in 2xx proxy CONNECT response"),
    FramingError::InvalidTransferEncoding => inv("invalid Transfer-Encoding"),
    FramingError::UnsupportedTransferEncoding => inv("unsupported Transfer-Encoding"),
    FramingError::ConflictingTransferEncoding => inv("conflicting Transfer-Encoding"),
  }
}
struct ProxyWriteHooks<'a> {
  origin: &'a str,
  pending_req_is_head: &'a mut VecDeque<bool>,
  track_head: bool,
}
impl H1FramingHooks<(), WriteBufs<'_>, io::Error> for ProxyWriteHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_HEAD_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = true;

  fn on_head(&mut self, buf: &[u8], dst: &mut BytePages, _can_defer: bool) -> io::Result<HeadStep<()>> {
    let parsed = match parse_h1_request_head(buf, MAX_HEAD_BYTES) {
      Ok(ntex_httparse::Status::Complete(p)) if p.head_len <= MAX_HEAD_BYTES => p,
      Ok(ntex_httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => return Ok(HeadStep::NeedMore),
      Err(HeadParseError::Framing(fe)) => return Err(framing_err_to_io(fe)),
      _ => return Err(inv("invalid proxy request head")),
    };
    if self.track_head {
      self.pending_req_is_head.push_back(parsed.is_head);
    }
    let head = &buf[..parsed.head_len];
    if let Some(sp) = memchr::memchr(b' ', head).filter(|&sp| head.get(sp + 1) == Some(&b'/')) {
      dst.put_slices(&[&head[..=sp], self.origin.as_bytes(), &head[sp + 1..]]);
    } else {
      dst.extend_from_slice(head);
    }
    let next = match (parsed.framing.chunked, parsed.framing.content_length.filter(|&n| n > 0)) {
      (true, _) => H1Phase::ChunkSize(()),
      (false, Some(rem)) => H1Phase::Body { rem, chunked: None },
      (false, None) => H1Phase::Head,
    };
    Ok(HeadStep::Advance { consumed: parsed.head_len, next })
  }

  fn on_framing_error(&mut self, err: H1FramingError, _tr: Option<()>, _dst: &mut BytePages) -> io::Result<bool> {
    Err(match err {
      H1FramingError::InvalidChunkSize => inv("invalid HTTP chunk size"),
      H1FramingError::InvalidChunkCrLf => inv("invalid HTTP chunk terminator"),
      H1FramingError::TrailerSectionTooLarge => wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy trailer line too large"),
      H1FramingError::InvalidTrailerLine => inv("invalid trailer line ending"),
    })
  }
}
struct ProxyReadHooks<'a> {
  pending_req_is_head: &'a mut VecDeque<bool>,
  upgraded: bool,
}
impl H1FramingHooks<(), ReadBufs<'_>, Infallible> for ProxyReadHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_RESP_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_RESP_HEAD_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = true;

  fn on_head(&mut self, buf: &[u8], _dst: &mut NtexBytesMut, _can_defer: bool) -> Result<HeadStep<()>, Infallible> {
    let scan = &buf[..buf.len().min(MAX_RESP_HEAD_BYTES)];
    Ok(match parse_h1_response_head(scan, MAX_RESP_HEADERS, false, true, None, false) {
      Ok(ntex_httparse::Status::Complete(p)) if p.head_len <= MAX_RESP_HEAD_BYTES => {
        if (100..=199).contains(&p.code) {
          if p.code == 101 {
            self.upgraded = true;
            HeadStep::Passthrough
          } else {
            HeadStep::Forward { consumed: p.head_len, next: H1Phase::Head }
          }
        } else {
          let no_body = self.pending_req_is_head.pop_front().unwrap_or(false) || p.code == 204 || p.code == 304;
          if p.is_http11 && p.framing.chunked && !no_body {
            HeadStep::Forward { consumed: p.head_len, next: H1Phase::ChunkSize(()) }
          } else if no_body || p.framing.content_length == Some(0) {
            HeadStep::Forward { consumed: p.head_len, next: H1Phase::Head }
          } else if let Some(rem) = p.framing.content_length {
            HeadStep::Forward { consumed: p.head_len, next: H1Phase::Body { rem, chunked: None } }
          } else {
            HeadStep::Passthrough
          }
        }
      }
      Ok(ntex_httparse::Status::Partial) if buf.len() <= MAX_RESP_HEAD_BYTES => HeadStep::NeedMore,
      _ => HeadStep::Passthrough,
    })
  }

  fn on_framing_error(&mut self, _err: H1FramingError, _tr: Option<()>, _dst: &mut NtexBytesMut) -> Result<bool, Infallible> {
    Ok(true)
  }
}
#[derive(Debug)]
struct ProxyOriginState {
  write_phase: H1Phase,
  write_cursor: CursorBuf,
  write_passthrough: bool,
  read_phase: H1Phase,
  read_cursor: CursorBuf,
  read_passthrough: bool,
  pending_req_is_head: VecDeque<bool>,
}
impl ProxyOriginState {
  fn new() -> Self {
    Self {
      write_phase: H1Phase::Head,
      write_cursor: CursorBuf::new(),
      write_passthrough: false,
      read_phase: H1Phase::Head,
      read_cursor: CursorBuf::new(),
      read_passthrough: false,
      pending_req_is_head: VecDeque::new(),
    }
  }
}
#[derive(Debug)]
pub(super) struct ProxyOriginPrefix {
  origin: String,
  state: RefCell<ProxyOriginState>,
}
impl FilterLayer for ProxyOriginPrefix {
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src_opt, dst| {
      let st = &mut *self.state.borrow_mut();
      if st.read_passthrough {
        if !st.read_cursor.is_empty() {
          dst.extend_from_slice(st.read_cursor.as_slice());
          st.read_cursor.clear();
        }
        if let Some(src) = src_opt.take().filter(|b| !b.is_empty()) {
          move_read_bytes(src, dst);
        }
        return;
      }
      let Some(mut src) = src_opt.take().filter(|b| !b.is_empty()) else {
        return;
      };
      let mut hooks = ProxyReadHooks { pending_req_is_head: &mut st.pending_req_is_head, upgraded: false };
      let Ok(switched) = drive_h1_framing(&mut st.read_phase, &mut st.read_cursor, &mut ReadBufs(&mut src, dst), &mut hooks);
      let upgraded = hooks.upgraded;
      if switched {
        st.read_passthrough = true;
        st.pending_req_is_head.clear();
        if upgraded {
          st.write_passthrough = true;
        }
      }
    });
    Ok(())
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut res = Ok(());
    buf.with_write_buffers(|src, dst| {
      let st = &mut *self.state.borrow_mut();
      if st.write_passthrough {
        if !st.write_cursor.is_empty() {
          dst.extend_from_slice(st.write_cursor.as_slice());
          st.write_cursor.clear();
        }
        if !src.is_empty() {
          src.move_to(dst);
        }
        return;
      }
      let mut hooks = ProxyWriteHooks { origin: &self.origin, pending_req_is_head: &mut st.pending_req_is_head, track_head: !st.read_passthrough };
      res = drive_h1_framing(&mut st.write_phase, &mut st.write_cursor, &mut WriteBufs(src, dst), &mut hooks).map(|_| ());
    });
    res
  }
}
struct ConnectCodec;
impl Decoder for ConnectCodec {
  type Item = (u16, String);
  type Error = io::Error;
  fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
    let scan = &src[..src.len().min(MAX_HEAD_BYTES)];
    let head_end = memchr::memchr_iter(b'\n', scan).find_map(|i| (i >= 3 && &scan[i - 3..=i] == b"\r\n\r\n").then_some(i - 3));
    ensure!(!has_bare_lf(head_end.map_or(scan, |end| &scan[..end])), inv("bare LF in proxy CONNECT response"));
    let Some(end) = head_end else {
      return if src.len() > MAX_HEAD_BYTES { Err(wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy CONNECT response header too large")) } else { Ok(None) };
    };
    let head_bytes = &scan[..end + 4];
    let parsed = match parse_h1_response_head(head_bytes, MAX_HEAD_BYTES, true, false, None, false) {
      Ok(ntex_httparse::Status::Complete(resp)) => resp,
      Err(HeadParseError::Framing(fe)) => return Err(framing_err_to_io(fe)),
      _ => return Err(inv("malformed proxy CONNECT response")),
    };
    let code = StatusCode::from_u16(parsed.code).map_err(|_| inv("invalid HTTP status code in proxy CONNECT response"))?;
    let reason = std::str::from_utf8(parsed.reason).ok().filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
    let head_len = parsed.head_len;
    let _ = src.split_to(head_len);
    Ok(Some((code.as_u16(), reason)))
  }
}
#[derive(Clone)]
pub(super) struct ProxyBase {
  #[cfg(feature = "tls")]
  host: String,
  proxy_addrs: Option<Arc<[SocketAddr]>>,
  bp: bool,
  allow_loopback: bool,
  #[cfg(feature = "tls")]
  proxy_tls: Option<TlsArg>,
  tcp_opts: TcpSocketOptions,
}
impl ProxyBase {
  pub(super) fn new(host: String, proxy_addrs: Option<Arc<[SocketAddr]>>, bp: bool, allow_loopback: bool, proxy_https: bool, tls: &TlsArg, tcp_opts: TcpSocketOptions) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = (host, proxy_https, tls);
    #[cfg(feature = "tls")]
    let proxy_tls = proxy_https.then(|| {
      if tls.alpn_protocols.len() == 1 && tls.alpn_protocols[0].as_slice() == b"http/1.1" {
        Arc::clone(tls)
      } else {
        let mut c = (**tls).clone();
        (c.alpn_protocols = vec![b"http/1.1".to_vec()], Arc::new(c)).1
      }
    });
    #[cfg(feature = "tls")]
    return Self { host, proxy_addrs, bp, allow_loopback, proxy_tls, tcp_opts };
    #[cfg(not(feature = "tls"))]
    Self { proxy_addrs, bp, allow_loopback, tcp_opts }
  }
  async fn connect_tcp(&self, cfg: SharedCfg) -> Result<Io<Base>, NtexError<ConnectError>> {
    let mut addrs = match &self.proxy_addrs {
      Some(addrs) if !addrs.is_empty() => addrs.to_vec(),
      _ => return Err(NtexError::from(ConnectError::NoRecords)),
    };
    filter_addrs_for_local_address(&mut addrs, self.tcp_opts.local_address).map_err(|msg| conn_err(io::ErrorKind::InvalidInput, msg))?;
    connect_tcp_addrs(addrs, cfg, self.tcp_opts).await
  }
  async fn wrap_io(&self, io: Io<Base>) -> Result<Io<Sealed>, NtexError<ConnectError>> {
    #[cfg(feature = "tls")]
    if let Some(tls_cfg) = &self.proxy_tls {
      let domain = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|_| conn_err(io::ErrorKind::InvalidInput, "invalid HTTPS proxy host"))?;
      return Ok(ntex::tls::rustls::TlsClientFilter::create(io, Arc::clone(tls_cfg), domain).await.map_err(|e| NtexError::from(ConnectError::Io(e)))?.seal());
    }
    Ok(io.seal())
  }
}
#[derive(Clone)]
pub(super) struct HttpProxyConnector(pub(super) ProxyBase);
impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
  type Res = Io<Layer<ProxyOriginPrefix, Sealed>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let (h, p) = proxy_target(&req, self.0.bp, self.0.allow_loopback, "missing pinned address for proxied request")?;
    let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
    Ok(self.0.wrap_io(self.0.connect_tcp(ctx.st().clone()).await?).await?.add_filter(ProxyOriginPrefix { origin, state: RefCell::new(ProxyOriginState::new()) }))
  }
}
#[derive(Clone)]
pub(super) struct ProxyConnectConnector {
  pub(super) base: ProxyBase,
  pub(super) proxy: ResolvedProxy,
}
impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    use std::fmt::Write as _;
    let (h, p) = proxy_target(&req, self.base.bp, self.base.allow_loopback, "missing pinned address for proxied CONNECT")?;
    let authority = format!("{}:{p}", fmt_host(&h));
    let io = self.base.wrap_io(self.base.connect_tcp(ctx.st().clone()).await?).await?;
    let has_custom_auth = self.proxy.has_custom_proxy_auth();
    let headers = self.proxy.headers();
    let auth = self.proxy.authorization();
    let headers_cap: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    let mut wire = zeroize::Zeroizing::new(String::with_capacity(64 + authority.len() * 2 + if has_custom_auth { 0 } else { auth.map_or(0, |a| a.len() + 24) } + headers_cap));
    let _ = write!(&mut *wire, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !has_custom_auth && let Some(a) = auth {
      let _ = write!(&mut *wire, "Proxy-Authorization: {a}\r\n");
    }
    for (k, v) in headers {
      let _ = write!(&mut *wire, "{k}: {}\r\n", v.as_str());
    }
    wire.push_str("\r\n");
    write_flush_zeroizing(&io, wire).await?;
    let (status, reason) = recv_or_eof(&io, &ConnectCodec, "unexpected EOF reading proxy CONNECT response").await?;
    ensure!(status == 200, conn_err(io::ErrorKind::Other, format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.proxy.sanitized_url())));
    Ok(io)
  }
}

struct FixedBytesCodec<const N: usize>;
impl<const N: usize> Decoder for FixedBytesCodec<N> {
  type Item = [u8; N];
  type Error = io::Error;
  fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
    if src.len() < N {
      return Ok(None);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&src.split_to(N));
    Ok(Some(out))
  }
}

struct Socks5ReplyCodec;
impl Decoder for Socks5ReplyCodec {
  type Item = (u8, u8);
  type Error = io::Error;
  fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
    if src.len() < 4 {
      return Ok(None);
    }
    let total = match src[3] {
      0x01 => 4 + 4 + 2,
      0x04 => 4 + 16 + 2,
      0x03 => {
        if src.len() < 5 {
          return Ok(None);
        }
        5 + usize::from(src[4]) + 2
      }
      _ => return Err(inv("invalid SOCKS5 reply address type")),
    };
    if src.len() < total {
      return Ok(None);
    }
    let frame = src.split_to(total);
    Ok(Some((frame[0], frame[1])))
  }
}

fn socks5_reply_reason(rep: u8) -> &'static str {
  match rep {
    0x01 => "general SOCKS server failure",
    0x02 => "connection not allowed by ruleset",
    0x03 => "network unreachable",
    0x04 => "host unreachable",
    0x05 => "connection refused",
    0x06 => "TTL expired",
    0x07 => "command not supported",
    0x08 => "address type not supported",
    _ => "unknown SOCKS5 error",
  }
}

fn socks4_reply_reason(cd: u8) -> &'static str {
  match cd {
    0x5B => "request rejected or failed",
    0x5C => "request failed because client is not running identd",
    0x5D => "request failed because client identd could not confirm user ID",
    _ => "unknown SOCKS4 error",
  }
}

enum SocksTarget {
  Ip(IpAddr, u16),
  Domain(String, u16),
}

#[derive(Clone)]
pub(super) struct SocksProxyConnector {
  pub(super) base: ProxyBase,
  pub(super) proxy: ResolvedProxy,
}

impl SocksProxyConnector {
  fn resolve_target(&self, req: &Connect<ntex::url::Url>) -> Result<SocksTarget, NtexError<ConnectError>> {
    let scheme = self.proxy.scheme();
    let is_socks4 = matches!(scheme, ProxyScheme::Socks4 | ProxyScheme::Socks4a);
    let mut addrs_iter = req.addrs().peekable();
    if addrs_iter.peek().is_some() {
      let mut chosen = None;
      for addr in addrs_iter {
        if self.base.bp && is_blocked_ip(addr.ip(), self.base.allow_loopback) {
          return Err(typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address")));
        }
        if chosen.is_none() && (!is_socks4 || addr.is_ipv4()) {
          chosen = Some(addr);
        }
      }
      let addr = chosen.ok_or_else(|| typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS4 does not support IPv6 targets; use socks5"))?;
      return Ok(SocksTarget::Ip(addr.ip(), addr.port()));
    }
    let (raw_host, port) = (req.host(), req.port());
    let trimmed = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_host);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
      if self.base.bp && is_blocked_ip(ip, self.base.allow_loopback) {
        return Err(typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address")));
      }
      ensure!(!(is_socks4 && ip.is_ipv6()), typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS4 does not support IPv6 targets; use socks5"));
      return Ok(SocksTarget::Ip(ip, port));
    }
    if scheme.is_remote_dns() {
      ensure!(!self.base.bp, typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for proxied SOCKS request")));
      ensure!(trimmed.len() <= 255, typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS target domain exceeds 255 bytes"));
      ensure!(!trimmed.as_bytes().contains(&0), typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS target domain contains NUL byte"));
      return Ok(SocksTarget::Domain(trimmed.to_owned(), port));
    }
    Err(NtexError::from(ConnectError::NoRecords))
  }

  async fn handshake_socks5(&self, io: &Io<Sealed>, target: SocksTarget) -> Result<(), NtexError<ConnectError>> {
    let auth = self.proxy.socks_auth();
    if let Some((u, p)) = auth {
      ensure!(u.len() <= 255 && p.len() <= 255, typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS5 username or password exceeds 255 bytes"));
    }
    write_flush(io, if auth.is_some() { &[0x05, 0x02, 0x00, 0x02] } else { &[0x05, 0x01, 0x00] }).await?;
    let [ver, method] = recv_or_eof(io, &FixedBytesCodec::<2>, "unexpected EOF reading SOCKS5 method selection").await?;
    ensure!(ver == 0x05, typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, "invalid SOCKS5 version in method selection"));
    match method {
      0x00 => {}
      0x02 => {
        let Some((u, p)) = auth else {
          return Err(conn_err(io::ErrorKind::PermissionDenied, format!("SOCKS5 proxy {} requires username/password authentication", self.proxy.sanitized_url())));
        };
        let mut auth_buf = zeroize::Zeroizing::new(Vec::with_capacity(3 + u.len() + p.len()));
        auth_buf.extend_from_slice(&[0x01, u.len() as u8]);
        auth_buf.extend_from_slice(u.as_bytes());
        auth_buf.push(p.len() as u8);
        auth_buf.extend_from_slice(p.as_bytes());
        write_flush_zeroizing(io, auth_buf).await?;
        let [aver, status] = recv_or_eof(io, &FixedBytesCodec::<2>, "unexpected EOF reading SOCKS5 auth response").await?;
        ensure!(aver == 0x01, typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, "invalid SOCKS5 auth subnegotiation version"));
        ensure!(status == 0x00, conn_err(io::ErrorKind::PermissionDenied, format!("SOCKS5 authentication failed at {} (status 0x{status:02x})", self.proxy.sanitized_url())));
      }
      0xFF => return Err(conn_err(io::ErrorKind::PermissionDenied, format!("SOCKS5 proxy {} rejected all offered authentication methods", self.proxy.sanitized_url()))),
      other => return Err(typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, format!("unsupported SOCKS5 auth method 0x{other:02x}"))),
    }
    let mut req_buf = Vec::with_capacity(32);
    req_buf.extend_from_slice(&[0x05, 0x01, 0x00]);
    let port = match target {
      SocksTarget::Ip(IpAddr::V4(v4), p) => {
        req_buf.push(0x01);
        req_buf.extend_from_slice(&v4.octets());
        p
      }
      SocksTarget::Ip(IpAddr::V6(v6), p) => {
        req_buf.push(0x04);
        req_buf.extend_from_slice(&v6.octets());
        p
      }
      SocksTarget::Domain(d, p) => {
        req_buf.push(0x03);
        req_buf.push(d.len() as u8);
        req_buf.extend_from_slice(d.as_bytes());
        p
      }
    };
    req_buf.extend_from_slice(&port.to_be_bytes());
    write_flush(io, &req_buf).await?;
    let (rver, rep) = recv_or_eof(io, &Socks5ReplyCodec, "unexpected EOF reading SOCKS5 CONNECT reply").await?;
    ensure!(rver == 0x05, typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, "invalid SOCKS5 reply version"));
    ensure!(rep == 0x00, conn_err(io::ErrorKind::Other, format!("SOCKS5 CONNECT via {} failed: {} (0x{rep:02x})", self.proxy.sanitized_url(), socks5_reply_reason(rep))));
    Ok(())
  }

  async fn handshake_socks4(&self, io: &Io<Sealed>, target: SocksTarget) -> Result<(), NtexError<ConnectError>> {
    let userid = self.proxy.socks_auth().map_or("", |(u, _)| u);
    ensure!(userid.len() <= 255 && !userid.as_bytes().contains(&0), typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "invalid SOCKS4 user ID"));
    let (port, ip_bytes, domain) = match target {
      SocksTarget::Ip(IpAddr::V4(v4), p) => (p, v4.octets(), None),
      SocksTarget::Ip(IpAddr::V6(_), _) => return Err(typed_conn_err(io::ErrorKind::InvalidInput, HttpErrorCode::ConfigError, "SOCKS4 does not support IPv6 targets; use socks5")),
      SocksTarget::Domain(d, p) => (p, [0, 0, 0, 1], Some(d)),
    };
    let mut req_buf = zeroize::Zeroizing::new(Vec::with_capacity(9 + userid.len() + domain.as_ref().map_or(0, |d| d.len() + 1)));
    req_buf.extend_from_slice(&[0x04, 0x01]);
    req_buf.extend_from_slice(&port.to_be_bytes());
    req_buf.extend_from_slice(&ip_bytes);
    req_buf.extend_from_slice(userid.as_bytes());
    req_buf.push(0x00);
    if let Some(d) = domain {
      req_buf.extend_from_slice(d.as_bytes());
      req_buf.push(0x00);
    }
    write_flush_zeroizing(io, req_buf).await?;
    let reply = recv_or_eof(io, &FixedBytesCodec::<8>, "unexpected EOF reading SOCKS4 reply").await?;
    ensure!(reply[0] == 0x00, typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, "invalid SOCKS4 reply version"));
    ensure!(reply[1] == 0x5A, conn_err(io::ErrorKind::Other, format!("SOCKS4 CONNECT via {} failed: {} (0x{:02x})", self.proxy.sanitized_url(), socks4_reply_reason(reply[1]), reply[1])));
    Ok(())
  }
}

impl Service<SharedCfg, Connect<ntex::url::Url>> for SocksProxyConnector {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let target = self.resolve_target(&req)?;
    let io = self.base.connect_tcp(ctx.st().clone()).await?.seal();
    if matches!(self.proxy.scheme(), ProxyScheme::Socks5 | ProxyScheme::Socks5h) {
      self.handshake_socks5(&io, target).await?;
    } else {
      self.handshake_socks4(&io, target).await?;
    }
    Ok(io)
  }
}
