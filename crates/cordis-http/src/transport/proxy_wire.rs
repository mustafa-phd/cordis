use super::h1_wire::{CursorBuf, FramingError, H1FramingError, H1FramingHooks, H1Phase, HeadStep, WriteBufs, drive_h1_framing, move_read_bytes, parse_headers_grow, scan_h1_framing};
use super::native::{HAPPY_EYEBALLS_DELAY, TcpSocketOptions, connect_tcp_with_options, filter_addrs_for_local_address, happy_eyeballs_race, interleave_addrs};
use crate::{error::HttpErrorCode, headers::is_valid_http_field_value, security::SSRF_BLOCKED_PREFIX};
use ntex::{Error as NtexError, SharedCfg, codec::Decoder, connect::Connect, connect::ConnectError, http::StatusCode, util::BytesMut as NtexBytesMut};
use ntex::{io::Base, io::FilterBuf, io::FilterLayer, io::Io, io::Layer, io::Sealed, service::Ctx, service::Service};
use std::{borrow::Cow, cell::RefCell, fmt, io, net::IpAddr, net::SocketAddr, net::ToSocketAddrs, sync::Arc};
#[cfg(feature = "tls")]
pub(super) type TlsArg = Arc<rustls::ClientConfig>;
#[cfg(not(feature = "tls"))]
pub(super) type TlsArg = ();
const MAX_HEAD_BYTES: usize = 16 * 1024;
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
fn fmt_host(host: &str) -> String {
  if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
}
fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> {
  match (req.addrs().next(), bp) {
    (Some(a), _) => Ok((a.ip().to_string(), a.port())),
    (None, true) => Err(typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}"))),
    (None, false) => Ok((req.host().to_owned(), req.port())),
  }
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
fn check_no_bare_lf(bytes: &[u8], msg: &'static str) -> io::Result<()> {
  ensure!(!memchr::memchr_iter(b'\n', bytes).any(|i| i == 0 || bytes[i - 1] != b'\r'), inv(msg));
  Ok(())
}
struct ProxyWriteHooks<'a> {
  origin: &'a str,
}
impl H1FramingHooks<(), WriteBufs<'_>, io::Error> for ProxyWriteHooks<'_> {
  const MAX_HEAD_BYTES: usize = MAX_HEAD_BYTES;
  const MAX_TRAILER_BYTES: usize = MAX_HEAD_BYTES;
  const REQUIRE_TRAILER_CRLF: bool = true;

  fn on_head(&mut self, buf: &[u8], io: &mut WriteBufs<'_>) -> io::Result<HeadStep<()>> {
    let parsed = match parse_headers_grow(MAX_HEAD_BYTES, |hdrs| {
      let mut req = httparse::Request::new(hdrs);
      Ok(match req.parse(buf)? {
        httparse::Status::Partial => httparse::Status::Partial,
        httparse::Status::Complete(head_len) => httparse::Status::Complete((head_len, scan_h1_framing(req.headers, false, true, None))),
      })
    }) {
      Ok(httparse::Status::Complete((head_len, r))) if head_len <= MAX_HEAD_BYTES => r.map_err(framing_err_to_io).map(|f| Some((head_len, f)))?,
      Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => None,
      _ => return Err(inv("invalid proxy request head")),
    };
    let Some((head_len, framing)) = parsed else { return Ok(HeadStep::NeedMore) };
    let head = &buf[..head_len];
    if let Some(sp) = memchr::memchr(b' ', head).filter(|&sp| head.get(sp + 1) == Some(&b'/')) {
      io.1.put_slices(&[&head[..=sp], self.origin.as_bytes(), &head[sp + 1..]]);
    } else {
      io.1.extend_from_slice(head);
    }
    let next = match (framing.chunked, framing.content_length.filter(|&n| n > 0)) {
      (true, _) => H1Phase::ChunkSize(()),
      (false, Some(rem)) => H1Phase::Body { rem, chunked: None },
      (false, None) => H1Phase::Head,
    };
    Ok(HeadStep::Advance { consumed: head_len, next })
  }

  fn on_framing_error(&mut self, err: H1FramingError, _tr: Option<()>, _io: &mut WriteBufs<'_>) -> io::Result<bool> {
    Err(match err {
      H1FramingError::InvalidChunkSize => inv("invalid HTTP chunk size"),
      H1FramingError::InvalidChunkCrLf => inv("invalid HTTP chunk terminator"),
      H1FramingError::TrailerSectionTooLarge => wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy trailer line too large"),
      H1FramingError::InvalidTrailerLine => inv("invalid trailer line ending"),
    })
  }
}
#[derive(Debug)]
pub(super) struct ProxyOriginPrefix {
  origin: String,
  state: RefCell<(H1Phase, CursorBuf)>,
}
impl FilterLayer for ProxyOriginPrefix {
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src, dst| src.take().into_iter().for_each(|b| move_read_bytes(b, dst)));
    Ok(())
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut res = Ok(());
    buf.with_write_buffers(|src, dst| {
      let (phase, cursor) = &mut *self.state.borrow_mut();
      res = drive_h1_framing(phase, cursor, &mut WriteBufs(src, dst), &mut ProxyWriteHooks { origin: &self.origin }).map(|_| ());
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
    check_no_bare_lf(head_end.map_or(scan, |end| &scan[..end]), "bare LF in proxy CONNECT response")?;
    let Some(end) = head_end else {
      return if src.len() > MAX_HEAD_BYTES { Err(wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy CONNECT response header too large")) } else { Ok(None) };
    };
    let head_bytes = &scan[..end + 4];
    let (head_len, code, reason) = match parse_headers_grow(MAX_HEAD_BYTES, |hdrs| {
      let mut resp = httparse::Response::new(hdrs);
      Ok(match resp.parse(head_bytes)? {
        httparse::Status::Partial => httparse::Status::Partial,
        httparse::Status::Complete(n) => httparse::Status::Complete((|| -> io::Result<_> {
          let code = resp.code.and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
          let reason = resp.reason.filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
          scan_h1_framing(resp.headers, code.is_success(), false, None).map_err(framing_err_to_io)?;
          Ok((n, code.as_u16(), reason))
        })()),
      })
    }) {
      Ok(httparse::Status::Complete(res)) => res?,
      _ => return Err(inv("malformed proxy CONNECT response")),
    };
    let _ = src.split_to(head_len);
    Ok(Some((code, reason)))
  }
}
#[derive(Clone)]
pub(super) struct ProxyBase {
  host: String,
  port: u16,
  proxy_addrs: Option<Arc<[SocketAddr]>>,
  bp: bool,
  #[cfg(feature = "tls")]
  proxy_tls: Option<TlsArg>,
  tcp_opts: TcpSocketOptions,
}
impl ProxyBase {
  pub(super) fn new(host: String, port: u16, proxy_addrs: Option<Arc<[SocketAddr]>>, bp: bool, proxy_https: bool, tls: &TlsArg, tcp_opts: TcpSocketOptions) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = (proxy_https, tls);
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
    return Self { host, port, proxy_addrs, bp, proxy_tls, tcp_opts };
    #[cfg(not(feature = "tls"))]
    Self { host, port, proxy_addrs, bp, tcp_opts }
  }
  async fn connect_tcp(&self, cfg: SharedCfg) -> Result<Io<Base>, NtexError<ConnectError>> {
    let mut addrs = if let Some(addrs) = &self.proxy_addrs {
      ensure!(!addrs.is_empty(), NtexError::from(ConnectError::NoRecords));
      addrs.to_vec()
    } else {
      let trimmed = self.host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(&self.host);
      if let Ok(ip) = trimmed.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, self.port)]
      } else {
        let (host, port) = (trimmed.to_owned(), self.port);
        let resolved = ntex::rt::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(|it| it.collect::<Vec<_>>()))
          .await
          .map_err(|e| NtexError::from(ConnectError::Resolver(io::Error::other(e))))?
          .map_err(|e| NtexError::from(ConnectError::Resolver(e)))?;
        ensure!(!resolved.is_empty(), NtexError::from(ConnectError::NoRecords));
        resolved
      }
    };
    filter_addrs_for_local_address(&mut addrs, self.tcp_opts.local_address).map_err(|msg| conn_err(io::ErrorKind::InvalidInput, msg))?;
    if addrs.len() == 1 {
      return connect_tcp_with_options(addrs[0], cfg, self.tcp_opts).await.map_err(|e| NtexError::from(ConnectError::Io(e)));
    }
    let ordered = interleave_addrs(addrs);
    let tcp_opts = self.tcp_opts;
    happy_eyeballs_race(&ordered, HAPPY_EYEBALLS_DELAY, |a| connect_tcp_with_options(a, cfg.clone(), tcp_opts), || io::Error::other("no addresses"))
      .await
      .map(|(_, io)| io)
      .map_err(|e| NtexError::from(ConnectError::Io(e)))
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
    let (h, p) = proxy_target(&req, self.0.bp, "missing pinned address for proxied request")?;
    let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
    Ok(self.0.wrap_io(self.0.connect_tcp(ctx.st().clone()).await?).await?.add_filter(ProxyOriginPrefix { origin, state: RefCell::new((H1Phase::Head, CursorBuf::new())) }))
  }
}
#[derive(Clone)]
pub(super) struct ProxyConnectConnector {
  pub(super) base: ProxyBase,
  pub(super) auth: Option<zeroize::Zeroizing<String>>,
  pub(super) sanitized: String,
}
impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    use std::fmt::Write as _;
    let (h, p) = proxy_target(&req, self.base.bp, "missing pinned address for proxied CONNECT")?;
    let authority = format!("{}:{p}", fmt_host(&h));
    let io = self.base.wrap_io(self.base.connect_tcp(ctx.st().clone()).await?).await?;
    let mut wire = zeroize::Zeroizing::new(String::with_capacity(64 + authority.len() * 2 + self.auth.as_ref().map_or(0, |a| a.len() + 24)));
    let _ = write!(&mut *wire, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(a) = self.auth.as_deref() {
      let _ = write!(&mut *wire, "Proxy-Authorization: {a}\r\n");
    }
    wire.push_str("\r\n");
    let encode_res = io.encode_slice(wire.as_bytes());
    drop(wire);
    encode_res.map_err(|e| NtexError::from(ConnectError::Io(e)))?;
    io.flush(true).await.map_err(|e| NtexError::from(ConnectError::Io(e)))?;
    let (status, reason) = io
      .recv(&ConnectCodec)
      .await
      .map_err(|e| NtexError::from(ConnectError::Io(e.into_inner())))?
      .ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"))?;
    ensure!(status == 200, conn_err(io::ErrorKind::Other, format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized)));
    Ok(io)
  }
}
