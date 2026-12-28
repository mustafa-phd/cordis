use crate::{error::HttpErrorCode, headers::is_valid_http_field_value, security::SSRF_BLOCKED_PREFIX};
use ntex::{Error as NtexError, SharedCfg, codec::Decoder, connect::Connect, connect::ConnectError, connect::Connector as TcpConnector, http::StatusCode, util::BytesMut as NtexBytesMut};
use ntex::{io::Base, io::FilterBuf, io::FilterLayer, io::Io, io::Layer, io::Sealed, service::Ctx, service::Service};
use std::{borrow::Cow, cell::RefCell, fmt, io, net::SocketAddr};
#[cfg(feature = "tls")]
pub(super) type TlsArg = std::sync::Arc<rustls::ClientConfig>;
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
fn parse_content_length(value: &[u8]) -> Option<u64> {
  cordis_integrity::parse_ascii_u64(std::str::from_utf8(value).ok()?.trim().as_bytes())
}
fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> {
  match (req.addrs().next(), bp) {
    (Some(a), _) => Ok((a.ip().to_string(), a.port())),
    (None, true) => Err(typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}"))),
    (None, false) => Ok((req.host().to_owned(), req.port())),
  }
}
fn parse_headers_grow<'a, T>(mut run: impl for<'b> FnMut(&'b mut [httparse::Header<'a>]) -> Result<httparse::Status<T>, httparse::Error>) -> Result<httparse::Status<T>, httparse::Error> {
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let res = run(&mut stack);
  bail_if!(!matches!(res, Err(httparse::Error::TooManyHeaders)), res);
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    match run(&mut heap) {
      Err(httparse::Error::TooManyHeaders) if cap < MAX_HEAD_BYTES => cap = (cap * 2).min(MAX_HEAD_BYTES),
      res => return res,
    }
  }
}
#[derive(Debug)]
enum ProxyWritePhase {
  Head,
  Body { rem: u64, chunked: bool },
  ChunkSize,
  ChunkCrLf,
  ChunkTrailers,
}
#[derive(Debug)]
pub(super) struct ProxyOriginPrefix {
  origin: String,
  state: RefCell<(ProxyWritePhase, Vec<u8>)>,
}
impl FilterLayer for ProxyOriginPrefix {
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src, dst| src.take().filter(|b| !b.is_empty()).into_iter().for_each(|b| if dst.is_empty() { *dst = b } else { dst.extend_from_slice(&b) }));
    Ok(())
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut res = Ok(());
    buf.with_write_buffers(|src, dst| {
      res = (|| -> io::Result<()> {
        let mut guard = self.state.borrow_mut();
        let (phase, buf) = &mut *guard;
        while !src.is_empty() || !buf.is_empty() {
          if let ProxyWritePhase::Body { rem, chunked } = phase {
            let cap = usize::try_from(*rem).unwrap_or(usize::MAX);
            let take = if !buf.is_empty() {
              let take = cap.min(buf.len());
              (dst.extend_from_slice(&buf[..take]), buf.drain(..take), take).2
            } else {
              let take = cap.min(src.len());
              (if take == src.len() { src.move_to(dst) } else { src.split_into(take, dst) }, take).1
            };
            *rem -= take as u64;
            let (done, ch) = (*rem == 0, *chunked);
            done.then(|| *phase = if ch { ProxyWritePhase::ChunkCrLf } else { ProxyWritePhase::Head });
            continue;
          }
          (!src.is_empty()).then(|| src.split_to(src.len().min(MAX_HEAD_BYTES.saturating_sub(buf.len()) + 1)).iter().for_each(|s| buf.extend_from_slice(s)));
          match phase {
            ProxyWritePhase::Head => {
              let parsed = match parse_headers_grow(|hdrs| {
                let mut req = httparse::Request::new(hdrs);
                Ok(match req.parse(buf)? {
                  httparse::Status::Partial => httparse::Status::Partial,
                  httparse::Status::Complete(head_len) => httparse::Status::Complete((
                    head_len,
                    req.headers.iter().try_fold((None::<u64>, false), |(mut cl, mut chunked), h| {
                      if h.name.eq_ignore_ascii_case("content-length") {
                        let n = parse_content_length(h.value).ok_or_else(|| inv("invalid Content-Length"))?;
                        ensure!(cl.replace(n).is_none() && !chunked, inv("conflicting Content-Length"));
                      } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        let v = std::str::from_utf8(h.value).map_err(|_| inv("invalid Transfer-Encoding"))?.trim();
                        (ensure!(!chunked && v.eq_ignore_ascii_case("chunked"), inv("unsupported Transfer-Encoding")), ensure!(cl.is_none(), inv("conflicting Transfer-Encoding")), chunked = true);
                      }
                      Ok((cl, chunked))
                    }),
                  )),
                })
              }) {
                Ok(httparse::Status::Complete((head_len, r))) if head_len <= MAX_HEAD_BYTES => r.map(|(cl, ch)| Some((head_len, cl, ch)))?,
                Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => None,
                _ => return Err(inv("invalid proxy request head")),
              };
              let Some((head_len, cl, chunked)) = parsed else { break };
              let head = &buf[..head_len];
              if let Some(sp) = memchr::memchr(b' ', head).filter(|&sp| head.get(sp + 1) == Some(&b'/')) {
                dst.put_slices(&[&head[..=sp], self.origin.as_bytes(), &head[sp + 1..]]);
              } else {
                dst.extend_from_slice(head);
              }
              buf.drain(..head_len);
              *phase = match (chunked, cl.filter(|&n| n > 0)) {
                (true, _) => ProxyWritePhase::ChunkSize,
                (false, Some(rem)) => ProxyWritePhase::Body { rem, chunked: false },
                (false, None) => ProxyWritePhase::Head,
              };
            }
            ProxyWritePhase::ChunkSize => match httparse::parse_chunk_size(buf) {
              Ok(httparse::Status::Complete((n, sz))) => {
                (dst.extend_from_slice(&buf[..n]), buf.drain(..n), *phase = if sz == 0 { ProxyWritePhase::ChunkTrailers } else { ProxyWritePhase::Body { rem: sz, chunked: true } }).0
              }
              Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => break,
              _ => return Err(inv("invalid HTTP chunk size")),
            },
            ProxyWritePhase::ChunkCrLf => {
              if buf.len() < 2 {
                break;
              }
              ensure!(&buf[..2] == b"\r\n", inv("invalid HTTP chunk terminator"));
              dst.extend_from_slice(b"\r\n");
              buf.drain(..2);
              *phase = ProxyWritePhase::ChunkSize;
            }
            ProxyWritePhase::ChunkTrailers => {
              let Some(lf) = memchr::memchr(b'\n', buf) else {
                ensure!(buf.len() <= MAX_HEAD_BYTES, wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy trailer line too large"));
                break;
              };
              ensure!(lf > 0 && buf[lf - 1] == b'\r', inv("invalid trailer line ending"));
              dst.extend_from_slice(&buf[..=lf]);
              buf.drain(..=lf);
              (lf == 1).then(|| *phase = ProxyWritePhase::Head);
            }
            ProxyWritePhase::Body { .. } => {}
          }
        }
        Ok(())
      })();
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
    let prefix = head_end.map_or(scan, |end| &scan[..end]);
    ensure!(!memchr::memchr_iter(b'\n', prefix).any(|i| i == 0 || prefix[i - 1] != b'\r'), inv("bare LF in proxy CONNECT response"));
    let Some(end) = head_end else {
      return if src.len() > MAX_HEAD_BYTES { Err(wire_io_err(io::ErrorKind::InvalidData, HttpErrorCode::HeaderSectionTooLarge, "proxy CONNECT response header too large")) } else { Ok(None) };
    };
    let head_bytes = &scan[..end + 4];
    let (head_len, code, reason) = match parse_headers_grow(|hdrs| {
      let mut resp = httparse::Response::new(hdrs);
      Ok(match resp.parse(head_bytes)? {
        httparse::Status::Partial => httparse::Status::Partial,
        httparse::Status::Complete(n) => httparse::Status::Complete((|| {
          let code = resp.code.and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
          let reason = resp.reason.filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
          let (is_success, mut saw_cl) = (code.is_success(), false);
          for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("content-length") {
              ensure!(!is_success, inv("forbidden Content-Length in 2xx proxy CONNECT response"));
              (ensure!(!saw_cl && parse_content_length(h.value).is_some(), inv("invalid or duplicate Content-Length in proxy CONNECT response")), saw_cl = true);
            } else if is_success && h.name.eq_ignore_ascii_case("transfer-encoding") {
              return Err(inv("forbidden Transfer-Encoding in 2xx proxy CONNECT response"));
            }
          }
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
  proxy_addr: Option<SocketAddr>,
  bp: bool,
  #[cfg(feature = "tls")]
  proxy_tls: Option<TlsArg>,
  tcp: TcpConnector<String>,
}
impl ProxyBase {
  pub(super) fn new(host: String, port: u16, proxy_addr: Option<SocketAddr>, bp: bool, proxy_https: bool, tls: &TlsArg) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = (proxy_https, tls);
    #[cfg(feature = "tls")]
    let proxy_tls = proxy_https.then(|| {
      if tls.alpn_protocols.len() == 1 && tls.alpn_protocols[0].as_slice() == b"http/1.1" {
        std::sync::Arc::clone(tls)
      } else {
        let mut c = (**tls).clone();
        (c.alpn_protocols = vec![b"http/1.1".to_vec()], std::sync::Arc::new(c)).1
      }
    });
    #[cfg(feature = "tls")]
    return Self { host, port, proxy_addr, bp, proxy_tls, tcp: TcpConnector::new() };
    #[cfg(not(feature = "tls"))]
    Self { host, port, proxy_addr, bp, tcp: TcpConnector::new() }
  }
  fn connect_req(&self) -> Connect<String> {
    Connect::new(format!("{}:{}", fmt_host(&self.host), self.port)).set_addr(self.proxy_addr)
  }
  async fn wrap_io(&self, io: Io<Base>) -> Result<Io<Sealed>, NtexError<ConnectError>> {
    #[cfg(feature = "tls")]
    if let Some(tls_cfg) = &self.proxy_tls {
      let domain = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|_| conn_err(io::ErrorKind::InvalidInput, "invalid HTTPS proxy host"))?;
      return Ok(ntex::tls::rustls::TlsClientFilter::create(io, std::sync::Arc::clone(tls_cfg), domain).await.map_err(|e| NtexError::from(ConnectError::Io(e)))?.seal());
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
    Ok(self.0.wrap_io(ctx.call(&self.0.tcp, self.0.connect_req()).await?).await?.add_filter(ProxyOriginPrefix { origin, state: RefCell::new((ProxyWritePhase::Head, Vec::new())) }))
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
    let io = self.base.wrap_io(ctx.call(&self.base.tcp, self.base.connect_req()).await?).await?;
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
