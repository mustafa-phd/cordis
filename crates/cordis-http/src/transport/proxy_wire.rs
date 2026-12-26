use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;

use ntex::codec::Decoder;
use ntex::connect::{Connect, ConnectError, Connector as TcpConnector};
use ntex::http::StatusCode;
use ntex::io::{Base, FilterBuf, FilterLayer, Io, Layer, Sealed};
use ntex::service::{Ctx, Service};
use ntex::util::BytesMut as NtexBytesMut;
use ntex::{Error as NtexError, SharedCfg};

use crate::headers::is_valid_http_field_value;
use crate::security::SSRF_BLOCKED_PREFIX;

#[cfg(feature = "tls")]
pub(super) type TlsArg = std::sync::Arc<rustls::ClientConfig>;
#[cfg(not(feature = "tls"))]
pub(super) type TlsArg = ();

const MAX_HEAD_BYTES: usize = 16 * 1024;

crate::fwd_methods! {
  pub(super) fn io_err(e: io::Error) -> NtexError<ConnectError> { NtexError::from(ConnectError::Io(e)) }
  pub(super) fn conn_err(kind: io::ErrorKind, msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NtexError<ConnectError> { io_err(io::Error::new(kind, msg)) }
  fn fmt_host(host: &str) -> String { if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() } }
  fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> { if let Some(a) = req.addrs().next() { Ok((a.ip().to_string(), a.port())) } else if bp { Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}"))) } else { Ok((req.host().to_owned(), req.port())) } }
  fn has_bare_lf(buf: &[u8]) -> bool { memchr::memchr_iter(b'\n', buf).any(|i| i == 0 || buf[i - 1] != b'\r') }
}

fn parse_proxy_req_head(buf: &[u8]) -> io::Result<Option<(usize, Option<u64>, bool)>> {
  let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
  let extract = |head_len: usize, headers: &[httparse::Header<'_>]| -> io::Result<(usize, Option<u64>, bool)> {
    if head_len > MAX_HEAD_BYTES {
      return Err(inv("invalid proxy request head"));
    }
    let (mut cl, mut chunked) = (None::<u64>, false);
    for h in headers {
      if h.name.eq_ignore_ascii_case("content-length") {
        let n = std::str::from_utf8(h.value).ok().map(str::trim).and_then(|s| s.parse::<u64>().ok()).ok_or_else(|| inv("invalid Content-Length"))?;
        if cl.replace(n).is_some() || chunked {
          return Err(inv("conflicting Content-Length"));
        }
      } else if h.name.eq_ignore_ascii_case("transfer-encoding") && std::str::from_utf8(h.value).is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"))) {
        if cl.is_some() {
          return Err(inv("conflicting Transfer-Encoding"));
        }
        chunked = true;
      }
    }
    Ok((head_len, cl, chunked))
  };
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let mut req = httparse::Request::new(&mut stack);
  match req.parse(buf) {
    Ok(httparse::Status::Complete(head_len)) => return extract(head_len, req.headers).map(Some),
    Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => return Ok(None),
    Err(httparse::Error::TooManyHeaders) => {}
    _ => return Err(inv("invalid proxy request head")),
  }
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    let mut req = httparse::Request::new(&mut heap);
    match req.parse(buf) {
      Ok(httparse::Status::Complete(head_len)) => return extract(head_len, req.headers).map(Some),
      Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => return Ok(None),
      Err(httparse::Error::TooManyHeaders) if cap < MAX_HEAD_BYTES => cap = (cap * 2).min(MAX_HEAD_BYTES),
      _ => return Err(inv("invalid proxy request head")),
    }
  }
}

fn parse_connect_resp_head(head_bytes: &[u8]) -> io::Result<(usize, u16, String)> {
  let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
  let extract = |head_len: usize, resp: &httparse::Response<'_, '_>| -> io::Result<(usize, u16, String)> {
    let code = resp.code.and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
    let reason = resp.reason.filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
    let mut saw_cl = false;
    for h in resp.headers.iter() {
      if h.name.eq_ignore_ascii_case("content-length") {
        let val = std::str::from_utf8(h.value).ok().map(str::trim).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok());
        if saw_cl || val.is_none() {
          return Err(inv("invalid or duplicate Content-Length in proxy CONNECT response"));
        }
        saw_cl = true;
      }
    }
    Ok((head_len, code.as_u16(), reason))
  };
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let mut resp = httparse::Response::new(&mut stack);
  match resp.parse(head_bytes) {
    Ok(httparse::Status::Complete(n)) => return extract(n, &resp),
    Err(httparse::Error::TooManyHeaders) => {}
    Ok(httparse::Status::Partial) | Err(_) => return Err(inv("malformed proxy CONNECT response")),
  }
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    let mut resp = httparse::Response::new(&mut heap);
    match resp.parse(head_bytes) {
      Ok(httparse::Status::Complete(n)) => return extract(n, &resp),
      Err(httparse::Error::TooManyHeaders) if cap < MAX_HEAD_BYTES => cap = (cap * 2).min(MAX_HEAD_BYTES),
      Ok(httparse::Status::Partial) | Err(_) => return Err(inv("malformed proxy CONNECT response")),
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
impl ProxyOriginPrefix {
  fn new(origin: String) -> Self {
    Self { origin, state: RefCell::new((ProxyWritePhase::Head, Vec::new())) }
  }
  fn process_write_pages(&self, src: &mut ntex::util::BytePages, dst: &mut ntex::util::BytePages) -> io::Result<()> {
    let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
    let mut guard = self.state.borrow_mut();
    let (phase, buf) = &mut *guard;
    while !src.is_empty() || !buf.is_empty() {
      match phase {
        ProxyWritePhase::Body { rem, chunked } => {
          if !buf.is_empty() {
            let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(buf.len());
            dst.extend_from_slice(&buf[..take]);
            buf.drain(..take);
            *rem -= take as u64;
          } else {
            let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(src.len());
            if take == src.len() {
              src.move_to(dst);
            } else {
              src.split_into(take, dst);
            }
            *rem -= take as u64;
          }
          if *rem == 0 {
            *phase = if *chunked { ProxyWritePhase::ChunkCrLf } else { ProxyWritePhase::Head };
          }
          continue;
        }
        _ => {
          if !src.is_empty() {
            let room = MAX_HEAD_BYTES.saturating_sub(buf.len());
            let take = src.len().min(room + 1);
            src.split_to(take).iter().for_each(|s| buf.extend_from_slice(s));
          }
        }
      }
      match phase {
        ProxyWritePhase::Head => {
          let Some((head_len, cl, chunked)) = parse_proxy_req_head(buf)? else {
            break;
          };
          let head = &buf[..head_len];
          if let Some(sp) = memchr::memchr(b' ', head)
            && head.get(sp + 1) == Some(&b'/')
          {
            dst.put_slices(&[&head[..=sp], self.origin.as_bytes(), &head[sp + 1..]]);
          } else {
            dst.extend_from_slice(head);
          }
          buf.drain(..head_len);
          *phase = if chunked {
            ProxyWritePhase::ChunkSize
          } else if let Some(rem) = cl.filter(|&n| n > 0) {
            ProxyWritePhase::Body { rem, chunked: false }
          } else {
            ProxyWritePhase::Head
          };
        }
        ProxyWritePhase::ChunkSize => match httparse::parse_chunk_size(buf) {
          Ok(httparse::Status::Complete((n, sz))) => {
            dst.extend_from_slice(&buf[..n]);
            buf.drain(..n);
            *phase = if sz == 0 { ProxyWritePhase::ChunkTrailers } else { ProxyWritePhase::Body { rem: sz, chunked: true } };
          }
          Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => break,
          _ => return Err(inv("invalid HTTP chunk size")),
        },
        ProxyWritePhase::ChunkCrLf => {
          if buf.len() < 2 {
            break;
          }
          if &buf[..2] != b"\r\n" {
            return Err(inv("invalid HTTP chunk terminator"));
          }
          dst.extend_from_slice(b"\r\n");
          buf.drain(..2);
          *phase = ProxyWritePhase::ChunkSize;
        }
        ProxyWritePhase::ChunkTrailers => {
          let Some(lf) = memchr::memchr(b'\n', buf) else {
            if buf.len() > MAX_HEAD_BYTES {
              return Err(inv("proxy trailer line too large"));
            }
            break;
          };
          if lf == 0 || buf[lf - 1] != b'\r' {
            return Err(inv("invalid trailer line ending"));
          }
          dst.extend_from_slice(&buf[..=lf]);
          let done = lf == 1;
          buf.drain(..=lf);
          if done {
            *phase = ProxyWritePhase::Head;
          }
        }
        ProxyWritePhase::Body { .. } => {}
      }
    }
    Ok(())
  }
}

impl FilterLayer for ProxyOriginPrefix {
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src, dst| {
      if let Some(b) = src.take()
        && !b.is_empty()
      {
        if dst.is_empty() {
          *dst = b;
        } else {
          dst.extend_from_slice(&b);
        }
      }
    });
    Ok(())
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut res = Ok(());
    buf.with_write_buffers(|src, dst| res = self.process_write_pages(src, dst));
    res
  }
}

struct ConnectCodec;
impl Decoder for ConnectCodec {
  type Item = (u16, String);
  type Error = io::Error;
  fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
    let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
    let scan = &src[..src.len().min(MAX_HEAD_BYTES)];
    let head_end = memchr::memchr_iter(b'\n', scan).find_map(|i| (i >= 3 && &scan[i - 3..=i] == b"\r\n\r\n").then_some(i - 3));
    let lf_slice = head_end.map_or(scan, |end| &scan[..end]);
    if has_bare_lf(lf_slice) {
      return Err(inv("bare LF in proxy CONNECT response"));
    }
    let Some(end) = head_end else {
      return if src.len() > MAX_HEAD_BYTES { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) };
    };
    let (head_len, code, reason) = parse_connect_resp_head(&scan[..end + 4])?;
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
    Self {
      host,
      port,
      proxy_addr,
      bp,
      #[cfg(feature = "tls")]
      proxy_tls: proxy_https.then(|| {
        if tls.alpn_protocols.len() == 1 && tls.alpn_protocols[0].as_slice() == b"http/1.1" {
          std::sync::Arc::clone(tls)
        } else {
          let mut cfg = (**tls).clone();
          cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
          std::sync::Arc::new(cfg)
        }
      }),
      tcp: TcpConnector::new(),
    }
  }
  fn connect_req(&self) -> Connect<String> {
    Connect::new(format!("{}:{}", fmt_host(&self.host), self.port)).set_addr(self.proxy_addr)
  }
  async fn wrap_io(&self, io: Io<Base>) -> Result<Io<Sealed>, NtexError<ConnectError>> {
    #[cfg(feature = "tls")]
    if let Some(tls_cfg) = &self.proxy_tls {
      let domain = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|_| conn_err(io::ErrorKind::InvalidInput, "invalid HTTPS proxy host"))?;
      let tls_io = ntex::tls::rustls::TlsClientFilter::create(io, std::sync::Arc::clone(tls_cfg), domain).await.map_err(io_err)?;
      return Ok(tls_io.seal());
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
    let io = self.0.wrap_io(ctx.call(&self.0.tcp, self.0.connect_req()).await?).await?;
    Ok(io.add_filter(ProxyOriginPrefix::new(origin)))
  }
}

#[derive(Clone)]
pub(super) struct ProxyConnectConnector {
  pub(super) base: ProxyBase,
  pub(super) auth: Option<String>,
  pub(super) sanitized: String,
}
impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
  type Res = Io<Sealed>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let (h, p) = proxy_target(&req, self.base.bp, "missing pinned address for proxied CONNECT")?;
    let authority = format!("{}:{p}", fmt_host(&h));
    let io = self.base.wrap_io(ctx.call(&self.base.tcp, self.base.connect_req()).await?).await?;
    let mut wire = String::with_capacity(32 + authority.len() * 2 + self.auth.as_ref().map_or(0, |a| 23 + a.len()));
    wire.push_str("CONNECT ");
    wire.push_str(&authority);
    wire.push_str(" HTTP/1.1\r\nHost: ");
    wire.push_str(&authority);
    wire.push_str("\r\n");
    if let Some(a) = self.auth.as_deref() {
      wire.push_str("Proxy-Authorization: ");
      wire.push_str(a);
      wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    io.encode_slice(wire.as_bytes()).map_err(io_err)?;
    io.flush(true).await.map_err(io_err)?;
    let (status, reason) = io
      .recv(&ConnectCodec)
      .await
      .map_err(|e| conn_err(io::ErrorKind::InvalidData, e.to_string()))?
      .ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"))?;
    if status != 200 {
      return Err(io_err(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized))));
    }
    Ok(io)
  }
}
