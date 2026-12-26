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
pub(super) fn io_err(e: io::Error) -> NtexError<ConnectError> {
  NtexError::from(ConnectError::Io(e))
}

pub(super) fn conn_err(kind: io::ErrorKind, msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NtexError<ConnectError> {
  io_err(io::Error::new(kind, msg))
}

fn inv(m: &'static str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, m)
}

fn fmt_host(host: &str) -> String {
  if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
}

fn proxy_target(req: &Connect<ntex::url::Url>, bp: bool, msg: &str) -> Result<(String, u16), NtexError<ConnectError>> {
  if let Some(a) = req.addrs().next() {
    Ok((a.ip().to_string(), a.port()))
  } else if bp {
    Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {msg}")))
  } else {
    Ok((req.host().to_owned(), req.port()))
  }
}

fn has_bare_lf(buf: &[u8]) -> bool {
  memchr::memchr_iter(b'\n', buf).any(|i| i == 0 || buf[i - 1] != b'\r')
}

fn parse_headers_grow<'a, T>(mut run: impl for<'b> FnMut(&'b mut [httparse::Header<'a>]) -> Result<httparse::Status<T>, httparse::Error>) -> Result<httparse::Status<T>, httparse::Error> {
  let mut stack = [httparse::EMPTY_HEADER; 64];
  match run(&mut stack) {
    Err(httparse::Error::TooManyHeaders) => {}
    res => return res,
  }
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    match run(&mut heap) {
      Err(httparse::Error::TooManyHeaders) if cap < MAX_HEAD_BYTES => cap = (cap * 2).min(MAX_HEAD_BYTES),
      res => return res,
    }
  }
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
  let s = std::str::from_utf8(value).ok()?.trim();
  (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u64>().ok()).flatten()
}

fn parse_proxy_req_head(buf: &[u8]) -> io::Result<Option<(usize, Option<u64>, bool)>> {
  let mut parsed = None;
  let status = parse_headers_grow(|hdrs| {
    let mut req = httparse::Request::new(hdrs);
    let st = req.parse(buf)?;
    if let httparse::Status::Complete(head_len) = st {
      parsed = Some((
        head_len,
        req.headers.iter().try_fold((None::<u64>, false), |(mut cl, mut chunked), h| {
          if h.name.eq_ignore_ascii_case("content-length") {
            let n = parse_content_length(h.value).ok_or_else(|| inv("invalid Content-Length"))?;
            ensure!(cl.replace(n).is_none() && !chunked, inv("conflicting Content-Length"));
          } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            let v = std::str::from_utf8(h.value).map_err(|_| inv("invalid Transfer-Encoding"))?.trim();
            ensure!(!chunked && v.eq_ignore_ascii_case("chunked"), inv("unsupported Transfer-Encoding"));
            ensure!(cl.is_none(), inv("conflicting Transfer-Encoding"));
            chunked = true;
          }
          Ok((cl, chunked))
        }),
      ));
    }
    Ok(st)
  });
  match status {
    Ok(httparse::Status::Complete(_)) => {
      let Some((head_len, res)) = parsed else { return Err(inv("invalid proxy request head")) };
      ensure!(head_len <= MAX_HEAD_BYTES, inv("invalid proxy request head"));
      let (cl, chunked) = res?;
      Ok(Some((head_len, cl, chunked)))
    }
    Ok(httparse::Status::Partial) if buf.len() <= MAX_HEAD_BYTES => Ok(None),
    _ => Err(inv("invalid proxy request head")),
  }
}

fn parse_connect_resp_head(head_bytes: &[u8]) -> io::Result<(usize, u16, String)> {
  let mut parsed = None;
  let status = parse_headers_grow(|hdrs| {
    let mut resp = httparse::Response::new(hdrs);
    let st = resp.parse(head_bytes)?;
    if let httparse::Status::Complete(n) = st {
      parsed = Some((|| {
        let code = resp.code.and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
        let reason = resp.reason.filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
        let is_success = code.is_success();
        let mut saw_cl = false;
        for h in resp.headers.iter() {
          if h.name.eq_ignore_ascii_case("content-length") {
            ensure!(!is_success, inv("forbidden Content-Length in 2xx proxy CONNECT response"));
            ensure!(!saw_cl && parse_content_length(h.value).is_some(), inv("invalid or duplicate Content-Length in proxy CONNECT response"));
            saw_cl = true;
          } else if is_success && h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(inv("forbidden Transfer-Encoding in 2xx proxy CONNECT response"));
          }
        }
        Ok((n, code.as_u16(), reason))
      })());
    }
    Ok(st)
  });
  match (status, parsed) {
    (Ok(httparse::Status::Complete(_)), Some(res)) => res,
    _ => Err(inv("malformed proxy CONNECT response")),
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
    let mut guard = self.state.borrow_mut();
    let (phase, buf) = &mut *guard;
    while !src.is_empty() || !buf.is_empty() {
      if let ProxyWritePhase::Body { rem, chunked } = phase {
        let take = if !buf.is_empty() {
          let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(buf.len());
          dst.extend_from_slice(&buf[..take]);
          buf.drain(..take);
          take
        } else {
          let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(src.len());
          if take == src.len() {
            src.move_to(dst);
          } else {
            src.split_into(take, dst);
          }
          take
        };
        *rem -= take as u64;
        if *rem == 0 {
          *phase = if *chunked { ProxyWritePhase::ChunkCrLf } else { ProxyWritePhase::Head };
        }
        continue;
      }
      if !src.is_empty() {
        src.split_to(src.len().min(MAX_HEAD_BYTES.saturating_sub(buf.len()) + 1)).iter().for_each(|s| buf.extend_from_slice(s));
      }
      match phase {
        ProxyWritePhase::Head => {
          let Some((head_len, cl, chunked)) = parse_proxy_req_head(buf)? else { break };
          let head = &buf[..head_len];
          match memchr::memchr(b' ', head).filter(|&sp| head.get(sp + 1) == Some(&b'/')) {
            Some(sp) => dst.put_slices(&[&head[..=sp], self.origin.as_bytes(), &head[sp + 1..]]),
            None => dst.extend_from_slice(head),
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
          ensure!(&buf[..2] == b"\r\n", inv("invalid HTTP chunk terminator"));
          dst.extend_from_slice(b"\r\n");
          buf.drain(..2);
          *phase = ProxyWritePhase::ChunkSize;
        }
        ProxyWritePhase::ChunkTrailers => {
          let Some(lf) = memchr::memchr(b'\n', buf) else {
            ensure!(buf.len() <= MAX_HEAD_BYTES, inv("proxy trailer line too large"));
            break;
          };
          ensure!(lf > 0 && buf[lf - 1] == b'\r', inv("invalid trailer line ending"));
          dst.extend_from_slice(&buf[..=lf]);
          buf.drain(..=lf);
          if lf == 1 {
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
    let scan = &src[..src.len().min(MAX_HEAD_BYTES)];
    let head_end = memchr::memchr_iter(b'\n', scan).find_map(|i| (i >= 3 && &scan[i - 3..=i] == b"\r\n\r\n").then_some(i - 3));
    ensure!(!has_bare_lf(head_end.map_or(scan, |end| &scan[..end])), inv("bare LF in proxy CONNECT response"));
    let Some(end) = head_end else { return if src.len() > MAX_HEAD_BYTES { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) } };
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
      return Ok(ntex::tls::rustls::TlsClientFilter::create(io, std::sync::Arc::clone(tls_cfg), domain).await.map_err(io_err)?.seal());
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
    Ok(self.0.wrap_io(ctx.call(&self.0.tcp, self.0.connect_req()).await?).await?.add_filter(ProxyOriginPrefix::new(origin)))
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
    let auth_hdr = self.auth.as_deref().map_or_else(String::new, |a| format!("Proxy-Authorization: {a}\r\n"));
    let wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_hdr}\r\n");
    io.encode_slice(wire.as_bytes()).map_err(io_err)?;
    io.flush(true).await.map_err(io_err)?;
    let (status, reason) = io
      .recv(&ConnectCodec)
      .await
      .map_err(|e| conn_err(io::ErrorKind::InvalidData, e.to_string()))?
      .ok_or_else(|| conn_err(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"))?;
    ensure!(status == 200, io_err(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized))));
    Ok(io)
  }
}
