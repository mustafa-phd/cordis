use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;

use ntex::codec::Decoder;
use ntex::connect::{Connect, ConnectError, Connector as TcpConnector};
use ntex::http::StatusCode;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::io::{Base, FilterBuf, FilterLayer, Io, Layer};
use ntex::service::{Ctx, Service};
use ntex::util::BytesMut as NtexBytesMut;
use ntex::{Error as NtexError, SharedCfg};

use crate::headers::{is_valid_http_field_value, is_valid_http_token};
use crate::security::SSRF_BLOCKED_PREFIX;

const MAX_PROXY_LINE_BYTES: usize = 8 * 1024;
const MAX_CONNECT_HEAD_BYTES: usize = 16 * 1024;

pub(super) fn io_err(e: io::Error) -> NtexError<ConnectError> {
  NtexError::from(ConnectError::Io(e))
}

pub(super) fn conn_err(kind: io::ErrorKind, msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NtexError<ConnectError> {
  io_err(io::Error::new(kind, msg))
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

#[derive(Debug)]
enum ProxyWritePhase {
  RequestLine,
  Headers { content_length: Option<u64>, chunked: bool },
  Body { rem: u64, next_chunked: bool },
  ChunkSize,
  ChunkCrLf,
  ChunkTrailers,
  Failed,
}

#[derive(Debug)]
pub(super) struct ProxyOriginPrefix {
  origin: String,
  state: RefCell<(ProxyWritePhase, Vec<u8>)>,
}
impl ProxyOriginPrefix {
  fn new(origin: String) -> Self {
    Self { origin, state: RefCell::new((ProxyWritePhase::RequestLine, Vec::new())) }
  }
  fn fail(phase: &mut ProxyWritePhase, msg: &'static str) -> io::Result<()> {
    *phase = ProxyWritePhase::Failed;
    Err(io::Error::new(io::ErrorKind::InvalidData, msg))
  }
  fn handle_line(&self, phase: &mut ProxyWritePhase, line: &[u8], dst: &mut ntex::util::BytePages) -> io::Result<()> {
    let trimmed = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n")).unwrap_or(line);
    match phase {
      ProxyWritePhase::RequestLine => {
        if let Some(sp) = memchr::memchr(b' ', line)
          && line.get(sp + 1) == Some(&b'/')
          && (line.ends_with(b" HTTP/1.1\r\n") || line.ends_with(b" HTTP/1.0\r\n"))
          && std::str::from_utf8(&line[..sp]).is_ok_and(is_valid_http_token)
        {
          dst.put_slices(&[&line[..=sp], self.origin.as_bytes(), &line[sp + 1..]]);
        } else {
          dst.extend_from_slice(line);
        }
        *phase = ProxyWritePhase::Headers { content_length: None, chunked: false };
      }
      ProxyWritePhase::Headers { content_length, chunked } => {
        dst.extend_from_slice(line);
        if trimmed.is_empty() {
          *phase = if *chunked {
            ProxyWritePhase::ChunkSize
          } else if let Some(rem) = content_length.filter(|&n| n > 0) {
            ProxyWritePhase::Body { rem, next_chunked: false }
          } else {
            ProxyWritePhase::RequestLine
          };
        } else if let Some(colon) = memchr::memchr(b':', trimmed)
          && let (Ok(name), Ok(val)) = (std::str::from_utf8(&trimmed[..colon]), std::str::from_utf8(&trimmed[colon + 1..]))
        {
          let name = name.trim();
          if name.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = val.trim().parse::<u64>() {
              *content_length = Some(n);
            }
          } else if name.eq_ignore_ascii_case("transfer-encoding") && val.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")) {
            *chunked = true;
          }
        }
      }
      ProxyWritePhase::ChunkSize => {
        let size_part = memchr::memchr(b';', trimmed).map_or(trimmed, |i| &trimmed[..i]);
        let Some(sz) = std::str::from_utf8(size_part).ok().map(str::trim).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())).and_then(|s| u64::from_str_radix(s, 16).ok()) else {
          return Self::fail(phase, "invalid HTTP chunk size in proxy request");
        };
        if sz > u64::MAX - 2 {
          return Self::fail(phase, "HTTP chunk size overflow in proxy request");
        }
        dst.extend_from_slice(line);
        *phase = if sz == 0 { ProxyWritePhase::ChunkTrailers } else { ProxyWritePhase::Body { rem: sz, next_chunked: true } };
      }
      ProxyWritePhase::ChunkCrLf => {
        if line != b"\r\n" {
          return Self::fail(phase, "invalid HTTP chunk terminator in proxy request");
        }
        dst.extend_from_slice(line);
        *phase = ProxyWritePhase::ChunkSize;
      }
      ProxyWritePhase::ChunkTrailers => {
        dst.extend_from_slice(line);
        if trimmed.is_empty() {
          *phase = ProxyWritePhase::RequestLine;
        }
      }
      ProxyWritePhase::Body { .. } => dst.extend_from_slice(line),
      ProxyWritePhase::Failed => return Self::fail(phase, "proxy request stream closed after invalid framing"),
    }
    Ok(())
  }
  fn process_write_pages(&self, src: &mut ntex::util::BytePages, dst: &mut ntex::util::BytePages) -> io::Result<()> {
    let mut guard = self.state.borrow_mut();
    let (phase, line_buf) = &mut *guard;
    while !src.is_empty() {
      match phase {
        ProxyWritePhase::Failed => {
          src.clear();
          line_buf.clear();
          return Self::fail(phase, "proxy request stream closed after invalid framing");
        }
        ProxyWritePhase::Body { rem, next_chunked } => {
          let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(src.len());
          if take == src.len() {
            src.move_to(dst);
          } else {
            src.split_into(take, dst);
          }
          *rem -= take as u64;
          if *rem == 0 {
            *phase = if *next_chunked { ProxyWritePhase::ChunkCrLf } else { ProxyWritePhase::RequestLine };
          }
        }
        _ => {
          let max_line = if matches!(phase, ProxyWritePhase::ChunkCrLf) { 2 } else { MAX_PROXY_LINE_BYTES };
          let mut offset = 0usize;
          let lf = src.iter().find_map(|s| {
            let found = memchr::memchr(b'\n', s).map(|r| offset + r);
            offset += s.len();
            found
          });
          let take = lf.map_or(src.len(), |i| i + 1);
          if line_buf.len().saturating_add(take) > max_line {
            src.clear();
            line_buf.clear();
            return Self::fail(phase, "proxy request line too large");
          }
          if lf.is_some() {
            src.split_to(take).iter().for_each(|s| line_buf.extend_from_slice(s));
            let res = self.handle_line(phase, line_buf, dst);
            line_buf.clear();
            if res.is_err() {
              src.clear();
              return res;
            }
          } else {
            src.iter().for_each(|s| line_buf.extend_from_slice(s));
            src.clear();
          }
        }
      }
    }
    Ok(())
  }
}

#[doc(hidden)]
pub fn proxy_origin_prefix_rewrite(origin: &str, chunks: &[&[u8]]) -> io::Result<Vec<u8>> {
  let layer = ProxyOriginPrefix::new(origin.to_owned());
  let (mut src, mut dst) = (ntex::util::BytePages::default(), ntex::util::BytePages::default());
  for chunk in chunks {
    src.extend_from_slice(chunk);
    layer.process_write_pages(&mut src, &mut dst)?;
  }
  Ok(ntex::util::Bytes::from(dst).to_vec())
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
    let scan = &src[..src.len().min(MAX_CONNECT_HEAD_BYTES)];
    let Some(end) = scan.windows(4).position(|w| w == b"\r\n\r\n") else {
      return if src.len() > MAX_CONNECT_HEAD_BYTES { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) };
    };
    let head = src.split_to(end + 4);
    let mut lines = head[..end + 2].split_inclusive(|&b| b == b'\n');
    let status_line = lines.next().and_then(|l| l.strip_suffix(b"\r\n")).ok_or_else(|| inv("malformed proxy CONNECT response"))?;
    let rest = status_line.strip_prefix(b"HTTP/1.1 ").or_else(|| status_line.strip_prefix(b"HTTP/1.0 ")).ok_or_else(|| inv("invalid HTTP version in proxy CONNECT response"))?;
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) || matches!(rest.get(3), Some(&b) if b != b' ') {
      return Err(inv("invalid HTTP status code in proxy CONNECT response"));
    }
    let code =
      std::str::from_utf8(&rest[..3]).ok().and_then(|s| s.parse::<u16>().ok()).and_then(|c| StatusCode::from_u16(c).ok()).ok_or_else(|| inv("invalid HTTP status code in proxy CONNECT response"))?;
    let reason = std::str::from_utf8(rest.get(4..).unwrap_or(&[])).ok().filter(|s| is_valid_http_field_value(s)).ok_or_else(|| inv("malformed proxy CONNECT response"))?.trim().to_owned();
    for (i, raw) in lines.enumerate() {
      let line = (i < 64).then(|| raw.strip_suffix(b"\r\n")).flatten().ok_or_else(|| inv("malformed proxy CONNECT response"))?;
      let Some(colon) = memchr::memchr(b':', line) else { return Err(inv("invalid header in proxy CONNECT response")) };
      let (name, val) = (&line[..colon], line[colon + 1..].trim_ascii());
      if name.is_empty() || name.iter().any(|&b| b == b' ' || b == b'\t') || HeaderName::from_bytes(name).is_err() || HeaderValue::from_bytes(val).is_err() {
        return Err(inv("invalid header in proxy CONNECT response"));
      }
    }
    Ok(Some((code.as_u16(), reason)))
  }
}

#[derive(Clone)]
pub(super) struct ProxyBase {
  host: String,
  port: u16,
  proxy_addr: Option<SocketAddr>,
  bp: bool,
  tcp: TcpConnector<String>,
}
impl ProxyBase {
  pub(super) fn new(host: String, port: u16, proxy_addr: Option<SocketAddr>, bp: bool) -> Self {
    Self { host, port, proxy_addr, bp, tcp: TcpConnector::new() }
  }
  fn connect_req(&self) -> Connect<String> {
    Connect::new(format!("{}:{}", fmt_host(&self.host), self.port)).set_addr(self.proxy_addr)
  }
}

#[derive(Clone)]
pub(super) struct HttpProxyConnector(pub(super) ProxyBase);
impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
  type Res = Io<Layer<ProxyOriginPrefix, Base>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let (h, p) = proxy_target(&req, self.0.bp, "missing pinned address for proxied request")?;
    let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
    let io = ctx.call(&self.0.tcp, self.0.connect_req()).await?;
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
  type Res = Io<Base>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let (h, p) = proxy_target(&req, self.base.bp, "missing pinned address for proxied CONNECT")?;
    let authority = format!("{}:{p}", fmt_host(&h));
    let io = ctx.call(&self.base.tcp, self.base.connect_req()).await?;
    let auth_hdr = self.auth.as_deref().map_or(String::new(), |a| format!("Proxy-Authorization: {a}\r\n"));
    let wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_hdr}\r\n");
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
