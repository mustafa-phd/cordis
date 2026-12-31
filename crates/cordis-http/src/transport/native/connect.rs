use super::super::proxy_wire::{TlsArg, conn_err, typed_conn_err};
use super::super::trailer_wire::{PendingReqTrailers, TrailerRegistry, TrailerWireConnector};
use super::pool::TcpSocketOptions;
use crate::error::HttpErrorCode;
#[cfg(feature = "tls")]
use crate::security::TlsInfo;
use crate::security::{SSRF_BLOCKED_PREFIX, is_blocked_ip};
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use cordis_core::FastMap;
use futures_util::{StreamExt, future, stream::FuturesUnordered};
use ntex::client::Client;
use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Filter, FilterBuf, FilterLayer, Io, Layer, types::HttpProtocol};
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
use ntex::{Error as NtexError, SharedCfg, service::Ctx, service::Service, time::timeout};
#[cfg(feature = "tls")]
use std::io::{BufRead, IoSlice, Write};
#[cfg(feature = "tls")]
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::task::Poll;
use std::{cell::RefCell, future::Future, io, net::IpAddr, net::SocketAddr, pin::Pin, rc::Rc, time::Duration};

pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
pub fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
  bail_if!(addrs.len() <= 1, addrs);
  let (mut v6, mut v4) = (Vec::new(), Vec::new());
  for addr in addrs {
    let bucket = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
    if !bucket.contains(&addr) {
      bucket.push(addr);
    }
  }
  let (mut out, mut i6, mut i4) = (Vec::with_capacity(v6.len() + v4.len()), v6.into_iter(), v4.into_iter());
  loop {
    match (i6.next(), i4.next()) {
      (Some(a), Some(b)) => {
        out.push(a);
        out.push(b);
      }
      (Some(a), None) => {
        out.push(a);
        out.extend(i6);
        break;
      }
      (None, Some(b)) => {
        out.push(b);
        out.extend(i4);
        break;
      }
      (None, None) => break,
    }
  }
  out
}
pub async fn happy_eyeballs_race<T, E, F, Fut>(addrs: &[SocketAddr], delay: Duration, mut connect: F, empty_err: impl FnOnce() -> E) -> Result<(SocketAddr, T), E>
where
  F: FnMut(SocketAddr) -> Fut,
  Fut: Future<Output = Result<T, E>>,
{
  async fn tag_addr<T, E>(addr: SocketAddr, fut: impl Future<Output = Result<T, E>>) -> (SocketAddr, Result<T, E>) {
    (addr, fut.await)
  }
  bail_if!(addrs.is_empty(), Err(empty_err()));
  let mut in_flight = FuturesUnordered::new();
  let (mut next_idx, mut last_err) = (0usize, None);
  let mut timer: Option<Pin<Box<tokio::time::Sleep>>>;
  macro_rules! start_next {
    () => {
      if next_idx < addrs.len() {
        let addr = addrs[next_idx];
        next_idx += 1;
        in_flight.push(tag_addr(addr, connect(addr)));
        timer = (next_idx < addrs.len()).then(|| Box::pin(tokio::time::sleep(delay)));
      } else {
        timer = None;
      }
    };
  }
  start_next!();
  loop {
    if in_flight.is_empty() {
      if next_idx < addrs.len() {
        start_next!();
      } else {
        return Err(last_err.unwrap_or_else(empty_err));
      }
    }
    let ev = future::poll_fn(|cx| {
      if let std::task::Poll::Ready(Some(res)) = in_flight.poll_next_unpin(cx) {
        return std::task::Poll::Ready(Ok(res));
      }
      if let Some(t) = timer.as_mut()
        && t.as_mut().poll(cx).is_ready()
      {
        return std::task::Poll::Ready(Err(()));
      }
      std::task::Poll::Pending
    })
    .await;
    match ev {
      Ok((addr, Ok(conn))) => return Ok((addr, conn)),
      Ok((_, Err(err))) => {
        last_err = Some(err);
        if next_idx < addrs.len() {
          start_next!();
        }
      }
      Err(()) => start_next!(),
    }
  }
}
pub(super) type PreconnectMap = Rc<RefCell<FastMap<(SocketAddr, TcpSocketOptions), Vec<(u64, Io<Base>)>>>>;
pub(super) struct PreconnectGuard(pub(super) PreconnectMap, pub(super) (SocketAddr, TcpSocketOptions), pub(super) u64);
impl Drop for PreconnectGuard {
  fn drop(&mut self) {
    let mut map = self.0.borrow_mut();
    if let Some(list) = map.get_mut(&self.1) {
      if let Some(pos) = list.iter().position(|(id, _)| *id == self.2) {
        list.remove(pos);
      }
      if list.is_empty() {
        map.remove(&self.1);
      }
    }
  }
}
pub(in crate::transport) fn filter_addrs_for_local_address(addrs: &mut Vec<SocketAddr>, local_address: Option<IpAddr>) -> Result<(), String> {
  if let Some(local_ip) = local_address {
    addrs.retain(|a| a.is_ipv4() == local_ip.is_ipv4());
    ensure!(!addrs.is_empty(), format!("no target addresses match local_address {local_ip} address family"));
  }
  Ok(())
}
fn build_socket2_keepalive(ka: TcpKeepaliveConfig) -> socket2::TcpKeepalive {
  #[allow(unused_mut)]
  let mut keepalive = socket2::TcpKeepalive::new().with_time(ka.idle);
  #[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "cygwin",
    target_os = "nuttx",
    all(target_os = "wasi", not(target_env = "p1")),
  ))]
  {
    if let Some(interval) = ka.interval {
      keepalive = keepalive.with_interval(interval);
    }
    if let Some(retries) = ka.retries {
      keepalive = keepalive.with_retries(retries);
    }
  }
  keepalive
}
pub(in crate::transport) async fn connect_tcp_with_options(addr: SocketAddr, cfg: SharedCfg, opts: TcpSocketOptions) -> io::Result<Io<Base>> {
  if opts.is_default() {
    return ntex::rt::tcp_connect(addr, cfg).await;
  }
  if let Some(local_ip) = opts.local_address {
    ensure!(local_ip.is_ipv4() == addr.is_ipv4(), io::Error::new(io::ErrorKind::InvalidInput, format!("local_address {local_ip} address family does not match target {addr}")));
  }
  let domain = match addr {
    SocketAddr::V4(_) => socket2::Domain::IPV4,
    SocketAddr::V6(_) => socket2::Domain::IPV6,
  };
  let raw = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
  raw.set_nonblocking(true)?;
  if let Some(local_ip) = opts.local_address {
    raw.bind(&socket2::SockAddr::from(SocketAddr::new(local_ip, 0)))?;
  }
  if let Some(nodelay) = opts.tcp_nodelay {
    raw.set_tcp_nodelay(nodelay)?;
  }
  if let Some(ka) = opts.tcp_keepalive {
    raw.set_tcp_keepalive(&build_socket2_keepalive(ka))?;
  }
  let std_stream: std::net::TcpStream = raw.into();
  let socket = tokio::net::TcpSocket::from_std_stream(std_stream);
  let stream = socket.connect(addr).await?;
  let std_stream = stream.into_std()?;
  ntex::rt::from_tcp_stream(std_stream, cfg)
}
#[derive(Clone)]
struct TimeoutConnector<S>(S, Option<u64>);
impl<S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S> {
  type Res = S::Res;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    match self.1 {
      Some(ms) => timeout(Duration::from_millis(ms), ctx.call(&self.0, req)).await.map_err(|_| conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")))?,
      None => ctx.call(&self.0, req).await,
    }
  }
}
#[derive(Clone)]
pub(super) struct HappyEyeballsConnector {
  pub(super) block_private_ips: bool,
  pub(super) allow_loopback: bool,
  pub(super) preconnected: PreconnectMap,
  pub(super) tcp_opts: TcpSocketOptions,
}
impl Service<SharedCfg, Connect<ntex::url::Url>> for HappyEyeballsConnector {
  type Res = Io<Base>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let mut addrs: Vec<SocketAddr> = req.addrs().collect();
    if self.block_private_ips {
      ensure!(!addrs.is_empty(), typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for SSRF direct request")));
      for addr in &addrs {
        ensure!(
          !is_blocked_ip(addr.ip(), self.allow_loopback),
          typed_conn_err(io::ErrorKind::PermissionDenied, HttpErrorCode::PolicyDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address"))
        );
      }
    } else if addrs.is_empty() {
      return Err(NtexError::from(ConnectError::NoRecords));
    }
    filter_addrs_for_local_address(&mut addrs, self.tcp_opts.local_address).map_err(|msg| conn_err(io::ErrorKind::InvalidInput, msg))?;
    if addrs.len() == 1 {
      let addr = addrs[0];
      let pre_key = (addr, self.tcp_opts);
      let pre = {
        let mut map = self.preconnected.borrow_mut();
        let item = map.get_mut(&pre_key).and_then(Vec::pop);
        if map.get(&pre_key).is_some_and(Vec::is_empty) {
          map.remove(&pre_key);
        }
        item
      };
      if let Some((_, io)) = pre {
        return Ok(io);
      }
      return connect_tcp_with_options(addr, ctx.st().clone(), self.tcp_opts).await.map_err(|e| NtexError::from(ConnectError::Io(e)));
    }
    let ordered = interleave_addrs(addrs);
    let (cfg, tcp_opts) = (ctx.st().clone(), self.tcp_opts);
    happy_eyeballs_race(&ordered, HAPPY_EYEBALLS_DELAY, |a| connect_tcp_with_options(a, cfg.clone(), tcp_opts), || io::Error::other("no addresses"))
      .await
      .map(|(_, io)| io)
      .map_err(|e| NtexError::from(ConnectError::Io(e)))
  }
}
#[cfg(unix)]
#[derive(Clone)]
pub(super) struct UnixSocketConnector {
  pub(super) path: String,
}
#[cfg(unix)]
impl Service<SharedCfg, Connect<ntex::url::Url>> for UnixSocketConnector {
  type Res = Io<Base>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, _req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    ntex::rt::unix_connect(&self.path, ctx.st().clone()).await.map_err(|e| NtexError::from(ConnectError::Io(e)))
  }
}
#[derive(Debug)]
struct H2PriorKnowledgeFilter;
impl FilterLayer for H2PriorKnowledgeFilter {
  fn query(&self, id: std::any::TypeId) -> Option<Box<dyn std::any::Any>> {
    (id == std::any::TypeId::of::<HttpProtocol>()).then(|| Box::new(HttpProtocol::Http2) as Box<dyn std::any::Any>)
  }
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src, dst| src.take().filter(|b| !b.is_empty()).into_iter().for_each(|b| crate::transport::h1_wire::move_read_bytes(b, dst)));
    Ok(())
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_write_buffers(|src, dst| {
      (!src.is_empty()).then(|| src.move_to(dst));
    });
    Ok(())
  }
}
#[derive(Clone)]
struct H2PriorKnowledgeConnector<S>(S);
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for H2PriorKnowledgeConnector<S> {
  type Res = Io<Layer<H2PriorKnowledgeFilter, F>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    Ok(ctx.call(&self.0, req).await?.add_filter(H2PriorKnowledgeFilter))
  }
}
#[cfg(feature = "tls")]
#[derive(Clone)]
struct RequireHttp2Connector<S>(S);
#[cfg(feature = "tls")]
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for RequireHttp2Connector<S> {
  type Res = Io<F>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let io = ctx.call(&self.0, req).await?;
    ensure!(
      io.query::<HttpProtocol>().get() == Some(HttpProtocol::Http2),
      typed_conn_err(io::ErrorKind::InvalidData, HttpErrorCode::ProtocolError, "TLS server did not negotiate HTTP/2 (h2) via ALPN")
    );
    Ok(io)
  }
}
#[cfg(feature = "tls")]
pub(super) type TlsInfoKey = (String, u16, Option<SocketAddr>);
#[cfg(feature = "tls")]
pub(super) type TlsInfoStore = Rc<RefCell<cordis_core::LruCache<TlsInfoKey, Arc<TlsInfo>>>>;
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
pub(super) struct TlsInfoStore;
#[cfg(feature = "tls")]
fn strip_host_port(host: &str) -> &str {
  if let Some(rest) = host.strip_prefix('[') {
    rest.split_once(']').map_or(host, |(ip, _)| ip)
  } else {
    match host.split_once(':') {
      Some((name, port)) if !port.contains(':') => name,
      _ => host,
    }
  }
}
#[cfg(feature = "tls")]
pub(super) fn tls_info_key(host: &str, port: u16, addr: Option<SocketAddr>) -> TlsInfoKey {
  (strip_host_port(host).to_ascii_lowercase(), port, addr)
}
#[cfg(feature = "tls")]
#[derive(Debug)]
struct CaptureTlsFilter {
  session: RefCell<rustls::ClientConnection>,
}
#[cfg(feature = "tls")]
impl CaptureTlsFilter {
  fn write_pages(session: &mut rustls::ClientConnection, src: &mut ntex::util::BytePages) -> io::Result<usize> {
    let n = if src.num_pages() <= 1 {
      let Some(page) = src.iter().next() else {
        return Ok(0);
      };
      session.writer().write(page)?
    } else {
      let mut bufs = [IoSlice::new(&[]); 32];
      let mut num = 0;
      for (buf, page) in bufs.iter_mut().zip(src.iter()) {
        *buf = IoSlice::new(page);
        num += 1;
      }
      session.writer().write_vectored(&bufs[..num])?
    };
    src.advance_to(n);
    Ok(n)
  }
  fn write_buf(session: &mut rustls::ClientConnection, w_src: &mut ntex::util::BytePages, w_dst: &mut ntex::util::BytePages) -> io::Result<()> {
    loop {
      while session.wants_write() {
        match session.write_tls(w_dst) {
          Ok(0) => break,
          Ok(_) => {}
          Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => break,
          Err(err) => return Err(err),
        }
      }
      if Self::write_pages(session, w_src)? == 0 {
        return Ok(());
      }
      if session.wants_write() && w_src.is_empty() {
        w_dst.try_get_current_from(w_src);
      }
    }
  }
  fn read_plaintext(session: &mut rustls::ClientConnection, buf: &FilterBuf<'_>, peer_closed: &mut bool) -> io::Result<()> {
    while let Some(drained) = buf.with_read_src(|src| -> io::Result<_> {
      let Some(src) = src else {
        return Ok(None);
      };
      if !src.is_empty() {
        session.read_tls(src)?;
      }
      Ok(Some(src.is_empty()))
    })? {
      let state = session.process_new_packets().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
      let new_b = state.plaintext_bytes_to_read();
      if new_b > 0 {
        buf.with_read_buffers(|_, dst| -> io::Result<()> {
          let mut out = dst.spare_writer(new_b);
          let mut reader = session.reader();
          let mut remaining = new_b;
          while remaining > 0 {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
              break;
            }
            let n = chunk.len().min(remaining);
            out.extend_from_slice(&chunk[..n]);
            reader.consume(n);
            remaining -= n;
          }
          Ok(())
        })?;
      }
      if state.peer_has_closed() {
        *peer_closed = true;
        break;
      } else if drained {
        break;
      }
    }
    Ok(())
  }
}
#[cfg(feature = "tls")]
impl FilterLayer for CaptureTlsFilter {
  fn query(&self, id: std::any::TypeId) -> Option<Box<dyn std::any::Any>> {
    if id == std::any::TypeId::of::<HttpProtocol>() {
      let proto = if self.session.try_borrow().ok().and_then(|s| s.alpn_protocol().map(|p| p == b"h2")).unwrap_or(false) { HttpProtocol::Http2 } else { HttpProtocol::Http1 };
      return Some(Box::new(proto));
    }
    None
  }
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut peer_closed = false;
    let result = {
      let mut session = self.session.borrow_mut();
      let mut res = Self::read_plaintext(&mut session, buf, &mut peer_closed);
      if !session.is_handshaking() {
        let _ = session.writer().write(&[]);
        if session.wants_write() {
          let flushed = buf.with_write_buffers(|_, w_dst| {
            while session.wants_write() {
              session.write_tls(w_dst)?;
            }
            Ok(())
          });
          if res.is_ok() {
            res = flushed;
          }
        }
        if res.is_ok() && !peer_closed && buf.io().is_read_eof() && buf.io().is_active() {
          res = Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed connection without TLS close_notify"));
        }
      }
      res
    };
    if peer_closed {
      buf.io().close();
    }
    result
  }
  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    let mut session = self.session.borrow_mut();
    buf.with_write_buffers(|w_src, w_dst| Self::write_buf(&mut session, w_src, w_dst))
  }
  fn shutdown(&self, buf: &FilterBuf<'_>) -> io::Result<Poll<()>> {
    let mut session = self.session.borrow_mut();
    buf.with_write_buffers(|w_src, w_dst| Self::write_buf(&mut session, w_src, w_dst))?;
    session.send_close_notify();
    buf.with_write_buffers(|_, w_dst| -> io::Result<()> {
      while session.wants_write() {
        session.write_tls(w_dst)?;
      }
      Ok(())
    })?;
    if session.wants_write() {
      return Ok(Poll::Pending);
    }
    let state = session.process_new_packets().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if state.peer_has_closed() || buf.io().is_read_eof() { Ok(Poll::Ready(())) } else { Ok(Poll::Pending) }
  }
}
#[cfg(feature = "tls")]
#[derive(Clone)]
struct CaptureTlsConnector<S> {
  inner: S,
  config: Arc<rustls::ClientConfig>,
  store: TlsInfoStore,
}
#[cfg(feature = "tls")]
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for CaptureTlsConnector<S> {
  type Res = Io<Layer<CaptureTlsFilter, F>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let host = strip_host_port(req.host()).to_owned();
    let key = tls_info_key(&host, req.port(), req.addrs().next());
    let io = ctx.call(&self.inner, req).await?;
    let name = rustls::pki_types::ServerName::try_from(host).map_err(|e| NtexError::from(ConnectError::Io(io::Error::other(e))))?;
    let mut session = rustls::ClientConnection::new(Arc::clone(&self.config), name).map_err(|e| NtexError::from(ConnectError::Io(io::Error::other(e))))?;
    session.set_buffer_limit(Some(io.cfg().write_size().capacity()));
    let io = io.add_filter(CaptureTlsFilter { session: RefCell::new(session) });
    let mut eof = false;
    loop {
      if let Err(err) = io.flush(false).await {
        if err.kind() == io::ErrorKind::UnexpectedEof && !io.filter().session.borrow().is_handshaking() {
          break;
        }
        return Err(NtexError::from(ConnectError::Io(err)));
      }
      if !io.filter().session.borrow().is_handshaking() {
        break;
      }
      if eof {
        return Err(conn_err(io::ErrorKind::UnexpectedEof, "disconnected"));
      }
      match io.read_notify().await {
        Ok(Some(())) => {}
        Ok(None) => eof = true,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !io.filter().session.borrow().is_handshaking() => break,
        Err(err) => return Err(NtexError::from(ConnectError::Io(err))),
      }
    }
    let info = Arc::new(TlsInfo::from_rustls_client(&io.filter().session.borrow()));
    self.store.borrow_mut().insert(key, info);
    Ok(io)
  }
}
#[cfg(feature = "tls")]
fn attach_tls_connector<F, C>(
  b: ntex::client::ClientBuilder, base_tls: C, connect_timeout_ms: Option<u64>, http_version: HttpVersionPolicy, trailers: (TrailerRegistry, Option<PendingReqTrailers>, bool), need_h1_wire: bool,
) -> ntex::client::ClientBuilder
where
  F: Filter,
  C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static,
{
  let (registry, req_trailers, capture_trailers) = trailers;
  if matches!(http_version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge) {
    if req_trailers.is_none() {
      b.tls_connector(TimeoutConnector(RequireHttp2Connector(base_tls), connect_timeout_ms))
    } else {
      let tls_conn = TrailerWireConnector { inner: base_tls, registry, req_trailers, capture_trailers };
      b.tls_connector(TimeoutConnector(RequireHttp2Connector(tls_conn), connect_timeout_ms))
    }
  } else if !need_h1_wire {
    b.tls_connector(TimeoutConnector(base_tls, connect_timeout_ms))
  } else {
    let tls_conn = TrailerWireConnector { inner: base_tls, registry, req_trailers, capture_trailers };
    b.tls_connector(TimeoutConnector(tls_conn, connect_timeout_ms))
  }
}
#[allow(clippy::too_many_arguments)]
pub(super) fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, cfg: SharedCfg, connect_timeout_ms: Option<u64>, with_tls: bool, http_version: HttpVersionPolicy, trailers: (TrailerRegistry, Option<PendingReqTrailers>, bool),
  tls_info_store: Option<TlsInfoStore>,
) -> Client {
  #[cfg(not(feature = "tls"))]
  let _ = (tls, with_tls, tls_info_store);
  let (registry, req_trailers, capture_trailers) = trailers;
  let need_h1_wire = capture_trailers || req_trailers.is_some();
  let b = Client::builder();
  let b = if http_version == HttpVersionPolicy::Http2PriorKnowledge {
    if req_trailers.is_none() {
      b.connector(TimeoutConnector(H2PriorKnowledgeConnector(conn.clone()), connect_timeout_ms))
    } else {
      let plain = TrailerWireConnector { inner: conn.clone(), registry: registry.clone(), req_trailers: req_trailers.clone(), capture_trailers };
      b.connector(TimeoutConnector(H2PriorKnowledgeConnector(plain), connect_timeout_ms))
    }
  } else if !need_h1_wire {
    b.connector(TimeoutConnector(conn.clone(), connect_timeout_ms))
  } else {
    let plain = TrailerWireConnector { inner: conn.clone(), registry: registry.clone(), req_trailers: req_trailers.clone(), capture_trailers };
    b.connector(TimeoutConnector(plain, connect_timeout_ms))
  };
  #[cfg(feature = "tls")]
  let b = if with_tls {
    let tls_trailers = (registry, req_trailers, capture_trailers);
    if let Some(store) = tls_info_store {
      let base_tls = CaptureTlsConnector { inner: conn, config: Arc::clone(tls), store };
      attach_tls_connector(b, base_tls, connect_timeout_ms, http_version, tls_trailers, need_h1_wire)
    } else {
      let base_tls = TlsConnector::from(Arc::clone(tls)).connector(conn);
      attach_tls_connector(b, base_tls, connect_timeout_ms, http_version, tls_trailers, need_h1_wire)
    }
  } else {
    b
  };
  b.build(cfg)
}
