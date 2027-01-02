use super::super::proxy_wire::{TlsArg, conn_err, typed_conn_err};
use super::super::trailer_wire::{ConnectTiming, ExpectContinueGate, H2ConnectRecorder, InfoHookDispatch, PendingReqTrailers, TrailerRegistry, TrailerWireConnector, UpgradeIoSlot};
use super::pool::TcpSocketOptions;
use crate::AsciiStr;
use crate::error::HttpErrorCode;
#[cfg(feature = "tls")]
use crate::security::TlsInfo;
use crate::security::{SSRF_BLOCKED_PREFIX, is_blocked_ip};
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use cordis_core::{FastMap, LruCache};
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
use std::sync::{
  Weak,
  atomic::{AtomicBool, Ordering},
};
use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  future::Future,
  io,
  net::{IpAddr, SocketAddr},
  pin::Pin,
  rc::Rc,
  task::Poll,
  time::{Duration, Instant},
};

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
      if let Poll::Ready(Some(res)) = in_flight.poll_next_unpin(cx) {
        return Poll::Ready(Ok(res));
      }
      if let Some(t) = timer.as_mut()
        && t.as_mut().poll(cx).is_ready()
      {
        return Poll::Ready(Err(()));
      }
      Poll::Pending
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
    }
    connect_tcp_addrs(addrs, ctx.st().clone(), self.tcp_opts).await
  }
}
pub(in super::super) async fn connect_tcp_addrs(addrs: Vec<SocketAddr>, cfg: SharedCfg, tcp_opts: TcpSocketOptions) -> Result<Io<Base>, NtexError<ConnectError>> {
  if addrs.len() == 1 {
    return connect_tcp_with_options(addrs[0], cfg, tcp_opts).await.map_err(|e| NtexError::from(ConnectError::Io(e)));
  }
  let ordered = interleave_addrs(addrs);
  happy_eyeballs_race(&ordered, HAPPY_EYEBALLS_DELAY, |a| connect_tcp_with_options(a, cfg.clone(), tcp_opts), || io::Error::other("no addresses"))
    .await
    .map(|(_, io)| io)
    .map_err(|e| NtexError::from(ConnectError::Io(e)))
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
#[derive(Debug, Clone)]
pub(super) struct ConnectTargetKey {
  host: String,
  port: u16,
  addr: Option<SocketAddr>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ConnectTargetKeyRef<'a> {
  host: AsciiStr<'a>,
  port: u16,
  addr: Option<SocketAddr>,
}
impl<'a> ConnectTargetKeyRef<'a> {
  #[inline]
  pub(super) fn new(host: &'a str, port: u16, addr: Option<SocketAddr>) -> Self {
    Self { host: AsciiStr(strip_host_port(host)), port, addr }
  }
  fn to_owned(self) -> ConnectTargetKey {
    ConnectTargetKey { host: self.host.0.to_ascii_lowercase(), port: self.port, addr: self.addr }
  }
}
impl ConnectTargetKey {
  fn as_ref(&self) -> ConnectTargetKeyRef<'_> {
    ConnectTargetKeyRef { host: AsciiStr(self.host.as_str()), port: self.port, addr: self.addr }
  }
}
impl_key_lookup!(ConnectTargetLookup, as_connect_target_ref, ConnectTargetKey, ConnectTargetKeyRef<'_>);

#[cfg(feature = "tls")]
pub(super) type TlsInfoStore = Rc<RefCell<LruCache<ConnectTargetKey, Arc<TlsInfo>>>>;
#[cfg(feature = "tls")]
pub(super) fn lookup_tls_info(store: &TlsInfoStore, host: &str, port: u16, addr: Option<SocketAddr>) -> Option<Arc<TlsInfo>> {
  let key_ref = ConnectTargetKeyRef::new(host, port, addr);
  store.borrow_mut().get(&key_ref as &dyn ConnectTargetLookup).cloned()
}
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
pub(super) struct TlsInfoStore;

const CONNECT_TIMING_MAX_KEYS: usize = 256;
const CONNECT_TIMING_MAX_SAMPLES_PER_KEY: usize = 64;

struct H2ConnectSample {
  dial_done_at: Instant,
  timing: ConnectTiming,
  alive: Weak<AtomicBool>,
}

pub(super) struct ConnectTimingMap {
  entries: LruCache<ConnectTargetKey, VecDeque<H2ConnectSample>>,
}
impl Default for ConnectTimingMap {
  fn default() -> Self {
    Self { entries: LruCache::with_capacity(CONNECT_TIMING_MAX_KEYS) }
  }
}

impl ConnectTimingMap {
  pub(super) fn record_h2(&mut self, host: &str, port: u16, addr: Option<SocketAddr>, timing: ConnectTiming, alive: Weak<AtomicBool>) {
    let key_ref = ConnectTargetKeyRef::new(host, port, addr);
    let sample = H2ConnectSample { dial_done_at: Instant::now(), timing, alive };
    if let Some(queue) = self.entries.get_mut(&key_ref as &dyn ConnectTargetLookup) {
      queue.retain(|s| s.alive.upgrade().is_some_and(|a| a.load(Ordering::Acquire)));
      if queue.len() >= CONNECT_TIMING_MAX_SAMPLES_PER_KEY {
        queue.pop_front();
      }
      queue.push_back(sample);
      return;
    }
    let mut queue = VecDeque::with_capacity(2);
    queue.push_back(sample);
    self.entries.insert(key_ref.to_owned(), queue);
  }

  pub(super) fn take_h2(&mut self, host: &str, port: u16, addr: Option<SocketAddr>, req_start: Instant) -> Option<ConnectTiming> {
    let key_ref = ConnectTargetKeyRef::new(host, port, addr);
    let queue = self.entries.get_mut(&key_ref as &dyn ConnectTargetLookup)?;
    let mut matched = None;
    while let Some(front) = queue.front() {
      let live = front.alive.upgrade().is_some_and(|a| a.load(Ordering::Acquire));
      if !live {
        queue.pop_front();
        continue;
      }
      if req_start <= front.dial_done_at {
        matched = queue.pop_front().map(|s| s.timing);
      }
      break;
    }
    matched
  }
}

pub(super) type ConnectTimingStore = Rc<RefCell<ConnectTimingMap>>;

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

#[derive(Debug)]
struct ConnectTimingFilter {
  timing: Cell<Option<ConnectTiming>>,
}
impl FilterLayer for ConnectTimingFilter {
  fn query(&self, id: std::any::TypeId) -> Option<Box<dyn std::any::Any>> {
    if id == std::any::TypeId::of::<ConnectTiming>() {
      return self.timing.take().map(|t| Box::new(t) as Box<dyn std::any::Any>);
    }
    None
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
struct TimingConnector<S> {
  inner: S,
  capture_timing: bool,
}

impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for TimingConnector<S> {
  type Res = Io<Layer<ConnectTimingFilter, F>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let tcp_start = self.capture_timing.then(Instant::now);
    let io = ctx.call(&self.inner, req).await?;
    let timing = tcp_start.map(|t0| ConnectTiming { tcp: t0.elapsed(), tls: None });
    Ok(io.add_filter(ConnectTimingFilter { timing: Cell::new(timing) }))
  }
}
#[cfg(feature = "tls")]
#[derive(Debug)]
struct CaptureTlsFilter {
  session: RefCell<rustls::ClientConnection>,
  connect_timing: Cell<Option<ConnectTiming>>,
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
    if id == std::any::TypeId::of::<ConnectTiming>() {
      return self.connect_timing.take().map(|t| Box::new(t) as Box<dyn std::any::Any>);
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
  store: Option<TlsInfoStore>,
  capture_timing: bool,
}
#[cfg(feature = "tls")]
impl<F: Filter, S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>> Service<SharedCfg, Connect<ntex::url::Url>> for CaptureTlsConnector<S> {
  type Res = Io<Layer<CaptureTlsFilter, F>>;
  type Error = NtexError<ConnectError>;
  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let host = strip_host_port(req.host()).to_owned();
    let (port, addr) = (req.port(), req.addrs().next());
    let tcp_start = self.capture_timing.then(Instant::now);
    let io = ctx.call(&self.inner, req).await?;
    let tls_start = tcp_start.map(|_| Instant::now());
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| NtexError::from(ConnectError::Io(io::Error::other(e))))?;
    let mut session = rustls::ClientConnection::new(Arc::clone(&self.config), name).map_err(|e| NtexError::from(ConnectError::Io(io::Error::other(e))))?;
    session.set_buffer_limit(Some(io.cfg().write_size().capacity()));
    let io = io.add_filter(CaptureTlsFilter { session: RefCell::new(session), connect_timing: Cell::new(None) });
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
    if let (Some(t0), Some(t1)) = (tcp_start, tls_start) {
      let t2 = Instant::now();
      io.filter().connect_timing.set(Some(ConnectTiming { tcp: t1.saturating_duration_since(t0), tls: Some(t2.saturating_duration_since(t1)) }));
    }
    if let Some(store) = &self.store {
      let info = Arc::new(TlsInfo::from_rustls_client(&io.filter().session.borrow()));
      let key_ref = ConnectTargetKeyRef::new(&host, port, addr);
      let mut guard = store.borrow_mut();
      if let Some(slot) = guard.get_mut(&key_ref as &dyn ConnectTargetLookup) {
        *slot = info;
      } else {
        guard.insert(key_ref.to_owned(), info);
      }
    }
    Ok(io)
  }
}
macro_rules! attach_connector {
  ($b:expr, $method:ident, $base:expr, $h2_wrap:ident, $force_h2:expr, $timeout:expr, $registry:expr, $req_trailers:expr, $info_dispatch:expr, $expect_gate:expr, $upgrade_io:expr, $capture_trailers:expr, $h2_recorder:expr) => {{
    let (b, base, timeout, req_trailers, info_dispatch, expect_gate, upgrade_io, h2_connect_recorder) = ($b, $base, $timeout, $req_trailers, $info_dispatch, $expect_gate, $upgrade_io, $h2_recorder);
    if $force_h2 {
      if req_trailers.is_none() && info_dispatch.is_none() && expect_gate.is_none() && h2_connect_recorder.is_none() {
        b.$method(TimeoutConnector($h2_wrap(base), timeout))
      } else {
        b.$method(TimeoutConnector(
          TrailerWireConnector { inner: $h2_wrap(base), registry: $registry, req_trailers, info_dispatch, expect_gate, upgrade_io, capture_trailers: $capture_trailers, h2_connect_recorder },
          timeout,
        ))
      }
    } else {
      b.$method(TimeoutConnector(
        TrailerWireConnector { inner: base, registry: $registry, req_trailers, info_dispatch, expect_gate, upgrade_io, capture_trailers: $capture_trailers, h2_connect_recorder },
        timeout,
      ))
    }
  }};
}
pub(super) struct ClientTrailerHooks {
  pub(super) registry: TrailerRegistry,
  pub(super) req_trailers: Option<PendingReqTrailers>,
  pub(super) info_dispatch: Option<InfoHookDispatch>,
  pub(super) expect_gate: Option<ExpectContinueGate>,
  pub(super) upgrade_io: Option<UpgradeIoSlot>,
  pub(super) capture_trailers: bool,
}
#[allow(clippy::too_many_arguments)]
pub(super) fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, cfg: SharedCfg, connect_timeout_ms: Option<u64>, with_tls: bool, http_version: HttpVersionPolicy, trailers: ClientTrailerHooks, tls_info_store: Option<TlsInfoStore>,
  timing_store: Option<ConnectTimingStore>,
) -> Client {
  #[cfg(not(feature = "tls"))]
  let _ = (tls, with_tls, tls_info_store);
  let ClientTrailerHooks { registry, req_trailers, info_dispatch, expect_gate, upgrade_io, capture_trailers } = trailers;
  let capture_timing = timing_store.is_some();
  let h2_recorder: Option<H2ConnectRecorder> = timing_store.map(|ts| {
    Rc::new(move |host: &str, port: u16, addr: Option<SocketAddr>, ct: ConnectTiming, alive: Weak<AtomicBool>| {
      ts.borrow_mut().record_h2(host, port, addr, ct, alive);
    }) as H2ConnectRecorder
  });
  let plain_conn = TimingConnector { inner: conn.clone(), capture_timing };
  let b = attach_connector!(
    Client::builder(),
    connector,
    plain_conn,
    H2PriorKnowledgeConnector,
    http_version == HttpVersionPolicy::Http2PriorKnowledge,
    connect_timeout_ms,
    registry.clone(),
    req_trailers.clone(),
    info_dispatch.clone(),
    expect_gate.clone(),
    upgrade_io.clone(),
    capture_trailers,
    h2_recorder.clone()
  );
  #[cfg(feature = "tls")]
  let b = if with_tls {
    let force_h2 = matches!(http_version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge);
    if tls_info_store.is_some() || capture_timing {
      let base_tls = CaptureTlsConnector { inner: conn, config: Arc::clone(tls), store: tls_info_store, capture_timing };
      attach_connector!(b, tls_connector, base_tls, RequireHttp2Connector, force_h2, connect_timeout_ms, registry, req_trailers, info_dispatch, expect_gate, upgrade_io, capture_trailers, h2_recorder)
    } else {
      let base_tls = TlsConnector::from(Arc::clone(tls)).connector(conn);
      attach_connector!(b, tls_connector, base_tls, RequireHttp2Connector, force_h2, connect_timeout_ms, registry, req_trailers, info_dispatch, expect_gate, upgrade_io, capture_trailers, h2_recorder)
    }
  } else {
    b
  };
  b.build(cfg)
}
