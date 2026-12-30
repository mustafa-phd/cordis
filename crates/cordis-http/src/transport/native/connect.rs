use super::super::proxy_wire::{TlsArg, conn_err, typed_conn_err};
use super::super::trailer_wire::{PendingReqTrailers, TrailerRegistry, TrailerWireConnector};
use super::pool::TcpSocketOptions;
use crate::error::HttpErrorCode;
use crate::security::{SSRF_BLOCKED_PREFIX, is_blocked_ip};
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use futures_util::{StreamExt, future, stream::FuturesUnordered};
use ntex::client::Client;
use ntex::connect::{Connect, ConnectError};
use ntex::io::{Base, Filter, FilterBuf, FilterLayer, Io, Layer, types::HttpProtocol};
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
use ntex::{Error as NtexError, SharedCfg, service::Ctx, service::Service, time::timeout};
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::{cell::RefCell, collections::HashMap, future::Future, io, net::IpAddr, net::SocketAddr, net::ToSocketAddrs, pin::Pin, rc::Rc, time::Duration};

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
pub(super) type PreconnectMap = Rc<RefCell<HashMap<(SocketAddr, TcpSocketOptions), Vec<(u64, Io<Base>)>>>>;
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
pub(in crate::transport) async fn resolve_host_addrs(raw_host: &str, port: u16) -> Result<Vec<SocketAddr>, NtexError<ConnectError>> {
  let trimmed = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_host);
  if let Ok(ip) = trimmed.parse::<IpAddr>() {
    return Ok(vec![SocketAddr::new(ip, port)]);
  }
  let host = trimmed.to_owned();
  let resolved = ntex::rt::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(|it| it.collect::<Vec<_>>()))
    .await
    .map_err(|e| NtexError::from(ConnectError::Resolver(io::Error::other(e))))?
    .map_err(|e| NtexError::from(ConnectError::Resolver(e)))?;
  ensure!(!resolved.is_empty(), NtexError::from(ConnectError::NoRecords));
  Ok(resolved)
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
      addrs = resolve_host_addrs(req.host(), req.port()).await?;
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
    buf.with_read_buffers(|src, dst| src.take().filter(|b| !b.is_empty()).into_iter().for_each(|b| if dst.is_empty() { *dst = b } else { dst.extend_from_slice(&b) }));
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
pub(super) fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, cfg: SharedCfg, connect_timeout_ms: Option<u64>, with_tls: bool, http_version: HttpVersionPolicy, trailers: (TrailerRegistry, Option<PendingReqTrailers>),
) -> Client {
  #[cfg(not(feature = "tls"))]
  let _ = (tls, with_tls);
  let (registry, req_trailers) = trailers;
  let b = Client::builder();
  let b = if http_version == HttpVersionPolicy::Http2PriorKnowledge {
    if req_trailers.is_none() {
      b.connector(TimeoutConnector(H2PriorKnowledgeConnector(conn.clone()), connect_timeout_ms))
    } else {
      let plain = TrailerWireConnector { inner: conn.clone(), registry: registry.clone(), req_trailers: req_trailers.clone() };
      b.connector(TimeoutConnector(H2PriorKnowledgeConnector(plain), connect_timeout_ms))
    }
  } else {
    let plain = TrailerWireConnector { inner: conn.clone(), registry: registry.clone(), req_trailers: req_trailers.clone() };
    b.connector(TimeoutConnector(plain, connect_timeout_ms))
  };
  #[cfg(feature = "tls")]
  let b = if with_tls {
    let base_tls = TlsConnector::from(Arc::clone(tls)).connector(conn);
    if matches!(http_version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge) {
      if req_trailers.is_none() {
        b.tls_connector(TimeoutConnector(RequireHttp2Connector(base_tls), connect_timeout_ms))
      } else {
        let tls_conn = TrailerWireConnector { inner: base_tls, registry, req_trailers };
        b.tls_connector(TimeoutConnector(RequireHttp2Connector(tls_conn), connect_timeout_ms))
      }
    } else {
      let tls_conn = TrailerWireConnector { inner: base_tls, registry, req_trailers };
      b.tls_connector(TimeoutConnector(tls_conn, connect_timeout_ms))
    }
  } else {
    b
  };
  b.build(cfg)
}
