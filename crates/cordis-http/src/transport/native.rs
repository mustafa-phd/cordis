use super::proxy_wire::{HttpProxyConnector, ProxyBase, ProxyConnectConnector, TlsArg, WireTypedError, conn_err, typed_conn_err};
use super::{FetchFuture, FetchInit, HttpTransport};
use crate::body::{HttpResponse, HttpVersion, RequestBody, ResponseBody, bytes_to_native, native_to_bytes};
use crate::lru::LruCache;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, SsrfError, is_blocked_ip};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_for_version, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::{DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, HttpVersionPolicy, duration_to_ms};
use crate::{AsciiStr, error::HttpError, error::HttpErrorCode, headers::HttpHeaders, url::sanitize_parsed_url, url::sanitize_parsed_url_owned};
use cordis_core::AbortSignal;
use futures_util::{FutureExt, StreamExt, future, stream, stream::FuturesUnordered};
use ntex::client::{Client, ClientConfig, error::ClientError, error::ConnectError as ClientConnectError};
use ntex::connect::{Connect, ConnectError};
use ntex::error::ErrorDiagnostic;
use ntex::http::error::{DecodeError, PayloadError};
use ntex::http::{Method, header::CONNECTION, header::CONTENT_LENGTH, header::HOST, header::HeaderValue, header::PROXY_AUTHORIZATION, header::TRANSFER_ENCODING};
use ntex::io::{Base, Filter, FilterBuf, FilterLayer, Io, IoConfig, Layer, types::HttpProtocol};
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
use ntex::{Error as NtexError, SharedCfg, service::Ctx, service::Service, time::Millis, time::Seconds, time::timeout, util::Bytes as NtexBytes};
#[cfg(feature = "tls")]
use rustls::ClientConfig as RustlsClientConfig;
use std::{
  cell::Cell, cell::RefCell, collections::BinaryHeap, collections::HashMap, collections::hash_map::RandomState, future::Future, hash::BuildHasher, hash::Hash, hash::Hasher, io, net::IpAddr,
  net::SocketAddr, net::ToSocketAddrs, pin::Pin, rc::Rc, sync::Arc, sync::Mutex, sync::OnceLock, sync::atomic::AtomicBool, sync::atomic::AtomicUsize, sync::atomic::Ordering, thread::JoinHandle,
  time::Duration, time::Instant,
};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use url::Url;
const INLINE_BODY_LIMIT: usize = 64 * 1024;
const AUTHORITY_TARGET_CAP: usize = 4096;
pub(crate) const DEFAULT_WORKER_QUEUE_CAPACITY: usize = 1024;
pub(crate) const DEFAULT_MAX_IN_FLIGHT_PER_WORKER: usize = 256;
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
type PreconnectMap = Rc<RefCell<HashMap<SocketAddr, Vec<(u64, Io<Base>)>>>>;
struct PreconnectGuard(PreconnectMap, SocketAddr, u64);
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
fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
  HttpError::network(m, u, r, None)
}
fn coded_err(code: HttpErrorCode, m: &str, u: &str, r: impl Into<String>) -> HttpError {
  HttpError::with_code(code, m, u, r, None)
}
#[cfg(feature = "tls")]
fn classify_rustls_error(err: &rustls::Error) -> HttpErrorCode {
  use rustls::AlertDescription as A;
  match err {
    rustls::Error::InvalidCertificate(_)
    | rustls::Error::NoCertificatesPresented
    | rustls::Error::InvalidCertRevocationList(_)
    | rustls::Error::AlertReceived(
      A::BadCertificate
      | A::UnsupportedCertificate
      | A::CertificateRevoked
      | A::CertificateExpired
      | A::CertificateUnknown
      | A::UnknownCA
      | A::BadCertificateStatusResponse
      | A::BadCertificateHashValue
      | A::CertificateRequired,
    ) => HttpErrorCode::TlsCertificateError,
    _ => HttpErrorCode::TlsProtocolError,
  }
}
fn classify_decode_error(err: &DecodeError) -> HttpErrorCode {
  match err {
    DecodeError::MaxHeaders | DecodeError::TooLarge(_) | DecodeError::StartLineTooLong(_) => HttpErrorCode::HeaderSectionTooLarge,
    _ => HttpErrorCode::ProtocolError,
  }
}
fn classify_io_error(io_e: &io::Error, method: &str, url: &str, timeout_ms: Option<u64>) -> HttpError {
  if io_e.kind() == io::ErrorKind::TimedOut {
    return HttpError::timeout(method, url, timeout_ms.unwrap_or(0));
  }
  if io_e.kind() == io::ErrorKind::ConnectionRefused {
    return coded_err(HttpErrorCode::ConnectionRefused, method, url, io_e.to_string());
  }
  if let Some(inner) = io_e.get_ref() {
    if let Some(http_err) = inner.downcast_ref::<HttpError>() {
      return http_err.clone();
    }
    if let Some(wire) = inner.downcast_ref::<WireTypedError>() {
      return match wire.code {
        HttpErrorCode::PolicyDenied => HttpError::policy_denied(wire.msg.as_ref()),
        code => coded_err(code, method, url, wire.msg.as_ref()),
      };
    }
    #[cfg(feature = "tls")]
    if let Some(tls_err) = inner.downcast_ref::<rustls::Error>() {
      return coded_err(classify_rustls_error(tls_err), method, url, io_e.to_string());
    }
  }
  net_err(method, url, io_e.to_string())
}
fn classify_ssrf_error(err: &SsrfError, method: &str, url: &str, proxy: bool) -> HttpError {
  let reason = err.sanitized_reason();
  match err {
    SsrfError::DnsResolutionFailed { .. } => coded_err(HttpErrorCode::DnsError, method, url, if proxy { format!("proxy {reason}") } else { reason }),
    SsrfError::InvalidUrl | SsrfError::BlockedHostname { .. } | SsrfError::BlockedIp { .. } => {
      HttpError::policy_denied(if proxy { format!("{SSRF_BLOCKED_PREFIX} proxy {reason}") } else { format!("{SSRF_BLOCKED_PREFIX} {reason}") })
    }
  }
}
fn classify_client_error(err: &ClientError, method: &str, url: &str, req_timeout: Option<u64>, connect_timeout: Option<u64>) -> HttpError {
  match err {
    ClientError::Timeout => HttpError::timeout(method, url, req_timeout.unwrap_or(0)),
    ClientError::Url(_) => HttpError::invalid_url(err.to_string()),
    ClientError::Connect(ClientConnectError::Resolver(io_e)) => match io_e.kind() {
      io::ErrorKind::TimedOut => HttpError::timeout(method, url, connect_timeout.unwrap_or(0)),
      _ => coded_err(HttpErrorCode::DnsError, method, url, io_e.to_string()),
    },
    ClientError::Connect(ClientConnectError::NoRecords | ClientConnectError::Unresolved) => coded_err(HttpErrorCode::DnsError, method, url, err.to_string()),
    ClientError::Connect(ClientConnectError::SslIsNotSupported | ClientConnectError::InvalidInput) => HttpError::config_error(err.to_string()),
    ClientError::Connect(ClientConnectError::Disconnected(Some(io_e))) => classify_io_error(io_e, method, url, connect_timeout),
    ClientError::Connect(ClientConnectError::Disconnected(None)) => net_err(method, url, err.to_string()),
    ClientError::Send(io_e) => classify_io_error(io_e, method, url, req_timeout),
    ClientError::Request(_) | ClientError::Http(_) => coded_err(HttpErrorCode::ProtocolError, method, url, err.to_string()),
    ClientError::Response(dec_e) => coded_err(classify_decode_error(dec_e), method, url, err.to_string()),
    ClientError::H2(h2_e) => {
      let code = if h2_e.signature() == "h2-oper-HeaderListTooLarge" { HttpErrorCode::HeaderSectionTooLarge } else { HttpErrorCode::ProtocolError };
      coded_err(code, method, url, err.to_string())
    }
    ClientError::Error(inner) => {
      if let Some(http_err) = inner.downcast_ref::<HttpError>() {
        http_err.clone()
      } else if let Some(io_e) = inner.downcast_ref::<io::Error>() {
        classify_io_error(io_e, method, url, req_timeout)
      } else {
        net_err(method, url, err.to_string())
      }
    }
  }
}
fn classify_payload_error(err: &PayloadError, method: &str, url: &str, body_timeout: Option<u64>) -> HttpError {
  match err {
    PayloadError::Overflow => HttpError::response_body_too_large("response body exceeded max_body_bytes"),
    PayloadError::Decode(dec_e) => coded_err(classify_decode_error(dec_e), method, url, err.to_string()),
    PayloadError::Http2Payload(_) | PayloadError::EncodingCorrupted | PayloadError::UnknownLength => coded_err(HttpErrorCode::ProtocolError, method, url, err.to_string()),
    PayloadError::Io(io_e) | PayloadError::Incomplete(Some(io_e)) => classify_io_error(io_e, method, url, body_timeout),
    PayloadError::Incomplete(None) | PayloadError::AlreadyTaken => net_err(method, url, err.to_string()),
  }
}
fn join_handles(hs: Vec<JoinHandle<()>>) {
  hs.into_iter().for_each(|h| drop(h.join()))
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
struct HappyEyeballsConnector {
  block_private_ips: bool,
  allow_loopback: bool,
  preconnected: PreconnectMap,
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
      let (raw_host, port) = (req.host(), req.port());
      let trimmed_host = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw_host);
      if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        addrs.push(SocketAddr::new(ip, port));
      } else {
        let host = trimmed_host.to_owned();
        let resolved = ntex::rt::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(|it| it.collect::<Vec<_>>()))
          .await
          .map_err(|e| NtexError::from(ConnectError::Resolver(io::Error::other(e))))?
          .map_err(|e| NtexError::from(ConnectError::Resolver(e)))?;
        ensure!(!resolved.is_empty(), NtexError::from(ConnectError::NoRecords));
        addrs = resolved;
      }
    }
    if addrs.len() == 1 {
      let addr = addrs[0];
      let pre = {
        let mut map = self.preconnected.borrow_mut();
        let item = map.get_mut(&addr).and_then(Vec::pop);
        if map.get(&addr).is_some_and(Vec::is_empty) {
          map.remove(&addr);
        }
        item
      };
      if let Some((_, io)) = pre {
        return Ok(io);
      }
      return ntex::rt::tcp_connect(addr, ctx.st().clone()).await.map_err(|e| NtexError::from(ConnectError::Io(e)));
    }
    let ordered = interleave_addrs(addrs);
    let cfg = ctx.st().clone();
    happy_eyeballs_race(&ordered, HAPPY_EYEBALLS_DELAY, |a| ntex::rt::tcp_connect(a, cfg.clone()), || io::Error::other("no addresses"))
      .await
      .map(|(_, io)| io)
      .map_err(|e| NtexError::from(ConnectError::Io(e)))
  }
}
#[cfg(unix)]
#[derive(Clone)]
struct UnixSocketConnector {
  path: String,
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
fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, cfg: SharedCfg, connect_timeout_ms: Option<u64>, with_tls: bool, http_version: HttpVersionPolicy,
) -> Client {
  #[cfg(not(feature = "tls"))]
  let _ = (tls, with_tls);
  let b = Client::builder();
  let b = if http_version == HttpVersionPolicy::Http2PriorKnowledge {
    b.connector(TimeoutConnector(H2PriorKnowledgeConnector(conn.clone()), connect_timeout_ms))
  } else {
    b.connector(TimeoutConnector(conn.clone(), connect_timeout_ms))
  };
  #[cfg(feature = "tls")]
  let b = if with_tls {
    let tls_conn = TlsConnector::from(Arc::clone(tls)).connector(conn);
    if matches!(http_version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge) {
      b.tls_connector(TimeoutConnector(RequireHttp2Connector(tls_conn), connect_timeout_ms))
    } else {
      b.tls_connector(TimeoutConnector(tls_conn, connect_timeout_ms))
    }
  } else {
    b
  };
  b.build(cfg)
}
#[allow(clippy::large_enum_variant)]
enum WorkerCmd {
  Fetch { url: Url, init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
  Shutdown,
}
#[derive(Clone)]
pub struct NtexTransportConfig {
  pub workers: usize,
  pub worker_queue_capacity: usize,
  pub max_in_flight_per_worker: usize,
  pub pool_limit: usize,
  pub pool_idle_timeout: Duration,
  pub pool_max_idle_per_host: usize,
  pub tls: Option<HttpTlsConfig>,
  pub dns_cache: Option<SsrfDnsCache>,
  pub pin_ttl: Duration,
}
impl Default for NtexTransportConfig {
  fn default() -> Self {
    let (pool_idle_timeout, pin_ttl) = (Duration::from_millis(DEFAULT_POOL_IDLE_TIMEOUT_MS), Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS));
    Self {
      workers: 2,
      worker_queue_capacity: DEFAULT_WORKER_QUEUE_CAPACITY,
      max_in_flight_per_worker: DEFAULT_MAX_IN_FLIGHT_PER_WORKER,
      pool_limit: 64,
      pool_idle_timeout,
      pool_max_idle_per_host: DEFAULT_POOL_MAX_IDLE_PER_HOST,
      tls: None,
      dns_cache: None,
      pin_ttl,
    }
  }
}
impl NtexTransportConfig {
  default_new!();
  value_setters!(workers: usize, worker_queue_capacity: usize, max_in_flight_per_worker: usize, pool_limit: usize, pool_idle_timeout: Duration, pool_max_idle_per_host: usize, pin_ttl: Duration);
  option_setters!(tls: HttpTlsConfig, dns_cache: SsrfDnsCache);
}
pub struct NtexHttpTransport {
  cfg: NtexTransportConfig,
  worker_count: usize,
  workers: OnceLock<Vec<mpsc::Sender<WorkerCmd>>>,
  handles: Mutex<Vec<JoinHandle<()>>>,
  next_worker: AtomicUsize,
  worker_hasher: RandomState,
  closed: Arc<AtomicBool>,
  shutdown_notify: Arc<Notify>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
  #[cfg(feature = "tls")]
  default_tls: Option<Arc<RustlsClientConfig>>,
}
impl Default for NtexHttpTransport {
  fn default() -> Self {
    Self::new()
  }
}
macro_rules! tls_stat {
  ($($m:ident => $f:ident : $t:ty),*) => {
    $(#[cfg(feature = "tls")] pub fn $m(&self) -> $t { $f() } #[cfg(not(feature = "tls"))] pub fn $m(&self) -> $t { 0 })*
  };
}
impl NtexHttpTransport {
  pub fn thread_count(&self) -> usize {
    self.workers.get().map_or(0, Vec::len)
  }
  pub fn is_closed(&self) -> bool {
    self.closed.load(Ordering::Acquire)
  }
  tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);
  pub fn new() -> Self {
    let cfg = NtexTransportConfig::default();
    Self::with_config(cfg.clone()).unwrap_or_else(|_| Self::make(cfg, 0, true, SsrfDnsCache::new(), Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS), None))
  }
  fn make(cfg: NtexTransportConfig, worker_count: usize, closed: bool, dns: SsrfDnsCache, pin_ttl: Duration, default_tls: Option<TlsArg>) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = default_tls;
    let (workers, handles, next_worker, worker_hasher, closed, shutdown_notify) =
      (OnceLock::new(), Mutex::new(Vec::new()), AtomicUsize::new(0), RandomState::new(), Arc::new(AtomicBool::new(closed)), Arc::new(Notify::new()));
    #[cfg(feature = "tls")]
    return Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, pin_ttl, default_tls };
    #[cfg(not(feature = "tls"))]
    Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, pin_ttl }
  }
  pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
    #[cfg(not(feature = "tls"))]
    let default_tls = (ensure!(cfg.tls.is_none(), HttpError::config_error("TLS support is disabled; enable the `tls` feature")), None).1;
    #[cfg(feature = "tls")]
    let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.clone().unwrap_or_default())?);
    let (dns, pin_ttl) = match &cfg.dns_cache {
      Some(d) => (d.clone(), cfg.pin_ttl.min(d.ttl())),
      None => (SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }), cfg.pin_ttl),
    };
    let wc = cfg.workers.max(1);
    Ok(Self::make(cfg, wc, false, dns, pin_ttl, default_tls))
  }
  fn ensure_workers(&self) -> Result<&[mpsc::Sender<WorkerCmd>], String> {
    if let Some(ws) = self.workers.get() {
      return Ok(ws);
    }
    let mut handles = self.handles.lock().map_err(|_| "worker lock poisoned".to_owned())?;
    if let Some(ws) = self.workers.get() {
      return Ok(ws);
    }
    ensure!(!self.is_closed() && self.worker_count > 0, "transport closed".to_owned());
    let (queue_cap, max_in_flight) = (self.cfg.worker_queue_capacity.max(1), self.cfg.max_in_flight_per_worker.max(1));
    let mut senders = Vec::with_capacity(self.worker_count);
    for i in 0..self.worker_count {
      let (tx, mut rx) = mpsc::channel::<WorkerCmd>(queue_cap);
      let (dns, max_pool, pin_ttl, pool_idle_timeout, pool_max_idle_per_host) = (self.dns.clone(), self.cfg.pool_limit, self.pin_ttl, self.cfg.pool_idle_timeout, self.cfg.pool_max_idle_per_host);
      let (closed, shutdown_notify) = (Arc::clone(&self.closed), Arc::clone(&self.shutdown_notify));
      let h = std::thread::Builder::new()
        .name(format!("cordis-http-{i}"))
        .spawn(move || {
          ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
            let (pool, authority_targets) = (Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))), Rc::new(RefCell::new(AuthorityTargets::default())));
            let (preconnected, next_ticket) = (Rc::new(RefCell::new(HashMap::new())), Rc::new(Cell::new(0u64)));
            let race_io_cfg = SharedCfg::new("cordis-http-race").add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
            let env = WorkerEnv { pool, authority_targets, preconnected, next_ticket, race_io_cfg, dns, pin_ttl, pool_idle_timeout, pool_max_idle_per_host };
            let sem = Arc::new(Semaphore::new(max_in_flight));
            loop {
              let shut = shutdown_notify.notified();
              tokio::pin!(shut);
              shut.as_mut().enable();
              if closed.load(Ordering::Acquire) {
                break;
              }
              let permit = match crate::select_either(Arc::clone(&sem).acquire_owned(), shut.as_mut()).await {
                Ok(Ok(p)) => p,
                _ => break,
              };
              let shut2 = shutdown_notify.notified();
              tokio::pin!(shut2);
              shut2.as_mut().enable();
              if closed.load(Ordering::Acquire) {
                drop(permit);
                break;
              }
              let cmd = match crate::select_either(rx.recv(), shut2.as_mut()).await {
                Ok(Some(cmd)) => cmd,
                _ => {
                  drop(permit);
                  break;
                }
              };
              match cmd {
                WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
                  if !reply.is_closed() {
                    let env_cl = env.clone();
                    drop(ntex::rt::spawn(async move {
                      let _permit = permit;
                      execute_fetch(env_cl, url, init, tls, tls_digest, reply).await;
                    }));
                  }
                }
                WorkerCmd::Shutdown => break,
              }
            }
            env.pool.borrow_mut().drain_all();
            *env.authority_targets.borrow_mut() = AuthorityTargets::default();
            env.preconnected.borrow_mut().clear();
          });
        })
        .map_err(|e| {
          self.closed.store(true, Ordering::Release);
          self.shutdown_notify.notify_waiters();
          senders.iter().for_each(|s: &mpsc::Sender<WorkerCmd>| drop(s.try_send(WorkerCmd::Shutdown)));
          join_handles(std::mem::take(&mut *handles));
          format!("spawn worker: {e}")
        })?;
      handles.push(h);
      senders.push(tx);
    }
    let _ = self.workers.set(senders);
    Ok(self.workers.get().map_or(&[], Vec::as_slice))
  }
  fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
    let mut handles = self.handles.lock().ok();
    if !self.closed.swap(true, Ordering::AcqRel) {
      self.shutdown_notify.notify_waiters();
      if let Some(ws) = self.workers.get() {
        ws.iter().for_each(|tx| drop(tx.try_send(WorkerCmd::Shutdown)));
      }
    }
    handles.as_mut().map_or_default(|g| std::mem::take(&mut **g))
  }
}
impl Drop for NtexHttpTransport {
  fn drop(&mut self) {
    let hs = self.initiate_shutdown();
    bail_if!(hs.is_empty());
    if let Ok(rt) = tokio::runtime::Handle::try_current() { drop(rt.spawn_blocking(move || join_handles(hs))) } else { join_handles(hs) }
  }
}
impl HttpTransport for NtexHttpTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    type PrepOk<'a> = (&'a [mpsc::Sender<WorkerCmd>], TlsArg, Option<[u8; 32]>);
    let prep = (|| -> Result<PrepOk<'_>, HttpError> {
      ensure!(!self.is_closed() && self.worker_count > 0, net_err(&init.method, url.as_str(), "transport closed"));
      crate::client::check_abort(init.signal.as_ref())?;
      #[cfg(feature = "tls")]
      let (tls, tls_digest) = match (init.tls.as_deref(), init.http_version) {
        (None, HttpVersionPolicy::Auto) => (Arc::clone(self.default_tls.as_ref().ok_or_else(|| net_err(&init.method, url.as_str(), "transport closed"))?), None),
        (None, ver) => {
          static DEFAULT_TLS_CFG: OnceLock<HttpTlsConfig> = OnceLock::new();
          let cfg = self.cfg.tls.as_ref().unwrap_or_else(|| DEFAULT_TLS_CFG.get_or_init(HttpTlsConfig::default));
          cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, _)| (b, None))?
        }
        (Some(cfg), ver) => cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, d)| (b, Some(d)))?,
      };
      #[cfg(not(feature = "tls"))]
      let (tls, tls_digest) = {
        ensure!(!url.scheme().eq_ignore_ascii_case("https"), HttpError::config_error("HTTPS requests require the `tls` feature"));
        ensure!(!init.proxy.as_ref().is_some_and(|p| p.is_https), HttpError::config_error("HTTPS proxies require the `tls` feature"));
        ensure!(init.tls.is_none(), HttpError::config_error("custom TLS configuration requires the `tls` feature"));
        ((), None)
      };
      let ws = self.ensure_workers().map_err(|r| net_err(&init.method, url.as_str(), r))?;
      (ensure!(!ws.is_empty(), net_err(&init.method, url.as_str(), "worker unavailable")), Ok((ws, tls, tls_digest))).1
    })();
    let (workers, tls, tls_digest) = match prep {
      Ok(v) => v,
      Err(e) => return Box::pin(async move { Err(e) }),
    };
    let ((tx, rx), n) = (oneshot::channel(), workers.len());
    let slot = if n <= 1 {
      0
    } else if init.proxy.is_none() && init.unix_socket.is_none() && url.host_str().is_none() {
      self.next_worker.fetch_add(1, Ordering::Relaxed) % n
    } else {
      let mut h = self.worker_hasher.build_hasher();
      init.unix_socket.as_deref().into_iter().for_each(|p| p.hash(&mut h));
      init.proxy.as_ref().into_iter().for_each(|p| ((p.is_https, p.port).hash(&mut h), crate::hash_ascii_lower(&p.host, &mut h)).1);
      crate::hash_ascii_lower(url.scheme(), &mut h);
      url.host_str().into_iter().for_each(|host| crate::hash_ascii_lower(host, &mut h));
      url.port_or_known_default().unwrap_or(0).hash(&mut h);
      (h.finish() as usize) % n
    };
    let signal = init.signal.clone();
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let method_for_err = (signal.is_some() || req_timeout.is_some()).then(|| init.method.clone());
    let url_for_err = req_timeout.map(|_| sanitize_parsed_url(&url));
    let worker_tx = workers[slot].clone();
    async fn race_caller<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
      let timed = async { if let Some((dur, ms)) = to_spec { tokio::time::timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)) } else { Ok(fut.await) } };
      let Some(s) = sig else { return timed.await };
      crate::select_either(timed, s.aborted_with_reason()).await.unwrap_or_else(|r| Err(HttpError::aborted(r)))
    }
    match worker_tx.try_send(WorkerCmd::Fetch { url, init, tls, tls_digest, reply: tx }) {
      Ok(()) => {
        if signal.is_none() && req_timeout.is_none() {
          Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
        } else {
          let to_spec = req_timeout.map(|ms| (Duration::from_millis(ms), ms));
          Box::pin(async move {
            let m = method_for_err.as_deref().unwrap_or("GET");
            let u = url_for_err.as_deref().unwrap_or("");
            race_caller(rx, to_spec, signal.as_ref(), m, u).await?.unwrap_or_else(|_| Err(net_err(m, u, "worker dropped reply")))
          })
        }
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Fetch { url, init, .. })) => Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) }),
      Err(mpsc::error::TrySendError::Full(cmd)) => {
        let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
        let m_owned = method_for_err.unwrap_or_else(|| match &cmd {
          WorkerCmd::Fetch { init, .. } => init.method.clone(),
          WorkerCmd::Shutdown => std::borrow::Cow::Borrowed("GET"),
        });
        let u_owned = url_for_err.unwrap_or_else(|| match &cmd {
          WorkerCmd::Fetch { url, .. } => sanitize_parsed_url(url),
          WorkerCmd::Shutdown => String::new(),
        });
        Box::pin(async move {
          let rem_to = || -> Result<Option<(Duration, u64)>, HttpError> {
            let Some((dl, ms)) = headers_dl.zip(req_timeout) else { return Ok(None) };
            dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(m_owned.as_ref(), &u_owned, ms))
          };
          race_caller(worker_tx.send(cmd), rem_to()?, signal.as_ref(), &m_owned, &u_owned).await?.map_err(|_| net_err(&m_owned, &u_owned, "worker unavailable"))?;
          race_caller(rx, rem_to()?, signal.as_ref(), &m_owned, &u_owned).await?.unwrap_or_else(|_| Err(net_err(&m_owned, &u_owned, "worker dropped reply")))
        })
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Shutdown)) => Box::pin(async move { Err(net_err("GET", "", "worker unavailable")) }),
    }
  }
  fn close(&self) {
    join_handles(self.initiate_shutdown())
  }
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let hs = self.initiate_shutdown();
    Box::pin(async move { drop(tokio::task::spawn_blocking(move || join_handles(hs)).await) })
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PoolKeyBase(Option<[u8; 32]>, HttpVersionPolicy, bool, u16, usize, bool, bool, Option<u64>, u64);
type PoolTarget<S> = Option<(bool, bool, S, u16, Option<SocketAddr>, Option<[u8; 32]>)>;
type PoolIsolation = Option<Option<SocketAddr>>;
#[derive(Debug, Clone)]
struct ClientPoolKey(PoolKeyBase, PoolTarget<String>, PoolIsolation, Option<String>);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientPoolKeyRef<'a>(PoolKeyBase, PoolTarget<AsciiStr<'a>>, PoolIsolation, Option<&'a str>);
impl ClientPoolKeyRef<'_> {
  fn to_owned(self) -> ClientPoolKey {
    ClientPoolKey(self.0, self.1.map(|(a, b, h, p, pa, au)| (a, b, h.0.to_ascii_lowercase(), p, pa, au)), self.2, self.3.map(str::to_owned))
  }
}
impl ClientPoolKey {
  fn as_ref(&self) -> ClientPoolKeyRef<'_> {
    ClientPoolKeyRef(self.0, self.1.as_ref().map(|(a, b, h, p, pa, au)| (*a, *b, AsciiStr(h.as_str()), *p, *pa, *au)), self.2, self.3.as_deref())
  }
}
impl_key_lookup!(ClientPoolLookup, as_pool_ref, ClientPoolKey, ClientPoolKeyRef<'_>);
#[derive(Debug, Clone)]
struct AuthorityKey(ClientPoolKey, bool, String, u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AuthorityKeyRef<'a>(ClientPoolKeyRef<'a>, bool, AsciiStr<'a>, u16);
impl AuthorityKeyRef<'_> {
  fn to_owned(self) -> AuthorityKey {
    AuthorityKey(self.0.to_owned(), self.1, self.2.0.to_ascii_lowercase(), self.3)
  }
}
impl AuthorityKey {
  fn as_ref(&self) -> AuthorityKeyRef<'_> {
    AuthorityKeyRef(self.0.as_ref(), self.1, AsciiStr(self.2.as_str()), self.3)
  }
}
impl_key_lookup!(AuthorityLookup, as_auth_ref, AuthorityKey, AuthorityKeyRef<'_>);
#[derive(Clone, PartialEq, Eq, Hash)]
struct SharedAuthorityKey(Arc<AuthorityKey>);
impl<'a> std::borrow::Borrow<dyn AuthorityLookup + 'a> for SharedAuthorityKey {
  fn borrow(&self) -> &(dyn AuthorityLookup + 'a) {
    &*self.0
  }
}
struct ExpiryEntry(std::cmp::Reverse<(Instant, u64)>, SharedAuthorityKey);
impl PartialEq for ExpiryEntry {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}
impl Eq for ExpiryEntry {}
impl PartialOrd for ExpiryEntry {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}
impl Ord for ExpiryEntry {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    self.0.cmp(&other.0)
  }
}
struct AuthorityTargets {
  cap: usize,
  seq: u64,
  entries: HashMap<SharedAuthorityKey, (Option<SocketAddr>, Instant, u64, SharedAuthorityKey)>,
  expiries: BinaryHeap<ExpiryEntry>,
}
impl Default for AuthorityTargets {
  fn default() -> Self {
    Self::with_capacity(AUTHORITY_TARGET_CAP)
  }
}
impl AuthorityTargets {
  fn with_capacity(cap: usize) -> Self {
    Self { cap: cap.max(1), seq: 0, entries: HashMap::new(), expiries: BinaryHeap::new() }
  }
  fn compact_if_needed(&mut self) {
    if self.expiries.len() > self.cap.saturating_mul(2) {
      self.expiries.retain(|e| self.entries.get(&e.1).is_some_and(|cur| cur.2 == (e.0).0.1));
    }
  }
  fn warm_addr(&self, key: AuthorityKeyRef<'_>, candidates: &[SocketAddr]) -> Option<SocketAddr> {
    let now = Instant::now();
    self.entries.get(&key as &dyn AuthorityLookup).and_then(|(e_addr, exp, _, _)| (*exp > now).then_some(*e_addr).flatten()).filter(|a| candidates.contains(a))
  }
  fn resolve(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration) -> PoolIsolation {
    self.resolve_at(key, addr, lifetime, Instant::now())
  }
  fn resolve_at(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration, now: Instant) -> PoolIsolation {
    let new_exp = now + lifetime;
    if let Some((e_addr, exp, entry_seq, shared)) = self.entries.get_mut(&key as &dyn AuthorityLookup) {
      bail_if!(*e_addr != addr && *exp > now, Some(addr));
      self.seq = self.seq.wrapping_add(1);
      let seq = self.seq;
      (*e_addr, *exp, *entry_seq) = (addr, new_exp, seq);
      let cloned = shared.clone();
      self.expiries.push(ExpiryEntry(std::cmp::Reverse((new_exp, seq)), cloned));
      self.compact_if_needed();
      return None;
    }
    if self.entries.len() >= self.cap {
      while let Some(top) = self.expiries.peek() {
        match self.entries.get(&top.1) {
          Some(cur) if cur.2 != (top.0).0.1 => {
            self.expiries.pop();
          }
          None => {
            self.expiries.pop();
          }
          Some(cur) if cur.1 <= now => {
            if let Some(evicted) = self.expiries.pop() {
              self.entries.remove(&evicted.1);
            }
            if self.entries.len() < self.cap {
              break;
            }
          }
          Some(_) => break,
        }
      }
      bail_if!(self.entries.len() >= self.cap, Some(addr));
    }
    self.seq = self.seq.wrapping_add(1);
    let seq = self.seq;
    let shared = SharedAuthorityKey(Arc::new(key.to_owned()));
    self.expiries.push(ExpiryEntry(std::cmp::Reverse((new_exp, seq)), shared.clone()));
    self.entries.insert(shared.clone(), (addr, new_exp, seq, shared));
    self.compact_if_needed();
    None
  }
}
#[derive(Clone)]
struct WorkerEnv {
  pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
  authority_targets: Rc<RefCell<AuthorityTargets>>,
  preconnected: PreconnectMap,
  next_ticket: Rc<Cell<u64>>,
  race_io_cfg: SharedCfg,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
  pool_idle_timeout: Duration,
  pool_max_idle_per_host: usize,
}
async fn race_body_cancel<T>(
  fut: impl Future<Output = T>, abort_fut: &mut Option<Pin<Box<dyn Future<Output = String> + Send>>>, body_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>, bt: Option<u64>, method: &str, url: &str,
) -> Result<T, HttpError> {
  futures_util::pin_mut!(fut);
  future::poll_fn(|cx| match (abort_fut.as_mut().map(|ab| ab.as_mut().poll(cx)), body_sleep.as_mut().is_some_and(|sl| sl.as_mut().poll(cx).is_ready())) {
    (Some(std::task::Poll::Ready(r)), _) => std::task::Poll::Ready(Err(HttpError::aborted(r))),
    (_, true) => std::task::Poll::Ready(Err(HttpError::timeout(method, url, bt.unwrap_or(0)))),
    _ => fut.as_mut().poll(cx).map(Ok),
  })
  .await
}
async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
  let timed = async { if let Some((dur, ms)) = to_spec { timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)) } else { Ok(fut.await) } };
  let Some(s) = sig else { return timed.await };
  crate::select_either(timed, s.aborted_with_reason()).await.unwrap_or_else(|r| Err(HttpError::aborted(r)))
}
fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg) -> Client {
  let mut pool = env.pool.borrow_mut();
  pool.get(&key as &dyn ClientPoolLookup).cloned().unwrap_or_else(|| {
    let PoolKeyBase(_, http_version, no_ka, idle_secs, max_idle_per_host, bp, lb, connect_to, _) = key.0;
    let lt = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
    let cfg = |a, b| {
      let ka = if no_ka { 0 } else { lt.map_or(idle_secs, |l| idle_secs.min(l)) };
      let mut c = ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(Seconds(ka)).set_h2_keepalive(Seconds(ka));
      if !no_ka {
        c = lt.into_iter().fold(c.set_h1_connection_limit(max_idle_per_host).set_h2_connection_limit(max_idle_per_host), |c, l| c.set_h1_lifetime(Seconds(l)).set_h2_lifetime(Seconds(l)));
      }
      SharedCfg::new(if no_ka { a } else { b }).add(c).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
    };
    let pbase = |p: &crate::proxy::ResolvedProxy, ph, pa| ProxyBase::new(p.host.clone(), p.port, pa, bp, ph, tls);
    let client = match (key.3, key.1, &init.proxy) {
      #[cfg(unix)]
      (Some(uds_path), _, _) => build_ntex_client(UnixSocketConnector { path: uds_path.to_owned() }, tls, cfg("cordis-http-uds-noka", "cordis-http-uds"), connect_to, true, http_version),
      (_, Some((true, ph, _, _, pa, _)), Some(p)) => {
        let conn = ProxyConnectConnector { base: pbase(p, ph, pa), auth: p.authorization.clone().map(zeroize::Zeroizing::new), sanitized: p.sanitized_url.clone() };
        build_ntex_client(conn, tls, cfg("cordis-http-proxy-connect-noka", "cordis-http-proxy-connect"), connect_to, true, http_version)
      }
      (_, Some((false, ph, _, _, pa, _)), Some(p)) => {
        build_ntex_client(HttpProxyConnector(pbase(p, ph, pa)), tls, cfg("cordis-http-proxy-http-noka", "cordis-http-proxy-http"), connect_to, false, http_version)
      }
      _ => build_ntex_client(
        HappyEyeballsConnector { block_private_ips: bp, allow_loopback: lb, preconnected: Rc::clone(&env.preconnected) },
        tls,
        if bp { cfg("cordis-http-direct-ssrf-noka", "cordis-http-direct-ssrf") } else { cfg("cordis-http-direct-noka", "cordis-http-direct") },
        connect_to,
        true,
        http_version,
      ),
    };
    (pool.insert(key.to_owned(), client.clone()), client).1
  })
}
async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
  let head_fut = async {
    crate::client::check_abort(init.signal.as_ref())?;
    ensure!(
      matches!(url.scheme(), "http" | "https"),
      if init.block_private_ips {
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} disallowed target scheme"))
      } else {
        HttpError::config_error(format!("unsupported URL scheme '{}'", url.scheme()))
      }
    );
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    ensure!(!(init.http_version == HttpVersionPolicy::Http2Only && !is_https), HttpError::config_error("http2_only requires an https:// URL; use http2_prior_knowledge for cleartext h2c"));
    ensure!(
      !(init.http_version == HttpVersionPolicy::Http2PriorKnowledge && init.proxy.is_some() && !is_https),
      HttpError::config_error("http2_prior_knowledge is not supported through non-CONNECT HTTP proxies")
    );
    if let Some(uds) = &init.unix_socket {
      crate::settings::validate_unix_socket_path(uds, init.proxy.is_some()).map_err(HttpError::config_error)?;
      ensure!(
        !(init.block_private_ips && !init.allow_loopback),
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} unix_socket is blocked when block_private_ips is enabled without allow_loopback"))
      );
    }
    let ssrf_err = |m: &str| HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    let resolved_pinned = if init.unix_socket.is_some() {
      None
    } else if !init.block_private_ips {
      init.pinned_addrs.take()
    } else if let Some(addrs) = init.pinned_addrs.take() {
      ensure!(!addrs.is_empty(), ssrf_err("empty pinned address list"));
      (ensure!(!addrs.iter().any(|sa| is_blocked_ip(sa.ip(), init.allow_loopback)), ssrf_err("target resolves to a blocked IP address")), Some(addrs)).1
    } else {
      let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
      Some(
        env
          .dns
          .resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), init.allow_loopback)
          .await
          .map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), false))?,
      )
    };
    ensure!(!resolved_pinned.as_ref().is_some_and(Vec::is_empty), HttpError::with_code(HttpErrorCode::DnsError, init.method.as_ref(), &sanitize_parsed_url(&url), "no addresses", None));
    let resolved_proxy_addr = match (&init.proxy, init.block_private_ips) {
      (Some(p), true) => {
        env.dns.resolve_host_port_with_loopback(&p.host, p.port, init.allow_loopback).await.map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), true))?.into_iter().next()
      }
      _ => None,
    };
    if !init.headers.is_empty() {
      let map = init.headers.as_ntex();
      cordis_integrity::validate_authority_and_host(None, map.get_all(&HOST).map(|v| v.as_bytes())).map_err(|msg| HttpError::config_error(format!("invalid HTTP header 'host': {msg}")))?;
      let te = map.get_all(&TRANSFER_ENCODING).try_fold(0usize, |n, v| {
        let s = v.to_str().map_err(|_| HttpError::config_error("invalid Transfer-Encoding request header"))?;
        (ensure!(n == 0 && s.trim().eq_ignore_ascii_case("chunked"), HttpError::config_error("unsupported Transfer-Encoding request header")), Ok(n + 1)).1
      })?;
      let cl = map.get_all(&CONTENT_LENGTH).try_fold(0usize, |n, v| {
        let ok = v.to_str().is_ok_and(|s| cordis_integrity::parse_ascii_u64(s.as_bytes()).is_some());
        (ensure!(n == 0 && ok, HttpError::config_error(if n > 0 { "duplicate Content-Length request header" } else { "invalid Content-Length request header" })), Ok(n + 1)).1
      })?;
      ensure!(!(te > 0 && cl > 0), HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let wants_close = init.keep_alive == Some(false) || init.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let (eff_idle_ms, eff_max_idle) = (init.pool_idle_timeout.unwrap_or_else(|| duration_to_ms(env.pool_idle_timeout)), init.pool_max_idle_per_host.unwrap_or(env.pool_max_idle_per_host));
    let force_close = (init.block_private_ips && env.pin_ttl.is_zero()) || eff_idle_ms == 0 || eff_max_idle == 0;
    let no_ka = wants_close || force_close || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let (idle_secs, max_idle_per_host) = if no_ka { (0, 0) } else { (eff_idle_ms.div_ceil(1000).clamp(1, u16::MAX as u64) as u16, eff_max_idle) };
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let key_tls = if init.proxy.as_ref().is_some_and(|p| !is_https && !p.is_https) { None } else { tls_digest };
    let base = PoolKeyBase(
      key_tls,
      init.http_version,
      no_ka,
      idle_secs,
      max_idle_per_host,
      init.block_private_ips,
      init.allow_loopback,
      connect_timeout,
      if init.block_private_ips { env.dns.generation() } else { 0 },
    );
    let key_target = init.proxy.as_ref().map(|p| (is_https, p.is_https, AsciiStr(p.host.as_str()), p.port, resolved_proxy_addr, p.auth_digest()));
    let shared_pool_key = ClientPoolKeyRef(base, key_target, None, init.unix_socket.as_deref());
    let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.as_ntex().contains_key(&PROXY_AUTHORIZATION)).and_then(|p| p.authorization.as_deref());
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
    let (target_host, target_port) = (url.host_str().unwrap_or(""), url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }));
    let ka_lifetime =
      Duration::from_secs(if init.block_private_ips && !no_ka && !env.pin_ttl.is_zero() { env.pin_ttl.as_secs().clamp(1, u16::MAX as u64).min(u64::from(idle_secs)) } else { u64::from(idle_secs) });
    let send_once = |client: &Client, body: RequestBody, addr: Option<SocketAddr>, headers: Option<HttpHeaders>, fallback_headers: &HttpHeaders| {
      enum PreparedBody {
        Empty,
        Bytes(ntex::util::Bytes),
        Stream(crate::body::BoxByteStream),
        NativeStream(crate::body::BoxNativeByteStream),
      }
      let consumed_err = || {
        ClientError::Error(Rc::new(HttpError::new(
          "request stream body already consumed",
          Some(HttpErrorCode::ConfigError),
          None,
          Some(method.as_str().to_owned()),
          Some(sanitize_parsed_url(&url)),
          None,
          None,
        )))
      };
      let prepared = match body {
        RequestBody::Empty => Ok(PreparedBody::Empty),
        RequestBody::Bytes { data, .. } => Ok(PreparedBody::Bytes(bytes_to_native(data))),
        RequestBody::NativeBytes { data, .. } => Ok(PreparedBody::Bytes(data)),
        RequestBody::Stream { .. } => body.take_stream().map(PreparedBody::Stream).ok_or_else(consumed_err),
        RequestBody::NativeStream { .. } => body.take_native_stream().map(PreparedBody::NativeStream).ok_or_else(consumed_err),
      };
      let req = client.request(method.clone(), url.as_str());
      let req = if force_close { req.force_close() } else { req };
      let mut req = if let Some(a) = addr { req.address(a) } else { req };
      if let Some(h) = headers {
        h.write_owned_to_ntex(req.headers_mut());
      } else {
        fallback_headers.write_to_ntex(req.headers_mut());
      }
      proxy_auth.and_then(|a| HeaderValue::from_bytes(a.as_bytes()).ok()).into_iter().for_each(|hv| req.headers_mut().append(PROXY_AUTHORIZATION, hv));
      (init.keep_alive == Some(false) && !req.headers().contains_key(&CONNECTION)).then(|| req.headers_mut().append(CONNECTION, HeaderValue::from_static("close")));
      async move {
        match prepared? {
          PreparedBody::Empty => req.send().await,
          PreparedBody::Bytes(data) => req.send_body(data).await,
          PreparedBody::Stream(stream) => req.send_stream(stream.map(|r| r.map(bytes_to_native).map_err(io::Error::other))).await,
          PreparedBody::NativeStream(stream) => req.send_stream(stream.map(|r| r.map_err(io::Error::other))).await,
        }
      }
    };
    let mut resolved_pinned = resolved_pinned.map(interleave_addrs);
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || {
      let Some((dl, ms)) = headers_dl.zip(req_timeout) else { return Ok(None) };
      dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(init.method.as_ref(), &sanitize_parsed_url(&url), ms))
    };
    let mut _preconnect_guard = None;
    let auth_key = AuthorityKeyRef(shared_pool_key, is_https, AsciiStr(target_host), target_port);
    if init.proxy.is_none()
      && let Some(addrs) = resolved_pinned.as_ref().filter(|v| v.len() > 1)
    {
      let warm = (!no_ka && init.body.is_replayable()).then(|| env.authority_targets.borrow().warm_addr(auth_key, addrs)).flatten();
      if let Some(warm_addr) = warm {
        let mut reordered = Vec::with_capacity(addrs.len());
        reordered.push(warm_addr);
        reordered.extend(addrs.iter().copied().filter(|&a| a != warm_addr));
        resolved_pinned = Some(reordered);
      } else {
        let race_to = match (connect_timeout, remaining_to()?) {
          (Some(cms), Some((rem, hms))) => {
            let cd = Duration::from_millis(cms);
            Some(if cd <= rem { (cd, cms) } else { (rem, hms) })
          }
          (Some(cms), None) => Some((Duration::from_millis(cms), cms)),
          (None, rem) => rem,
        };
        let io_cfg = env.race_io_cfg.clone();
        let (win_addr, io) = run_with_timeout_and_abort(
          happy_eyeballs_race(addrs, HAPPY_EYEBALLS_DELAY, |a| ntex::rt::tcp_connect(a, io_cfg.clone()), || io::Error::other("no addresses")),
          race_to,
          init.signal.as_ref(),
          &init.method,
          &sanitize_parsed_url(&url),
        )
        .await?
        .map_err(|e| classify_io_error(&e, &init.method, &sanitize_parsed_url(&url), connect_timeout))?;
        let ticket = env.next_ticket.get().wrapping_add(1);
        env.next_ticket.set(ticket);
        env.preconnected.borrow_mut().entry(win_addr).or_default().push((ticket, io));
        _preconnect_guard = Some(PreconnectGuard(Rc::clone(&env.preconnected), win_addr, ticket));
        resolved_pinned = Some(vec![win_addr]);
      }
    }
    if matches!(init.body, RequestBody::Bytes { .. })
      && let RequestBody::Bytes { data, content_type } = std::mem::take(&mut init.body)
    {
      init.body = RequestBody::NativeBytes { data: bytes_to_native(data), content_type };
    }
    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let (mut last_res, mut winning_addr) = (None, None);
    for idx in 0..addr_count {
      let (attempt_to, addr, is_last) = (remaining_to()?, resolved_pinned.as_ref().map(|v| v[idx]), idx + 1 == addr_count);
      winning_addr = addr;
      let isolation = if no_ka { None } else { env.authority_targets.borrow_mut().resolve(AuthorityKeyRef(shared_pool_key, is_https, AsciiStr(target_host), target_port), addr, ka_lifetime) };
      let client = get_or_build_client(&env, &init, ClientPoolKeyRef(shared_pool_key.0, shared_pool_key.1, isolation, shared_pool_key.3), &tls);
      let take_body = |b: &mut RequestBody, clone: bool| if clone { b.try_clone_replayable().unwrap_or_else(|| std::mem::take(b)) } else { std::mem::take(b) };
      let move_hdrs = is_last && !can_retry_stale;
      let owned_hdrs = move_hdrs.then(|| std::mem::take(&mut init.headers));
      let send_fut = send_once(&client, take_body(&mut init.body, !is_last || can_retry_stale), addr, owned_hdrs, &init.headers);
      let is_stale_err = |e: &ClientError| {
        matches!(e, ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)))
          || matches!(
            e,
            ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e)
              if matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
          )
      };
      let res = match run_with_timeout_and_abort(send_fut, attempt_to, init.signal.as_ref(), &init.method, url.as_str()).await {
        Ok(Err(e)) if can_retry_stale && is_stale_err(&e) => {
          let retry_hdrs = is_last.then(|| std::mem::take(&mut init.headers));
          let retry_fut = send_once(&client, take_body(&mut init.body, !is_last), addr, retry_hdrs, &init.headers);
          run_with_timeout_and_abort(retry_fut, remaining_to()?, init.signal.as_ref(), &init.method, url.as_str()).await
        }
        other => other,
      };
      let try_next = !is_last && init.body.is_replayable() && matches!(&res, Ok(Err(e)) if matches!(&**e, ClientError::Connect(_)));
      last_res = Some(res);
      if !try_next {
        break;
      }
    }
    let mut resp = last_res
      .ok_or_else(|| net_err(&init.method, &sanitize_parsed_url(&url), "no target addresses attempted"))??
      .map_err(|e| classify_client_error(&e, &init.method, &sanitize_parsed_url(&url), req_timeout, connect_timeout))?;
    ensure!(
      !resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))),
      HttpError::with_code(HttpErrorCode::ProtocolError, init.method.as_ref(), &sanitize_parsed_url(&url), "unsupported Transfer-Encoding header", None)
    );
    use ntex::http::Version as V;
    let http_version = [(V::HTTP_09, HttpVersion::Http09), (V::HTTP_10, HttpVersion::Http10), (V::HTTP_11, HttpVersion::Http11), (V::HTTP_2, HttpVersion::Http2), (V::HTTP_3, HttpVersion::Http3)]
      .into_iter()
      .find_map(|(v, h)| (v == resp.version()).then_some(h));
    let remote_addr = if init.unix_socket.is_some() {
      None
    } else {
      winning_addr.or(resolved_proxy_addr).or_else(|| init.proxy.as_ref().and_then(|p| p.host.parse().ok().map(|ip| SocketAddr::new(ip, p.port)))).or_else(|| match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
        Some(url::Host::Ipv6(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
        _ => None,
      })
    };
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or(""));
    let resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    let is_upgrade = status == 101 || resp_headers.as_ntex().get_all(&CONNECTION).any(|v| v.to_str().is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))));
    let decl_len = resp_headers.get_ntex_first(&CONTENT_LENGTH).and_then(|v| v.trim().parse::<u64>().ok());
    let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains_ntex(&TRANSFER_ENCODING));
    let mut out = remote_addr.into_iter().fold(
      http_version.into_iter().fold(HttpResponse::empty(status, status_text).with_url(sanitize_parsed_url_owned(url)).with_headers(resp_headers), HttpResponse::with_version),
      HttpResponse::with_remote_addr,
    );
    out.body.set_declared_content_length(decl_len);
    Ok((resp, out, is_empty, is_upgrade, decl_len))
  };
  let Ok(head_res) = crate::select_either(head_fut, reply.closed()).await else { return };
  let (mut resp, mut out, is_empty, is_upgrade, decl_len) = match head_res {
    Ok(v) => v,
    Err(e) => return drop(reply.send(Err(e))),
  };
  bail_if!(is_empty, drop(reply.send(Ok(out))));
  let upgrade_done = |len: u64| is_upgrade && decl_len.is_some_and(|n| len >= n);
  let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
  let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
  loop {
    match resp.next().now_or_never() {
      None => break,
      Some(None) => break eof = true,
      Some(Some(Ok(c))) if !c.is_empty() => {
        buffered_len = buffered_len.saturating_add(c.len());
        chunks.push(c);
        let done = upgrade_done(buffered_len as u64);
        if done || buffered_len > inline_cap {
          break eof = done;
        }
      }
      Some(Some(Ok(_))) => {}
      Some(Some(Err(e))) => break immediate_err = Some(classify_payload_error(&e, &init.method, &out.url, init.body_timeout)),
    }
  }
  let set_body = |out: &mut HttpResponse, mut b: ResponseBody| (b.set_declared_content_length(decl_len), out.body = b).1;
  if eof && immediate_err.is_none() {
    match chunks.len() {
      0 => {}
      1 => set_body(&mut out, ResponseBody::from_bytes(native_to_bytes(chunks.pop().unwrap_or_default()))),
      _ => set_body(&mut out, ResponseBody::from_bytes(chunks.into_iter().fold(bytes::BytesMut::with_capacity(buffered_len), |mut f, c| (f.extend_from_slice(&c), f).1).freeze())),
    }
    return drop(reply.send(Ok(out)));
  }
  let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(native_to_bytes(b))));
  if let Some(err) = immediate_err {
    return (set_body(&mut out, ResponseBody::from_stream(buf_stream(chunks).chain(stream::once(async move { Err(err) })))), drop(reply.send(Ok(out)))).1;
  }
  let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
  let terminal_err: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
  let rx_stream = stream::unfold((rx, Some(Arc::clone(&terminal_err))), |(mut rx, err_slot)| async move {
    match rx.recv().await {
      Some(item) => Some((item.map(native_to_bytes), (rx, err_slot))),
      None => err_slot.and_then(|s| s.lock().ok().and_then(|mut g| g.take())).map(|e| (Err(e), (rx, None))),
    }
  });
  set_body(&mut out, if chunks.is_empty() { ResponseBody::from_stream(rx_stream) } else { ResponseBody::from_stream(buf_stream(chunks).chain(rx_stream)) });
  let url_str = out.url.clone();
  bail_if!(reply.send(Ok(out)).is_err());
  let bt = init.body_timeout.filter(|&ms| ms > 0);
  let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut abort_fut = init.signal.map(|s| Box::pin(async move { s.aborted_with_reason().await }) as Pin<Box<dyn Future<Output = String> + Send>>);
  let mut sent_len = buffered_len as u64;
  loop {
    let permit = match race_body_cancel(tx.reserve(), &mut abort_fut, &mut body_sleep, bt, &init.method, &url_str).await {
      Ok(Ok(p)) => p,
      Ok(Err(_)) => break,
      Err(err) => {
        if let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err)) {
          let _ = terminal_err.lock().map(|mut g| *g = Some(e));
        }
        return;
      }
    };
    match race_body_cancel(async { crate::select_either(resp.next(), tx.closed()).await.ok() }, &mut abort_fut, &mut body_sleep, bt, &init.method, &url_str).await {
      Ok(None | Some(None)) => break,
      Ok(Some(Some(Ok(b)))) if !b.is_empty() => {
        sent_len = sent_len.saturating_add(b.len() as u64);
        permit.send(Ok(b));
        if upgrade_done(sent_len) {
          break;
        }
      }
      Ok(Some(Some(Ok(_)))) => {}
      Ok(Some(Some(Err(e)))) => return permit.send(Err(classify_payload_error(&e, &init.method, &url_str, bt))),
      Err(e) => return permit.send(Err(e)),
    }
  }
}
