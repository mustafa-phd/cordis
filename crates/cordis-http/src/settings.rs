#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use crate::security::cached_http_rustls_client_config;
use crate::{
  body::{HttpVersion, RequestBody},
  cache::{CacheConfig, CacheMode, HttpCacheStore, SharedCacheStore, validate_cache_config},
  error::ConfigValidationError,
  error::HttpError,
  headers::HeaderPatch,
  headers::HttpHeaders,
  proxy::CompiledProxy,
  proxy::ProxyConfig,
  proxy::encode_basic_auth,
  url::sanitize_parsed_url,
  url::sanitize_url,
};
use crate::{retry::RetryConfig, retry::validate_retry_config, security::DnsResolver, security::HttpTlsConfig, security::SharedDnsResolver};
use cordis_core::AbortSignal;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap, fmt, future::Future, net::IpAddr, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use url::Url;
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;
pub const DEFAULT_POOL_IDLE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 8;
pub const HTTP2_MIN_FRAME_SIZE: u32 = 16_384;
pub const HTTP2_MAX_FRAME_SIZE: u32 = 16_777_215;
pub const HTTP2_MAX_WINDOW_SIZE: u32 = i32::MAX as u32;
pub const HTTP2_MIN_CONNECTION_WINDOW_SIZE: u32 = 65_535;
pub(crate) fn duration_to_ms(d: Duration) -> u64 {
  d.as_millis().min(u64::MAX as u128) as u64
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectMode {
  #[default]
  Follow,
  Manual,
  Error,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpVersionPolicy {
  #[default]
  Auto,
  Http1Only,
  Http2Only,
  Http2PriorKnowledge,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TcpKeepaliveConfig {
  pub idle: Duration,
  #[serde(default)]
  pub interval: Option<Duration>,
  #[serde(default)]
  pub retries: Option<u32>,
}
impl TcpKeepaliveConfig {
  pub fn new(idle: Duration) -> Self {
    Self { idle, interval: None, retries: None }
  }
  pub fn interval(mut self, interval: Duration) -> Self {
    self.interval = Some(interval);
    self
  }
  pub fn retries(mut self, retries: u32) -> Self {
    self.retries = Some(retries);
    self
  }
}
#[derive(Clone)]
pub struct RedirectHop {
  pub status: u16,
  pub hop: usize,
  pub from: Url,
  pub to: Url,
  pub previous: Vec<Url>,
  pub headers: HttpHeaders,
}
impl fmt::Debug for RedirectHop {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    struct SanitizedUrls<'a>(&'a [Url]);
    impl fmt::Debug for SanitizedUrls<'_> {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for u in self.0 {
          list.entry(&sanitize_parsed_url(u));
        }
        list.finish()
      }
    }
    f.debug_struct("RedirectHop")
      .field("status", &self.status)
      .field("hop", &self.hop)
      .field("from", &sanitize_parsed_url(&self.from))
      .field("to", &sanitize_parsed_url(&self.to))
      .field("previous", &SanitizedUrls(&self.previous))
      .field("headers", &self.headers)
      .finish()
  }
}
#[derive(Debug, Clone, Default)]
pub struct RedirectAction {
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub stop: bool,
}
impl RedirectAction {
  pub fn follow() -> Self {
    Self::default()
  }
  pub fn follow_pinned(addrs: Vec<SocketAddr>) -> Self {
    Self { pinned_addrs: Some(addrs), stop: false }
  }
  pub fn stop() -> Self {
    Self { pinned_addrs: None, stop: true }
  }
}
pub type RedirectHook = Arc<dyn Fn(RedirectHop) -> Pin<Box<dyn Future<Output = Result<RedirectAction, HttpError>> + Send>> + Send + Sync>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InformationalResponse {
  pub status: u16,
  pub status_text: Cow<'static, str>,
  pub version: HttpVersion,
  pub headers: HttpHeaders,
}
pub type InformationalHook = Arc<dyn Fn(&InformationalResponse) + Send + Sync>;
macro_rules! header_patch_builders {
  ($($path:tt)+) => {
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_set(k, v); self }
    pub fn append_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_append(k, v); self }
    pub fn omit_header(mut self, k: impl Into<String>) -> Self { self.$($path)+.push_omit(k); self }
    pub fn headers(mut self, p: HeaderPatch) -> Self { self.$($path)+.extend_from(&p); self }
    pub fn user_agent(self, v: impl Into<String>) -> Self { self.header("user-agent", v) }
    pub fn bearer_auth(self, tok: impl AsRef<str>) -> Self { self.header("authorization", format!("Bearer {}", tok.as_ref())) }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(self, u: U, p: Option<P>) -> Self {
      if u.as_ref().contains(':') {
        self.header("authorization", crate::headers::INVALID_BASIC_AUTH_SENTINEL)
      } else {
        self.header("authorization", encode_basic_auth(u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)))
      }
    }
    duration_setters!(
      timeout_duration => timeout, connect_timeout_duration => connect_timeout, headers_timeout_duration => headers_timeout,
      body_timeout_duration => body_timeout, read_timeout_duration => read_timeout, pool_idle_timeout_duration => pool_idle_timeout,
      http2_keep_alive_interval_duration => http2_keep_alive_interval
    );
  };
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HttpConfig {
  pub base_url: Option<String>,
  #[serde(default)]
  pub headers: HeaderPatch,
  pub timeout: Option<u64>,
  pub connect_timeout: Option<u64>,
  pub headers_timeout: Option<u64>,
  pub body_timeout: Option<u64>,
  #[serde(default)]
  pub read_timeout: Option<u64>,
  pub redirect: Option<RedirectMode>,
  pub max_redirects: Option<usize>,
  pub max_body_bytes: Option<usize>,
  pub auto_decompress: Option<bool>,
  pub max_decompression_ratio: Option<usize>,
  pub keep_alive: Option<bool>,
  pub pool_idle_timeout: Option<u64>,
  pub pool_max_idle_per_host: Option<usize>,
  pub retry: Option<RetryConfig>,
  pub tls: Option<HttpTlsConfig>,
  pub proxy: Option<ProxyConfig>,
  pub block_private_ips: Option<bool>,
  pub allow_loopback: Option<bool>,
  pub https_only: Option<bool>,
  #[serde(default)]
  pub http_version: Option<HttpVersionPolicy>,
  #[serde(default)]
  pub http2_initial_stream_window_size: Option<u32>,
  #[serde(default)]
  pub http2_initial_connection_window_size: Option<u32>,
  #[serde(default)]
  pub http2_max_frame_size: Option<u32>,
  #[serde(default)]
  pub http2_keep_alive_interval: Option<u64>,
  #[serde(default)]
  pub unix_socket: Option<String>,
  #[serde(default)]
  pub resolve_overrides: HashMap<String, Vec<SocketAddr>>,
  #[serde(default)]
  pub local_address: Option<IpAddr>,
  #[serde(default)]
  pub tcp_nodelay: Option<bool>,
  #[serde(default)]
  pub tcp_keepalive: Option<TcpKeepaliveConfig>,
  #[serde(default)]
  pub capture_trailers: Option<bool>,
  #[serde(default)]
  pub allow_data_urls: Option<bool>,
  #[serde(default)]
  pub file_root: Option<String>,
  #[serde(default)]
  pub cache: Option<CacheConfig>,
  #[serde(skip)]
  pub cache_store: Option<SharedCacheStore>,
  #[serde(skip)]
  pub dns_resolver: Option<SharedDnsResolver>,
  #[serde(skip)]
  pub on_informational: Option<InformationalHook>,
}
impl PartialEq for HttpConfig {
  fn eq(&self, o: &Self) -> bool {
    let Self {
      base_url,
      headers,
      timeout,
      connect_timeout,
      headers_timeout,
      body_timeout,
      read_timeout,
      redirect,
      max_redirects,
      max_body_bytes,
      auto_decompress,
      max_decompression_ratio,
      keep_alive,
      pool_idle_timeout,
      pool_max_idle_per_host,
      retry,
      tls,
      proxy,
      block_private_ips,
      allow_loopback,
      https_only,
      http_version,
      http2_initial_stream_window_size,
      http2_initial_connection_window_size,
      http2_max_frame_size,
      http2_keep_alive_interval,
      unix_socket,
      resolve_overrides,
      local_address,
      tcp_nodelay,
      tcp_keepalive,
      capture_trailers,
      allow_data_urls,
      file_root,
      cache,
      cache_store,
      dns_resolver,
      on_informational,
    } = self;
    base_url == &o.base_url
      && headers == &o.headers
      && timeout == &o.timeout
      && connect_timeout == &o.connect_timeout
      && headers_timeout == &o.headers_timeout
      && body_timeout == &o.body_timeout
      && read_timeout == &o.read_timeout
      && redirect == &o.redirect
      && max_redirects == &o.max_redirects
      && max_body_bytes == &o.max_body_bytes
      && auto_decompress == &o.auto_decompress
      && max_decompression_ratio == &o.max_decompression_ratio
      && keep_alive == &o.keep_alive
      && pool_idle_timeout == &o.pool_idle_timeout
      && pool_max_idle_per_host == &o.pool_max_idle_per_host
      && retry == &o.retry
      && tls == &o.tls
      && proxy == &o.proxy
      && block_private_ips == &o.block_private_ips
      && allow_loopback == &o.allow_loopback
      && https_only == &o.https_only
      && http_version == &o.http_version
      && http2_initial_stream_window_size == &o.http2_initial_stream_window_size
      && http2_initial_connection_window_size == &o.http2_initial_connection_window_size
      && http2_max_frame_size == &o.http2_max_frame_size
      && http2_keep_alive_interval == &o.http2_keep_alive_interval
      && unix_socket == &o.unix_socket
      && resolve_overrides == &o.resolve_overrides
      && local_address == &o.local_address
      && tcp_nodelay == &o.tcp_nodelay
      && tcp_keepalive == &o.tcp_keepalive
      && capture_trailers == &o.capture_trailers
      && allow_data_urls == &o.allow_data_urls
      && file_root == &o.file_root
      && cache == &o.cache
      && cache_store == &o.cache_store
      && dns_resolver == &o.dns_resolver
      && match (on_informational, &o.on_informational) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
      }
  }
}
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig")
      .field("base_url", &self.base_url.as_deref().map(sanitize_url))
      .field("timeout", &self.timeout)
      .field("tls", &self.tls)
      .field("proxy", &self.proxy)
      .field("http_version", &self.http_version)
      .field("unix_socket", &self.unix_socket)
      .field("local_address", &self.local_address)
      .field("tcp_nodelay", &self.tcp_nodelay)
      .field("tcp_keepalive", &self.tcp_keepalive)
      .field("allow_data_urls", &self.allow_data_urls)
      .field("file_root", &self.file_root)
      .field("cache", &self.cache)
      .field("cache_store", &self.cache_store)
      .field("dns_resolver", &self.dns_resolver)
      .field("on_informational", &self.on_informational.is_some())
      .finish()
  }
}
macro_rules! for_copy_cfg_fields {
  ($m:ident) => {
    $m!(
      timeout, connect_timeout, headers_timeout, body_timeout, read_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, pool_idle_timeout,
      pool_max_idle_per_host, block_private_ips, allow_loopback, https_only, http_version, http2_initial_stream_window_size, http2_initial_connection_window_size, http2_max_frame_size,
      http2_keep_alive_interval, local_address, tcp_nodelay, tcp_keepalive, capture_trailers, allow_data_urls
    )
  };
}
macro_rules! effective_getters {
  (def: [$($f:ident => $field:ident : $t:ty = $d:expr),*]; nz: [$($nf:ident => $nfield:ident = $nd:expr),*]) => {
    $(pub fn $f(&self) -> $t { self.$field.unwrap_or($d) })*
    $(pub fn $nf(&self) -> Option<usize> { self.$nfield.map_or(Some($nd), |n| (n > 0).then_some(n)) })*
  };
}
impl HttpConfig {
  default_new!();
  option_setters!(
    timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, read_timeout: u64, redirect: RedirectMode,
    max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize,
    keep_alive: bool, pool_idle_timeout: u64, pool_max_idle_per_host: usize, retry: RetryConfig, tls: HttpTlsConfig,
    proxy: ProxyConfig, block_private_ips: bool, allow_loopback: bool, https_only: bool, http_version: HttpVersionPolicy,
    http2_initial_stream_window_size: u32, http2_initial_connection_window_size: u32, http2_max_frame_size: u32, http2_keep_alive_interval: u64,
    local_address: IpAddr, tcp_nodelay: bool, tcp_keepalive: TcpKeepaliveConfig, capture_trailers: bool, allow_data_urls: bool, cache: CacheConfig, on_informational: InformationalHook,
  );
  header_patch_builders!(headers);
  effective_getters!(
    def: [
      effective_keep_alive => keep_alive: bool = true, effective_pool_max_idle_per_host => pool_max_idle_per_host: usize = DEFAULT_POOL_MAX_IDLE_PER_HOST,
      effective_auto_decompress => auto_decompress: bool = true, effective_https_only => https_only: bool = false,
      effective_http_version => http_version: HttpVersionPolicy = HttpVersionPolicy::Auto,
      effective_capture_trailers => capture_trailers: bool = true
    ];
    nz: [effective_max_body_bytes => max_body_bytes = DEFAULT_MAX_BODY_BYTES, effective_max_decompression_ratio => max_decompression_ratio = DEFAULT_MAX_DECOMPRESSION_RATIO]
  );
  http_version_setters!();
  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    (self.base_url = Some(v.into()), self).1
  }
  pub fn unix_socket(mut self, v: impl Into<String>) -> Self {
    (self.unix_socket = Some(v.into()), self).1
  }
  pub fn file_root(mut self, v: impl Into<String>) -> Self {
    (self.file_root = Some(v.into()), self).1
  }
  pub fn resolve(self, host: impl Into<String>, addr: SocketAddr) -> Self {
    self.resolve_to_addrs(host, [addr])
  }
  pub fn resolve_to_addrs(mut self, host: impl Into<String>, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
    (self.resolve_overrides.insert(host.into().to_ascii_lowercase(), addrs.into_iter().collect()), self).1
  }
  pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
    (self.dns_resolver = Some(SharedDnsResolver::new(resolver)), self).1
  }
  pub fn cache_store(mut self, store: Arc<dyn HttpCacheStore>) -> Self {
    (self.cache_store = Some(SharedCacheStore::new(store)), self).1
  }
  pub fn effective_pool_idle_timeout(&self) -> Duration {
    Duration::from_millis(self.pool_idle_timeout.unwrap_or(DEFAULT_POOL_IDLE_TIMEOUT_MS))
  }
  pub fn merge(&self, ov: &Self) -> Self {
    Self::merge_all([self, ov])
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    macro_rules! all_none { ($($f:ident),*) => { $(self.$f.is_none())&&* }; }
    self.headers.is_empty()
      && self.base_url.is_none()
      && self.retry.is_none()
      && self.tls.is_none()
      && self.proxy.is_none()
      && self.unix_socket.is_none()
      && self.file_root.is_none()
      && self.resolve_overrides.is_empty()
      && self.cache.is_none()
      && self.cache_store.is_none()
      && self.dns_resolver.is_none()
      && self.on_informational.is_none()
      && for_copy_cfg_fields!(all_none)
  }
  pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self {
    let mut it = configs.into_iter().filter(|c| !c.is_empty());
    let Some(first) = it.next() else { return Self::default() };
    let Some(second) = it.next() else { return first.clone() };
    let (mut rest, mut n, mut spill) = ([second; 4], 1usize, Vec::new());
    it.for_each(|c| if n < rest.len() { (rest[n], n) = (c, n + 1) } else { spill.push(c) });
    let all = || std::iter::once(first).chain(rest[..n].iter().copied()).chain(spill.iter().copied());
    let (mut acc, mut last_base, mut last_tls, mut last_proxy, mut last_uds, mut last_file_root, mut last_dns, mut last_cache_store, mut last_on_info, mut hdr_ops, mut hdr_srcs, mut retry, mut cache) =
      (Self::default(), None, None, None, None, None, None, None, None, 0usize, 0usize, None::<RetryConfig>, None::<CacheConfig>);
    for ov in all() {
      macro_rules! ov_copy { ($($f:ident),*) => { $(if let Some(v) = ov.$f { acc.$f = Some(v); })* }; }
      for_copy_cfg_fields!(ov_copy);
      (last_base, last_tls, last_proxy, last_uds, last_file_root, last_dns, last_cache_store, last_on_info) = (
        ov.base_url.as_ref().or(last_base),
        ov.tls.as_ref().or(last_tls),
        ov.proxy.as_ref().or(last_proxy),
        ov.unix_socket.as_ref().or(last_uds),
        ov.file_root.as_ref().or(last_file_root),
        ov.dns_resolver.as_ref().or(last_dns),
        ov.cache_store.as_ref().or(last_cache_store),
        ov.on_informational.as_ref().or(last_on_info),
      );
      (!ov.headers.is_empty()).then(|| (hdr_ops, hdr_srcs) = (hdr_ops + ov.headers.entries().len(), hdr_srcs + 1));
      ov.retry.as_ref().into_iter().for_each(|o| retry = Some(retry.as_ref().map_or_else(|| o.clone(), |b| b.merge(o))));
      ov.cache.as_ref().into_iter().for_each(|o| cache = Some(cache.as_ref().map_or_else(|| o.clone(), |b| b.merge(o))));
      ov.resolve_overrides.iter().for_each(|(h, a)| drop(acc.resolve_overrides.insert(h.to_ascii_lowercase(), a.clone())));
    }
    (acc.base_url, acc.tls, acc.proxy, acc.unix_socket, acc.file_root, acc.dns_resolver, acc.cache_store, acc.on_informational, acc.retry, acc.cache) =
      (last_base.cloned(), last_tls.cloned(), last_proxy.cloned(), last_uds.cloned(), last_file_root.cloned(), last_dns.cloned(), last_cache_store.cloned(), last_on_info.cloned(), retry, cache);
    acc.headers = match hdr_srcs {
      0 => HeaderPatch::new(),
      1 => all().find(|c| !c.headers.is_empty()).map_or_else(HeaderPatch::new, |c| c.headers.clone()),
      _ => {
        let mut ops = Vec::with_capacity(hdr_ops);
        all().for_each(|c| ops.extend_from_slice(c.headers.entries()));
        HeaderPatch::from_ops(ops)
      }
    };
    acc
  }
}
#[derive(Default)]
pub struct RequestConfig {
  pub method: Option<String>,
  pub body: RequestBody,
  pub config: HttpConfig,
  pub params: Vec<(String, String)>,
  pub signal: Option<AbortSignal>,
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub on_redirect: Option<RedirectHook>,
  pub on_informational: Option<InformationalHook>,
  pub cache_mode: Option<CacheMode>,
}
macro_rules! req_cfg_setters {
  (cfg: [$($cf:ident: $ct:ty),*]; own: [$($of:ident: $ot:ty),*]; body_res: [$($(#[$m:meta])* $bf:ident),*]) => {
    $(pub fn $cf(mut self, v: $ct) -> Self { self.config.$cf = Some(v); self })*
    $(pub fn $of(mut self, v: $ot) -> Self { self.$of = Some(v); self })*
    $($(#[$m])* pub fn $bf<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::$bf(v)?; Ok(self) })*
  };
}
impl RequestConfig {
  default_new!();
  req_cfg_setters!(
    cfg: [
      timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, read_timeout: u64, max_redirects: usize, max_body_bytes: usize,
      auto_decompress: bool, max_decompression_ratio: usize, pool_idle_timeout: u64, pool_max_idle_per_host: usize,
      retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig, http_version: HttpVersionPolicy,
      http2_initial_stream_window_size: u32, http2_initial_connection_window_size: u32, http2_max_frame_size: u32, http2_keep_alive_interval: u64,
      local_address: IpAddr, tcp_nodelay: bool, tcp_keepalive: TcpKeepaliveConfig, capture_trailers: bool, allow_data_urls: bool,
      redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool, https_only: bool, cache: CacheConfig
    ];
    own: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook, on_informational: InformationalHook, cache_mode: CacheMode];
    body_res: [#[cfg(feature = "json")] json, form]
  );
  header_patch_builders!(config.headers);
  http_version_setters!();
  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    (self.config.base_url = Some(v.into()), self).1
  }
  pub fn unix_socket(mut self, v: impl Into<String>) -> Self {
    (self.config.unix_socket = Some(v.into()), self).1
  }
  pub fn file_root(mut self, v: impl Into<String>) -> Self {
    (self.config.file_root = Some(v.into()), self).1
  }
  pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
    (self.config.dns_resolver = Some(SharedDnsResolver::new(resolver)), self).1
  }
  pub fn cache_store(mut self, store: Arc<dyn HttpCacheStore>) -> Self {
    (self.config.cache_store = Some(SharedCacheStore::new(store)), self).1
  }
  pub fn method(mut self, v: impl Into<String>) -> Self {
    (self.method = Some(v.into()), self).1
  }
  pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    (self.params.push((k.into(), v.into())), self).1
  }
  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self {
    (self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into()))), self).1
  }
  pub fn body(mut self, b: impl Into<RequestBody>) -> Self {
    (self.body = b.into(), self).1
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    (self.body = RequestBody::form_pairs(p), self).1
  }
  pub fn multipart(mut self, form: crate::multipart::Form) -> Self {
    self.body = RequestBody::multipart(form);
    self
  }
  pub fn try_clone(&self) -> Option<Self> {
    let (body, method, config, params, signal, pinned_addrs, on_redirect, on_informational, cache_mode) = (
      self.body.try_clone_replayable()?,
      self.method.clone(),
      self.config.clone(),
      self.params.clone(),
      self.signal.clone(),
      self.pinned_addrs.clone(),
      self.on_redirect.clone(),
      self.on_informational.clone(),
      self.cache_mode,
    );
    Some(Self { method, body, config, params, signal, pinned_addrs, on_redirect, on_informational, cache_mode })
  }
  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
    let qs = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("query encode: {e}")))?;
    (self.params.extend(url::form_urlencoded::parse(qs.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned()))), Ok(self)).1
  }
}
pub(crate) fn validate_http2_options(stream_win: Option<u32>, conn_win: Option<u32>, max_frame: Option<u32>) -> Result<(), (&'static str, &'static str)> {
  ensure!(stream_win.is_none_or(|w| w <= HTTP2_MAX_WINDOW_SIZE), ("http2_initial_stream_window_size", "http2_initial_stream_window_size must be <= 2147483647"));
  ensure!(
    conn_win.is_none_or(|w| (HTTP2_MIN_CONNECTION_WINDOW_SIZE..=HTTP2_MAX_WINDOW_SIZE).contains(&w)),
    ("http2_initial_connection_window_size", "http2_initial_connection_window_size must be in 65535..=2147483647")
  );
  ensure!(max_frame.is_none_or(|f| (HTTP2_MIN_FRAME_SIZE..=HTTP2_MAX_FRAME_SIZE).contains(&f)), ("http2_max_frame_size", "http2_max_frame_size must be in 16384..=16777215"));
  Ok(())
}
pub(crate) fn validate_tcp_keepalive(ka: &TcpKeepaliveConfig) -> Result<(), (&'static str, &'static str)> {
  ensure!(!ka.idle.is_zero(), ("tcp_keepalive.idle", "tcp_keepalive idle duration must be greater than zero"));
  ensure!(ka.interval.is_none_or(|d| !d.is_zero()), ("tcp_keepalive.interval", "tcp_keepalive interval duration must be greater than zero"));
  ensure!(ka.retries != Some(0), ("tcp_keepalive.retries", "tcp_keepalive retries must be greater than zero"));
  Ok(())
}
pub(crate) fn validate_unix_socket_path(uds: &str, has_proxy: bool, has_local_address: bool) -> Result<(), &'static str> {
  ensure!(!uds.is_empty(), "unix_socket path must not be empty");
  ensure!(memchr::memchr(0, uds.as_bytes()).is_none(), "unix_socket path must not contain NUL bytes");
  ensure!(!has_proxy, "unix_socket cannot be combined with proxy");
  ensure!(!has_local_address, "unix_socket cannot be combined with local_address");
  #[cfg(not(unix))]
  return Err("unix_socket is only supported on Unix platforms");
  #[cfg(unix)]
  Ok(())
}
pub(crate) fn validate_http_config_full(config: &HttpConfig) -> Result<(Option<Url>, Option<Arc<CompiledProxy>>), ConfigValidationError> {
  let ve = |path: String, message: &str| ConfigValidationError { path, message: message.into() };
  let parsed_base_url =
    config.base_url.as_deref().map(|b| Url::parse(b).ok().filter(|u| matches!(u.scheme(), "http" | "https")).ok_or_else(|| ve("base_url".into(), "must be a valid http/https URL"))).transpose()?;
  config.headers.validate_for_overlay().map_err(|(name, msg)| ve(format!("headers.{name}"), msg))?;
  config.retry.as_ref().map_or(Ok(()), validate_retry_config)?;
  config.cache.as_ref().map_or(Ok(()), validate_cache_config)?;
  validate_http2_options(config.http2_initial_stream_window_size, config.http2_initial_connection_window_size, config.http2_max_frame_size).map_err(|(path, msg)| ve(path.into(), msg))?;
  if let Some(ka) = &config.tcp_keepalive {
    validate_tcp_keepalive(ka).map_err(|(path, msg)| ve(path.into(), msg))?;
  }
  config.resolve_overrides.iter().try_for_each(|(host, addrs)| {
    ensure!(!host.trim().is_empty(), ve("resolve_overrides".into(), "resolve override hostname must not be empty"));
    (ensure!(!addrs.is_empty(), ve(format!("resolve_overrides.{host}"), "resolve override address list must not be empty")), Ok(())).1
  })?;
  let compiled_proxy = config.proxy.as_ref().map(CompiledProxy::compile).transpose()?;
  if let Some(uds) = &config.unix_socket {
    validate_unix_socket_path(uds, config.proxy.is_some(), config.local_address.is_some()).map_err(|msg| ve("unix_socket".into(), msg))?;
  }
  if let Some(root) = &config.file_root {
    ensure!(!root.is_empty(), ve("file_root".into(), "file_root path must not be empty"));
    ensure!(memchr::memchr(0, root.as_bytes()).is_none(), ve("file_root".into(), "file_root path must not contain NUL bytes"));
  }
  if let Some(tls) = &config.tls {
    tls.validate_version_bounds().map_err(|m| ve("tls".into(), m))?;
    if let Some(id) = tls.client_identity() {
      id.validate_non_empty().map_err(|m| ve("tls.clientIdentity".into(), m))?;
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
    cached_http_rustls_client_config(tls).map_err(|e| ConfigValidationError { path: "tls".into(), message: e.message().to_owned() })?;
    #[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
    return Err(ve("tls".into(), "TLS configuration requires the `tls` feature"));
  }
  Ok((parsed_base_url, compiled_proxy))
}
pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
  validate_http_config_full(config).map(|_| ())
}
