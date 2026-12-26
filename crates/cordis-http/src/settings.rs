use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cordis_core::AbortSignal;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::RequestBody;
use crate::error::{ConfigValidationError, HttpError};
use crate::headers::{HeaderPatch, HeaderPatchOp, HttpHeaders, is_valid_http_field_value, is_valid_http_token};
use crate::proxy::{CompiledProxy, ProxyConfig, ResolvedProxy, encode_basic_auth, parse_no_proxy_matcher};
use crate::retry::{RetryConfig, validate_retry_config};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use crate::security::cached_http_rustls_client_config;
use crate::security::{ClientIdentity, HttpTlsConfig};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;
pub const DEFAULT_POOL_IDLE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 8;
pub(crate) const DEFAULT_MAX_REDIRECTS: usize = 20;
#[cfg(feature = "compression")]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";
#[cfg(not(feature = "compression"))]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "identity";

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

#[derive(Debug, Clone)]
pub struct RedirectHop {
  pub status: u16,
  pub hop: usize,
  pub from: Url,
  pub to: Url,
  pub previous: Vec<Url>,
  pub headers: HttpHeaders,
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

macro_rules! header_patch_builders {
  ($($path:tt)+) => {
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_set(k, v); self }
    pub fn append_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$($path)+.push_append(k, v); self }
    pub fn omit_header(mut self, k: impl Into<String>) -> Self { self.$($path)+.push_omit(k); self }
    pub fn headers(mut self, p: HeaderPatch) -> Self { self.$($path)+.extend_from(&p); self }
    pub fn user_agent(self, v: impl Into<String>) -> Self { self.header("user-agent", v) }
    pub fn bearer_auth(self, tok: impl AsRef<str>) -> Self { self.header("authorization", format!("Bearer {}", tok.as_ref())) }
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(self, u: U, p: Option<P>) -> Self { self.header("authorization", encode_basic_auth(u.as_ref(), p.as_ref().map_or("", AsRef::as_ref))) }
    pub fn timeout_duration(self, d: Duration) -> Self { self.timeout(duration_to_ms(d)) }
    pub fn connect_timeout_duration(self, d: Duration) -> Self { self.connect_timeout(duration_to_ms(d)) }
    pub fn headers_timeout_duration(self, d: Duration) -> Self { self.headers_timeout(duration_to_ms(d)) }
    pub fn body_timeout_duration(self, d: Duration) -> Self { self.body_timeout(duration_to_ms(d)) }
    pub fn pool_idle_timeout_duration(self, d: Duration) -> Self { self.pool_idle_timeout(duration_to_ms(d)) }
  };
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpConfig {
  pub base_url: Option<String>,
  #[serde(default)]
  pub headers: HeaderPatch,
  pub timeout: Option<u64>,
  pub connect_timeout: Option<u64>,
  pub headers_timeout: Option<u64>,
  pub body_timeout: Option<u64>,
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
  pub resolve_overrides: HashMap<String, Vec<SocketAddr>>,
}
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig").field("base_url", &self.base_url).field("timeout", &self.timeout).field("tls", &self.tls).field("proxy", &self.proxy).finish()
  }
}
macro_rules! for_copy_cfg_fields {
  ($m:ident) => {
    $m!(
      timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, pool_idle_timeout,
      pool_max_idle_per_host, block_private_ips, allow_loopback, https_only
    );
  };
}
impl HttpConfig {
  crate::option_setters!(
    timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, redirect: RedirectMode,
    max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize,
    keep_alive: bool, pool_idle_timeout: u64, pool_max_idle_per_host: usize, retry: RetryConfig, tls: HttpTlsConfig, proxy: ProxyConfig, block_private_ips: bool, allow_loopback: bool, https_only: bool,
  );
  header_patch_builders!(headers);
  pub fn new() -> Self {
    Self::default()
  }

  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    self.base_url = Some(v.into());
    self
  }

  pub fn with_tls(self, tls: HttpTlsConfig) -> Self {
    self.tls(tls)
  }

  pub fn with_proxy(self, proxy: ProxyConfig) -> Self {
    self.proxy(proxy)
  }

  pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
    let mut host = host.into();
    host.make_ascii_lowercase();
    self.resolve_overrides.insert(host, vec![addr]);
    self
  }

  pub fn resolve_to_addrs(mut self, host: impl Into<String>, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
    let mut host = host.into();
    host.make_ascii_lowercase();
    self.resolve_overrides.insert(host, addrs.into_iter().collect());
    self
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.headers.is_empty()
      && self.base_url.is_none()
      && self.timeout.is_none()
      && self.connect_timeout.is_none()
      && self.headers_timeout.is_none()
      && self.body_timeout.is_none()
      && self.redirect.is_none()
      && self.max_redirects.is_none()
      && self.max_body_bytes.is_none()
      && self.auto_decompress.is_none()
      && self.max_decompression_ratio.is_none()
      && self.keep_alive.is_none()
      && self.pool_idle_timeout.is_none()
      && self.pool_max_idle_per_host.is_none()
      && self.retry.is_none()
      && self.tls.is_none()
      && self.proxy.is_none()
      && self.block_private_ips.is_none()
      && self.allow_loopback.is_none()
      && self.https_only.is_none()
      && self.resolve_overrides.is_empty()
  }

  pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self {
    let mut it = configs.into_iter().filter(|c| !c.is_empty());
    let Some(first) = it.next() else { return Self::default() };
    let Some(second) = it.next() else { return first.clone() };
    let (mut rest, mut n, mut spill) = ([second; 4], 1usize, Vec::new());
    for c in it {
      if n < rest.len() {
        rest[n] = c;
        n += 1;
      } else {
        spill.push(c);
      }
    }
    let all_tail = rest[..n].iter().copied().chain(spill.iter().copied());
    let mut acc = Self::default();
    let (mut last_base, mut last_tls, mut last_proxy, mut hdr_ops, mut hdr_srcs, mut retry) = (None, None, None, 0usize, 0usize, None::<RetryConfig>);
    for ov in std::iter::once(first).chain(all_tail.clone()) {
      macro_rules! ov_copy { ($($f:ident),*) => { $(if let Some(v) = ov.$f { acc.$f = Some(v); })* }; }
      for_copy_cfg_fields!(ov_copy);
      if ov.base_url.is_some() {
        last_base = ov.base_url.as_ref();
      }
      if ov.tls.is_some() {
        last_tls = ov.tls.as_ref();
      }
      if ov.proxy.is_some() {
        last_proxy = ov.proxy.as_ref();
      }
      if !ov.headers.is_empty() {
        hdr_ops += ov.headers.entries().len();
        hdr_srcs += 1;
      }
      if let Some(ref o) = ov.retry {
        retry = Some(retry.as_ref().map_or_else(|| o.clone(), |b| b.merge(o)));
      }
      if !ov.resolve_overrides.is_empty() {
        for (host, addrs) in &ov.resolve_overrides {
          acc.resolve_overrides.insert(host.to_ascii_lowercase(), addrs.clone());
        }
      }
    }
    (acc.base_url, acc.tls, acc.proxy, acc.retry) = (last_base.cloned(), last_tls.cloned(), last_proxy.cloned(), retry);
    if hdr_srcs == 1 {
      acc.headers = std::iter::once(first).chain(all_tail).find(|c| !c.headers.is_empty()).map_or_else(HeaderPatch::new, |c| c.headers.clone());
    } else if hdr_srcs > 1 {
      let mut ops = Vec::with_capacity(hdr_ops);
      for c in std::iter::once(first).chain(all_tail) {
        ops.extend_from_slice(c.headers.entries());
      }
      acc.headers = HeaderPatch::from_ops(ops);
    }
    acc
  }

  pub fn effective_keep_alive(&self) -> bool {
    self.keep_alive.unwrap_or(true)
  }

  pub fn effective_pool_idle_timeout(&self) -> Duration {
    Duration::from_millis(self.pool_idle_timeout.unwrap_or(DEFAULT_POOL_IDLE_TIMEOUT_MS))
  }

  pub fn effective_pool_max_idle_per_host(&self) -> usize {
    self.pool_max_idle_per_host.unwrap_or(DEFAULT_POOL_MAX_IDLE_PER_HOST)
  }

  pub fn effective_auto_decompress(&self) -> bool {
    self.auto_decompress.unwrap_or(true)
  }

  pub fn effective_https_only(&self) -> bool {
    self.https_only.unwrap_or(false)
  }

  pub fn effective_max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes.map_or(Some(DEFAULT_MAX_BODY_BYTES), |n| (n > 0).then_some(n))
  }

  pub fn effective_max_decompression_ratio(&self) -> Option<usize> {
    self.max_decompression_ratio.map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n))
  }
  pub fn merge(&self, ov: &Self) -> Self {
    bail_if!(ov.is_empty(), self.clone());
    bail_if!(self.is_empty(), ov.clone());
    let mut out = self.clone();
    if !ov.headers.is_empty() {
      out.headers.extend_from(&ov.headers);
    }
    macro_rules! ov_copy { ($($f:ident),*) => { $(if let Some(v) = ov.$f { out.$f = Some(v); })* }; }
    for_copy_cfg_fields!(ov_copy);
    if let Some(ref v) = ov.base_url {
      out.base_url = Some(v.clone());
    }
    if let Some(ref v) = ov.tls {
      out.tls = Some(v.clone());
    }
    if let Some(ref v) = ov.proxy {
      out.proxy = Some(v.clone());
    }
    if let Some(ref o) = ov.retry {
      out.retry = Some(out.retry.as_ref().map_or_else(|| o.clone(), |b| b.merge(o)));
    }
    if !ov.resolve_overrides.is_empty() {
      for (host, addrs) in &ov.resolve_overrides {
        out.resolve_overrides.insert(host.to_ascii_lowercase(), addrs.clone());
      }
    }
    out
  }
}

#[derive(Default)]
pub struct RequestConfig {
  pub method: Option<String>,
  pub body: RequestBody,
  pub redirect: RedirectMode,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub https_only: Option<bool>,
  pub config: HttpConfig,
  pub params: Vec<(String, String)>,
  pub signal: Option<AbortSignal>,
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub on_redirect: Option<RedirectHook>,
}
macro_rules! req_cfg_setters {
  (cfg: [$($cf:ident: $ct:ty),*]; own: [$($of:ident: $ot:ty),*]; dual: [$($df:ident: $dt:ty),*]) => {
    $(pub fn $cf(mut self, v: $ct) -> Self { self.config.$cf = Some(v); self })*
    $(pub fn $of(mut self, v: $ot) -> Self { self.$of = Some(v); self })*
    $(pub fn $df(mut self, v: $dt) -> Self { self.$df = v; self.config.$df = Some(v); self })*
  };
}
impl RequestConfig {
  req_cfg_setters!(
    cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, pool_idle_timeout: u64, pool_max_idle_per_host: usize, retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig];
    own: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook];
    dual: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool]
  );
  header_patch_builders!(config.headers);
  pub fn new() -> Self {
    Self::default()
  }

  pub fn https_only(mut self, v: bool) -> Self {
    self.https_only = Some(v);
    self.config.https_only = Some(v);
    self
  }

  pub fn base_url(mut self, v: impl Into<String>) -> Self {
    self.config.base_url = Some(v.into());
    self
  }

  pub fn method(mut self, m: impl Into<String>) -> Self {
    self.method = Some(m.into());
    self
  }

  pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.params.push((k.into(), v.into()));
    self
  }

  pub fn body(mut self, b: impl Into<RequestBody>) -> Self {
    self.body = b.into();
    self
  }

  pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self {
    self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into())));
    self
  }

  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
    self.body = RequestBody::json(v)?;
    Ok(self)
  }

  pub fn form<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
    self.body = RequestBody::form(v)?;
    Ok(self)
  }

  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self {
    self.body = RequestBody::form_pairs(p);
    self
  }

  pub fn try_clone(&self) -> Option<Self> {
    Some(Self {
      method: self.method.clone(),
      body: self.body.try_clone_replayable()?,
      redirect: self.redirect,
      block_private_ips: self.block_private_ips,
      allow_loopback: self.allow_loopback,
      https_only: self.https_only,
      config: self.config.clone(),
      params: self.params.clone(),
      signal: self.signal.clone(),
      pinned_addrs: self.pinned_addrs.clone(),
      on_redirect: self.on_redirect.clone(),
    })
  }

  pub fn query<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> {
    let qs = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("query encode: {e}")))?;
    self.params.extend(url::form_urlencoded::parse(qs.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())));
    Ok(self)
  }
}
pub(crate) fn validate_tls(tls: &HttpTlsConfig) -> Result<(), ConfigValidationError> {
  tls.validate_version_bounds().map_err(|m| ConfigValidationError { path: "tls".into(), message: m.into() })?;
  if let Some(id) = tls.client_identity() {
    let empty = match id {
      ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => c.is_empty() || k.is_empty(),
      ClientIdentity::PemBundle(b) => b.is_empty(),
      ClientIdentity::Der { cert_chain_der: c, private_key_der: k } => c.is_empty() || c.iter().any(Vec::is_empty) || k.is_empty(),
    };
    ensure!(!empty, ConfigValidationError { path: "tls.clientIdentity".into(), message: "client identity buffers must not be empty".into() });
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  {
    cached_http_rustls_client_config(tls).map_err(|e| ConfigValidationError { path: "tls".into(), message: e.message().to_owned() })?;
    Ok(())
  }
  #[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
  {
    Err(ConfigValidationError { path: "tls".into(), message: "TLS configuration requires the `tls` feature".into() })
  }
  #[cfg(target_arch = "wasm32")]
  {
    Ok(())
  }
}

pub(crate) fn validate_http_config_non_tls(config: &HttpConfig) -> Result<(Option<Url>, Option<Arc<CompiledProxy>>), ConfigValidationError> {
  let ve = |path: String, message: &str| ConfigValidationError { path, message: message.into() };
  let parsed_base_url = config
    .base_url
    .as_deref()
    .map(|base| match Url::parse(base) {
      Ok(u) if matches!(u.scheme(), "http" | "https") => Ok(u),
      _ => Err(ve("base_url".into(), "must be a valid http/https URL")),
    })
    .transpose()?;
  for (name, op) in config.headers.entries() {
    ensure!(is_valid_http_token(name), ve(format!("headers.{name}"), "invalid HTTP header name"));
    if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op {
      ensure!(is_valid_http_field_value(v), ve(format!("headers.{name}"), "invalid HTTP header value"));
    }
  }
  if let Some(r) = &config.retry {
    validate_retry_config(r)?;
  }
  for (host, addrs) in &config.resolve_overrides {
    ensure!(!host.trim().is_empty(), ve("resolve_overrides".into(), "resolve override hostname must not be empty"));
    ensure!(!addrs.is_empty(), ve(format!("resolve_overrides.{host}"), "resolve override address list must not be empty"));
  }
  let compiled_proxy = config
    .proxy
    .as_ref()
    .map(|p| {
      let parse_p =
        |path: &str, raw: &Option<String>| raw.as_deref().map(|s| ResolvedProxy::from_url(s).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().to_owned() })).transpose();
      let (http_p, https_p, all_p) = (parse_p("proxy.http_proxy", &p.http_proxy)?, parse_p("proxy.https_proxy", &p.https_proxy)?, parse_p("proxy.all_proxy", &p.all_proxy)?);
      let no_proxy = p.no_proxy.as_deref().map(|np| parse_no_proxy_matcher(np).map_err(|message| ConfigValidationError { path: "proxy.no_proxy".into(), message })).transpose()?.flatten();
      Ok(Arc::new(CompiledProxy { http: http_p.or_else(|| all_p.clone()), https: https_p.or(all_p), no_proxy }))
    })
    .transpose()?;
  Ok((parsed_base_url, compiled_proxy))
}

pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
  validate_http_config_non_tls(config)?;
  config.tls.as_ref().map_or(Ok(()), validate_tls)
}
