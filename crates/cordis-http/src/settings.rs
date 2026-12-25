use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cordis_core::AbortSignal;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::RequestBody;
use crate::error::{ConfigValidationError, HttpError};
use crate::headers::{HeaderPatch, HeaderPatchOp, HttpHeaders, is_valid_http_field_value, is_valid_http_token};
use crate::proxy::{CompiledProxy, ProxyConfig, ResolvedProxy, parse_no_proxy_matcher};
use crate::retry::{RetryConfig, validate_retry_config};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use crate::security::cached_http_rustls_client_config;
use crate::security::{ClientIdentity, HttpTlsConfig};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: usize = 100;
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
    pub fn basic_auth<U: AsRef<str>, P: AsRef<str>>(self, u: U, p: Option<P>) -> Self {
      self.header("authorization", format!("Basic {}", BASE64_STANDARD.encode(format!("{}:{}", u.as_ref(), p.as_ref().map_or("", AsRef::as_ref)).as_bytes())))
    }
    pub fn timeout_duration(self, d: Duration) -> Self { self.timeout(duration_to_ms(d)) }
    pub fn connect_timeout_duration(self, d: Duration) -> Self { self.connect_timeout(duration_to_ms(d)) }
    pub fn headers_timeout_duration(self, d: Duration) -> Self { self.headers_timeout(duration_to_ms(d)) }
    pub fn body_timeout_duration(self, d: Duration) -> Self { self.body_timeout(duration_to_ms(d)) }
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
  pub retry: Option<RetryConfig>,
  pub tls: Option<HttpTlsConfig>,
  pub proxy: Option<ProxyConfig>,
  pub block_private_ips: Option<bool>,
  pub allow_loopback: Option<bool>,
}
impl fmt::Debug for HttpConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpConfig").field("base_url", &self.base_url).field("timeout", &self.timeout).field("tls", &self.tls).field("proxy", &self.proxy).finish()
  }
}
impl HttpConfig {
  crate::option_setters!(
    timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, redirect: RedirectMode,
    max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize,
    keep_alive: bool, retry: RetryConfig, tls: HttpTlsConfig, proxy: ProxyConfig, block_private_ips: bool, allow_loopback: bool,
  );
  header_patch_builders!(headers);
  crate::fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn base_url(mut self, v: impl Into<String>) -> Self { self.base_url = Some(v.into()); self }
    pub fn with_tls(self, tls: HttpTlsConfig) -> Self { self.tls(tls) }
    pub fn with_proxy(self, proxy: ProxyConfig) -> Self { self.proxy(proxy) }
    #[inline]
    pub fn is_empty(&self) -> bool {
      self.base_url.is_none()
        && self.headers.is_empty()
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
        && self.retry.is_none()
        && self.tls.is_none()
        && self.proxy.is_none()
        && self.block_private_ips.is_none()
        && self.allow_loopback.is_none()
    }
    pub fn merge_all<'a>(configs: impl IntoIterator<Item = &'a Self>) -> Self {
      let mut it = configs.into_iter().filter(|c| !c.is_empty());
      let Some(first) = it.next() else {
        return Self::default();
      };
      let Some(second) = it.next() else {
        return first.clone();
      };
      let mut acc = first.merge(second);
      for c in it {
        acc.merge_in_place(c);
      }
      acc
    }
    pub fn effective_keep_alive(&self) -> bool { self.keep_alive.unwrap_or(true) }
    pub fn effective_auto_decompress(&self) -> bool { self.auto_decompress.unwrap_or(true) }
    pub fn effective_max_body_bytes(&self) -> Option<usize> { self.max_body_bytes.map_or(Some(DEFAULT_MAX_BODY_BYTES), |n| (n > 0).then_some(n)) }
    pub fn effective_max_decompression_ratio(&self) -> Option<usize> { self.max_decompression_ratio.map_or(Some(DEFAULT_MAX_DECOMPRESSION_RATIO), |n| (n > 0).then_some(n)) }
  }
  pub(crate) fn merge_in_place(&mut self, ov: &Self) {
    if ov.is_empty() {
      return;
    }
    if let Some(ref b) = ov.base_url {
      self.base_url = Some(b.clone());
    }
    if !ov.headers.is_empty() {
      self.headers.extend_from(&ov.headers);
    }
    macro_rules! ov_copy { ($($f:ident),*) => { $(if let Some(v) = ov.$f { self.$f = Some(v); })* }; }
    ov_copy!(timeout, connect_timeout, headers_timeout, body_timeout, redirect, max_redirects, max_body_bytes, auto_decompress, max_decompression_ratio, keep_alive, block_private_ips, allow_loopback);
    if let Some(ref o) = ov.retry {
      self.retry = Some(match self.retry.as_ref() {
        Some(b) => b.merge(o),
        None => o.clone(),
      });
    }
    if let Some(ref t) = ov.tls {
      self.tls = Some(t.clone());
    }
    if let Some(ref p) = ov.proxy {
      self.proxy = Some(p.clone());
    }
  }
  pub fn merge(&self, ov: &Self) -> Self {
    if ov.is_empty() {
      return self.clone();
    }
    if self.is_empty() {
      return ov.clone();
    }
    Self {
      base_url: ov.base_url.as_ref().or(self.base_url.as_ref()).cloned(),
      headers: self.headers.merged(&ov.headers),
      timeout: ov.timeout.or(self.timeout),
      connect_timeout: ov.connect_timeout.or(self.connect_timeout),
      headers_timeout: ov.headers_timeout.or(self.headers_timeout),
      body_timeout: ov.body_timeout.or(self.body_timeout),
      redirect: ov.redirect.or(self.redirect),
      max_redirects: ov.max_redirects.or(self.max_redirects),
      max_body_bytes: ov.max_body_bytes.or(self.max_body_bytes),
      auto_decompress: ov.auto_decompress.or(self.auto_decompress),
      max_decompression_ratio: ov.max_decompression_ratio.or(self.max_decompression_ratio),
      keep_alive: ov.keep_alive.or(self.keep_alive),
      retry: match (&self.retry, &ov.retry) {
        (Some(b), Some(o)) => Some(b.merge(o)),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), None) => Some(b.clone()),
        (None, None) => None,
      },
      tls: ov.tls.as_ref().or(self.tls.as_ref()).cloned(),
      proxy: ov.proxy.as_ref().or(self.proxy.as_ref()).cloned(),
      block_private_ips: ov.block_private_ips.or(self.block_private_ips),
      allow_loopback: ov.allow_loopback.or(self.allow_loopback),
    }
  }
}

#[derive(Default)]
pub struct RequestConfig {
  pub method: Option<String>,
  pub body: RequestBody,
  pub redirect: RedirectMode,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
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
    cfg: [timeout: u64, connect_timeout: u64, headers_timeout: u64, body_timeout: u64, max_redirects: usize, max_body_bytes: usize, auto_decompress: bool, max_decompression_ratio: usize, retry: RetryConfig, proxy: ProxyConfig, tls: HttpTlsConfig];
    own: [signal: AbortSignal, pinned_addrs: Vec<SocketAddr>, on_redirect: RedirectHook];
    dual: [redirect: RedirectMode, block_private_ips: bool, allow_loopback: bool]
  );
  header_patch_builders!(config.headers);
  crate::fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn base_url(mut self, v: impl Into<String>) -> Self { self.config.base_url = Some(v.into()); self }
    pub fn method(mut self, m: impl Into<String>) -> Self { self.method = Some(m.into()); self }
    pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.params.push((k.into(), v.into())); self }
    pub fn body(mut self, b: impl Into<RequestBody>) -> Self { self.body = b.into(); self }
    pub fn params<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, ps: I) -> Self { self.params.extend(ps.into_iter().map(|(k, v)| (k.into(), v.into()))); self }
    #[cfg(feature = "json")]
    pub fn json<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::json(v)?; Ok(self) }
    pub fn form<T: Serialize + ?Sized>(mut self, v: &T) -> Result<Self, HttpError> { self.body = RequestBody::form(v)?; Ok(self) }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut self, p: I) -> Self { self.body = RequestBody::form_pairs(p); self }
  }
  pub fn try_clone(&self) -> Option<Self> {
    Some(Self {
      method: self.method.clone(),
      body: self.body.try_clone_replayable()?,
      redirect: self.redirect,
      block_private_ips: self.block_private_ips,
      allow_loopback: self.allow_loopback,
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
  if let Some(id) = tls.client_identity() {
    let empty = match id {
      ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => c.is_empty() || k.is_empty(),
      ClientIdentity::PemBundle(b) => b.is_empty(),
      ClientIdentity::Der { cert_chain_der: c, private_key_der: k } => c.is_empty() || c.iter().any(Vec::is_empty) || k.is_empty(),
    };
    if empty {
      return Err(ConfigValidationError { path: "tls.clientIdentity".into(), message: "client identity buffers must not be empty".into() });
    }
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
  let ve = |path: String, message: &str| Err(ConfigValidationError { path, message: message.into() });
  let mut parsed_base_url = None;
  if let Some(base) = &config.base_url {
    match Url::parse(base) {
      Ok(u) if matches!(u.scheme(), "http" | "https") => parsed_base_url = Some(u),
      _ => return ve("base_url".into(), "must be a valid http/https URL"),
    }
  }
  for (name, op) in config.headers.entries() {
    if !is_valid_http_token(name) {
      return ve(format!("headers.{name}"), "invalid HTTP header name");
    }
    if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
      && !is_valid_http_field_value(v)
    {
      return ve(format!("headers.{name}"), "invalid HTTP header value");
    }
  }
  if let Some(r) = &config.retry {
    validate_retry_config(r)?;
  }
  let mut compiled_proxy = None;
  if let Some(p) = &config.proxy {
    let parse_p = |path: &str, raw: &Option<String>| -> Result<Option<ResolvedProxy>, ConfigValidationError> {
      raw.as_deref().map(|s| ResolvedProxy::from_url(s).map_err(|e| ConfigValidationError { path: path.into(), message: e.message().to_owned() })).transpose()
    };
    let http_p = parse_p("proxy.http_proxy", &p.http_proxy)?;
    let https_p = parse_p("proxy.https_proxy", &p.https_proxy)?;
    let all_p = parse_p("proxy.all_proxy", &p.all_proxy)?;
    let no_proxy = match &p.no_proxy {
      Some(np) => parse_no_proxy_matcher(np).map_err(|message| ConfigValidationError { path: "proxy.no_proxy".into(), message })?,
      None => None,
    };
    compiled_proxy = Some(Arc::new(CompiledProxy { http: http_p.or_else(|| all_p.clone()), https: https_p.or(all_p), no_proxy }));
  }
  Ok((parsed_base_url, compiled_proxy))
}

pub fn validate_http_config(config: &HttpConfig) -> Result<(), ConfigValidationError> {
  validate_http_config_non_tls(config)?;
  if let Some(tls) = &config.tls {
    validate_tls(tls)?;
  }
  Ok(())
}
