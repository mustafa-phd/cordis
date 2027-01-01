mod body;
mod params;

pub(in crate::runtime) use body::IncomingBody;
pub(in crate::runtime) use params::MatchedParams;
#[cfg(not(target_arch = "wasm32"))]
pub(in crate::runtime) use params::ParamSchema;
use params::ParamsDeserializer;
pub use params::{RouteParams, RoutePath};

#[cfg(not(target_arch = "wasm32"))]
use crate::NativeBytes;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use crate::RequestDecompressionConfig;
use crate::protocol::RouteDescriptor;
use crate::runtime::downcast_arc;
#[cfg(not(target_arch = "wasm32"))]
use crate::server::router::{NamedRouteIndex, UrlParam};
use crate::{BodyLimit, Headers, Res, ServerError, http};
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
#[cfg(feature = "json")]
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::any::{Any, TypeId};
use std::collections::HashMap;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::{borrow::Cow, fmt::Display, str::FromStr};

#[cfg(not(target_arch = "wasm32"))]
type InnerBytes = NativeBytes;
#[cfg(target_arch = "wasm32")]
type InnerBytes = Bytes;

const UNLIMITED_BODY_LIMIT: usize = usize::MAX;

#[inline]
fn encode_body_limit(lim: BodyLimit) -> usize {
  lim.as_option().map_or(UNLIMITED_BODY_LIMIT, |n| n.min(UNLIMITED_BODY_LIMIT - 1))
}

#[inline]
fn decode_body_limit(raw: usize) -> Option<usize> {
  (raw != UNLIMITED_BODY_LIMIT).then_some(raw)
}

pub(in crate::runtime) fn payload_too_large() -> ServerError {
  ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE")
}

fn into_bytes(b: InnerBytes) -> Bytes {
  #[cfg(not(target_arch = "wasm32"))]
  return Bytes::from_owner(b);
  #[cfg(target_arch = "wasm32")]
  b
}

#[inline]
fn canonical_method(m: &str) -> Cow<'static, str> {
  match m {
    "GET" => Cow::Borrowed("GET"),
    "POST" => Cow::Borrowed("POST"),
    "PUT" => Cow::Borrowed("PUT"),
    "DELETE" => Cow::Borrowed("DELETE"),
    "HEAD" => Cow::Borrowed("HEAD"),
    "OPTIONS" => Cow::Borrowed("OPTIONS"),
    "PATCH" => Cow::Borrowed("PATCH"),
    "CONNECT" => Cow::Borrowed("CONNECT"),
    "TRACE" => Cow::Borrowed("TRACE"),
    _ => Cow::Owned(m.to_ascii_uppercase()),
  }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(in crate::runtime) type AppStateMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;

#[derive(Default)]
struct LazyRequestData {
  query: OnceLock<Vec<(String, String)>>,
  query_index: OnceLock<HashMap<String, usize>>,
  remote_addr: OnceLock<String>,
  #[cfg(feature = "forwarded")]
  forwarded_host: OnceLock<String>,
  cookies: OnceLock<HashMap<String, String>>,
  extensions: RwLock<Option<AppStateMap>>,
}

#[derive(Default)]
struct RequestInner {
  method: Cow<'static, str>,
  url: String,
  path_len: usize,
  headers: Headers,
  body: Mutex<IncomingBody>,
  body_limit: AtomicUsize,
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  decompression_override: AtomicU8,
  remote_ip: Option<std::net::IpAddr>,
  is_tls: AtomicBool,
  #[cfg(feature = "forwarded")]
  trust_proxy: OnceLock<Arc<crate::middleware::forwarded::TrustProxyMatcher>>,
  lazy: OnceLock<Box<LazyRequestData>>,
  app_state: OnceLock<Arc<AppStateMap>>,
  #[cfg(not(target_arch = "wasm32"))]
  named_routes: OnceLock<Arc<NamedRouteIndex>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  decompression: OnceLock<Arc<RequestDecompressionConfig>>,
  matched_route: OnceLock<Arc<RouteDescriptor>>,
  #[cfg(not(target_arch = "wasm32"))]
  matched_params: OnceLock<MatchedParams>,
  #[cfg(not(target_arch = "wasm32"))]
  matched_active: AtomicBool,
}

impl Clone for RequestInner {
  #[cold]
  #[inline(never)]
  fn clone(&self) -> Self {
    fn clone_once<T>(src: &OnceLock<Arc<T>>, dst: &OnceLock<Arc<T>>) {
      if let Some(v) = src.get() {
        let _ = dst.set(Arc::clone(v));
      }
    }
    let body = {
      let mut slot = lock(&self.body);
      match &mut *slot {
        IncomingBody::Empty => IncomingBody::Empty,
        IncomingBody::Buffered(b) => IncomingBody::Buffered(b.clone()),
        #[cfg(not(target_arch = "wasm32"))]
        IncomingBody::NtexSlabShared(s) => IncomingBody::NtexSlabShared(Arc::clone(s)),
        #[cfg(not(target_arch = "wasm32"))]
        IncomingBody::NtexSlabUnique(_) => {
          let shared = Arc::new(Mutex::new(None));
          if let IncomingBody::NtexSlabUnique(h) = std::mem::replace(&mut *slot, IncomingBody::NtexSlabShared(Arc::clone(&shared))) {
            *lock(&shared) = Some(h);
          }
          IncomingBody::NtexSlabShared(shared)
        }
        #[cfg(not(target_arch = "wasm32"))]
        IncomingBody::PayloadError(e) => IncomingBody::PayloadError(Box::new((e.0.clone(), e.1.clone()))),
        IncomingBody::Consumed => IncomingBody::Consumed,
      }
    };
    let cloned = Request::new_inner(self.method.clone(), self.url.clone(), self.path_len, self.headers.clone(), body, self.body_limit.load(Ordering::Acquire), self.remote_ip);
    cloned.is_tls.store(self.is_tls.load(Ordering::Acquire), Ordering::Release);
    #[cfg(feature = "forwarded")]
    clone_once(&self.trust_proxy, &cloned.trust_proxy);
    if let Some(l) = self.lazy.get()
      && let Some(e) = read(&l.extensions).clone()
    {
      let _ = cloned.lazy.set(Box::new(LazyRequestData { extensions: RwLock::new(Some(e)), ..Default::default() }));
    }
    clone_once(&self.app_state, &cloned.app_state);
    #[cfg(not(target_arch = "wasm32"))]
    clone_once(&self.named_routes, &cloned.named_routes);
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    clone_once(&self.decompression, &cloned.decompression);
    clone_once(&self.matched_route, &cloned.matched_route);
    #[cfg(not(target_arch = "wasm32"))]
    {
      if let Some(p) = self.matched_params.get() {
        let _ = cloned.matched_params.set(p.clone());
      }
      cloned.matched_active.store(self.matched_active.load(Ordering::Acquire), Ordering::Release);
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    cloned.decompression_override.store(self.decompression_override.load(Ordering::Acquire), Ordering::Release);
    cloned
  }
}

const TARGET_BYTE_LUT: [u8; 256] = {
  let mut t = [2u8; 256];
  let mut i = 0x21usize;
  while i < 0x7f {
    let b = i as u8;
    if !matches!(b, b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}') {
      t[i] = if b == b'%' { 1 } else { 0 };
    }
    i += 1;
  }
  t
};

#[cfg(not(target_arch = "wasm32"))]
pub(in crate::runtime) struct RouteStep {
  params: Option<MatchedParams>,
  route: Option<Arc<RouteDescriptor>>,
  state: Option<Arc<AppStateMap>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RouteStep {
  #[inline]
  pub(in crate::runtime) fn new(params: Option<MatchedParams>, route: Option<Arc<RouteDescriptor>>, state: Option<Arc<AppStateMap>>) -> Arc<Self> {
    Arc::new(Self { params, route, state })
  }
}

#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  #[cfg(not(target_arch = "wasm32"))]
  step: Option<Arc<RouteStep>>,
}

#[cfg(not(target_arch = "wasm32"))]
const _: () = assert!(size_of::<Request>() == 2 * size_of::<usize>());

macro_rules! verb_ctors {
  ($($f:ident => $m:literal),* $(,)?) => {
    $(#[inline] pub fn $f(u: impl Into<String>) -> Self {
      Self::build(Cow::Borrowed($m), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None)
    })*
  };
}

impl Request {
  verb_ctors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD", options => "OPTIONS");

  pub fn new(m: impl Into<String>, u: impl Into<String>, h: Headers, b: Option<Vec<u8>>, lim: BodyLimit) -> Self {
    Self::build(canonical_method(&m.into()), u.into(), h, b.filter(|x| !x.is_empty()).map_or(IncomingBody::Empty, |x| IncomingBody::Buffered(x.into())), lim, None)
  }

  pub fn method_url(m: impl AsRef<str>, u: impl Into<String>) -> Self {
    Self::build(canonical_method(m.as_ref()), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None)
  }

  fn lazy(&self) -> &LazyRequestData {
    self.inner.lazy.get_or_init(|| Box::new(LazyRequestData::default()))
  }

  #[inline]
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.apply_header(k.as_ref(), v.into(), false);
    self
  }

  pub fn with_append_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.apply_header(k.as_ref(), v.into(), true);
    self
  }

  pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
    let b = body.into();
    *lock(&Arc::make_mut(&mut self.inner).body) = if b.is_empty() { IncomingBody::Empty } else { IncomingBody::Buffered(b.into()) };
    self
  }

  pub fn with_text(mut self, text: impl Into<String>) -> Self {
    if !self.inner.headers.contains("content-type") {
      Arc::make_mut(&mut self.inner).headers.set_sanitized("content-type", "text/plain; charset=utf-8");
    }
    self.with_body(text.into().into_bytes())
  }

  #[cfg(feature = "json")]
  pub fn with_json<T: Serialize + ?Sized>(self, value: &T) -> Res<Self> {
    let body = serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(self.with_header("content-type", "application/json").with_body(body))
  }

  pub fn with_body_limit(mut self, lim: BodyLimit) -> Self {
    Arc::make_mut(&mut self.inner).body_limit.store(encode_body_limit(lim), Ordering::Release);
    self
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) fn from_ntex(m: &str, url: String, h: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    Self::build(canonical_method(m), url, h, body, lim, remote_ip)
  }

  #[inline]
  pub fn method(&self) -> &str {
    &self.inner.method
  }

  #[inline]
  pub(crate) fn method_cow(&self) -> Cow<'static, str> {
    self.inner.method.clone()
  }

  #[inline]
  pub fn url(&self) -> &str {
    &self.inner.url
  }

  #[inline]
  pub fn path(&self) -> &str {
    &self.inner.url[..self.inner.path_len]
  }

  #[inline]
  pub fn raw_query(&self) -> Option<&str> {
    (self.inner.path_len < self.inner.url.len()).then(|| &self.inner.url[self.inner.path_len + 1..])
  }

  pub fn query_as<T: DeserializeOwned>(&self) -> Res<T> {
    serde_urlencoded::from_str(self.raw_query().unwrap_or("")).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_QUERY"))
  }

  pub fn remote_addr(&self) -> Option<&str> {
    self.inner.remote_ip.map(|ip| self.lazy().remote_addr.get_or_init(|| ip.to_string()).as_str())
  }

  #[inline]
  pub fn remote_ip(&self) -> Option<std::net::IpAddr> {
    self.inner.remote_ip
  }

  pub fn with_tls(mut self, is_tls: bool) -> Self {
    Arc::make_mut(&mut self.inner).is_tls.store(is_tls, Ordering::Release);
    self
  }

  #[cfg(feature = "forwarded")]
  pub fn with_trust_proxy(self, trust_proxy: crate::middleware::forwarded::TrustProxyConfig) -> Self {
    self.with_trust_proxy_policy(trust_proxy, crate::middleware::forwarded::ForwardedHeaderPolicy::default())
  }

  #[cfg(feature = "forwarded")]
  pub fn with_trust_proxy_policy(mut self, trust_proxy: crate::middleware::forwarded::TrustProxyConfig, policy: crate::middleware::forwarded::ForwardedHeaderPolicy) -> Self {
    let m = trust_proxy.compile_with_policy(policy);
    let inner = Arc::make_mut(&mut self.inner);
    inner.trust_proxy = OnceLock::new();
    if m.needs_xff() {
      let _ = inner.trust_proxy.set(Arc::new(m));
    }
    Self::reset_lazy(inner, |l| l.forwarded_host = OnceLock::new());
    self
  }

  #[cfg(feature = "forwarded")]
  #[inline]
  fn trusted_proxy_peer(&self) -> Option<(std::net::IpAddr, &crate::middleware::forwarded::TrustProxyMatcher)> {
    let matcher = self.inner.trust_proxy.get()?;
    let peer = self.inner.remote_ip?;
    matcher.is_trusted_peer(peer).then_some((peer, matcher.as_ref()))
  }

  pub fn client_ip(&self) -> Option<std::net::IpAddr> {
    let peer = self.inner.remote_ip?;
    #[cfg(feature = "forwarded")]
    if let Some(matcher) = self.inner.trust_proxy.get() {
      return Some(matcher.resolve_client_ip_from_headers(peer, &self.inner.headers));
    }
    Some(cordis_http::normalize_ip(peer))
  }

  pub fn ips(&self) -> Vec<std::net::IpAddr> {
    #[cfg(feature = "forwarded")]
    if let (Some(peer), Some(matcher)) = (self.inner.remote_ip, self.inner.trust_proxy.get()) {
      return matcher.resolve_ips_from_headers(peer, &self.inner.headers);
    }
    Vec::new()
  }

  pub fn scheme(&self) -> &'static str {
    #[cfg(feature = "forwarded")]
    if let Some((peer, matcher)) = self.trusted_proxy_peer()
      && let Some(p) = matcher.resolve_forwarded_proto(peer, &self.inner.headers).as_deref()
    {
      if p.eq_ignore_ascii_case("https") {
        return "https";
      }
      if p.eq_ignore_ascii_case("http") {
        return "http";
      }
    }
    if self.inner.is_tls.load(Ordering::Acquire) { "https" } else { "http" }
  }

  #[inline]
  pub fn is_secure(&self) -> bool {
    self.scheme() == "https"
  }

  pub fn host(&self) -> Option<&str> {
    #[cfg(feature = "forwarded")]
    if let Some((peer, matcher)) = self.trusted_proxy_peer() {
      let fwd_host = matcher.resolve_forwarded_host(
        peer,
        &self.inner.headers,
        || self.inner.lazy.get().and_then(|l| l.forwarded_host.get()).map(String::as_str),
        |h| cordis_http::is_valid_http_host(&h).then(|| self.lazy().forwarded_host.get_or_init(|| h).as_str()),
      );
      if let Some(h) = fwd_host
        && cordis_http::is_valid_http_host(h)
      {
        return Some(h);
      }
    }
    self.inner.headers.get("host").map(str::trim).filter(|h| !h.is_empty())
  }

  pub fn hostname(&self) -> Option<&str> {
    let host = self.host()?;
    Some(if host.starts_with('[') {
      match host.find(']') {
        Some(end) => &host[..=end],
        None => host,
      }
    } else {
      host.rsplit_once(':').map_or(host, |(h, _)| h)
    })
  }

  #[inline]
  pub fn headers(&self) -> &Headers {
    &self.inner.headers
  }

  pub fn header(&self, k: &str) -> Option<Cow<'_, str>> {
    self.inner.headers.get_joined(k)
  }

  pub fn header_first(&self, k: &str) -> Option<&str> {
    self.inner.headers.get(k)
  }

  pub fn accepts<'a>(&self, offered: &'a [&'a str]) -> Option<&'a str> {
    http::accept::negotiate_media_type(self.inner.headers.get_joined("accept").as_deref(), offered)
  }

  pub fn params(&self) -> &RouteParams {
    static EMPTY: LazyLock<RouteParams> = LazyLock::new(RouteParams::default);
    self.active_params().map_or(&EMPTY, |p| p.materialized.get_or_init(|| p.to_route_params(self.path())).as_ref())
  }

  #[inline]
  pub fn param(&self, k: &str) -> Option<&str> {
    self.active_params().and_then(|p| p.get(k, self.path()))
  }

  #[inline]
  pub fn params_as<T: DeserializeOwned>(&self) -> Res<T> {
    T::deserialize(ParamsDeserializer { params: self.active_params(), path: self.path() }).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"))
  }

  pub fn insert_ext<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
    write(&self.lazy().extensions).get_or_insert_with(HashMap::new).insert(TypeId::of::<T>(), Arc::new(value)).and_then(|p| p.downcast::<T>().ok())
  }

  pub fn ext<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.inner.lazy.get().and_then(|l| read(&l.extensions).as_ref().and_then(downcast_arc))
  }

  pub fn remove_ext<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.inner.lazy.get().and_then(|l| write(&l.extensions).as_mut().and_then(|m| m.remove(&TypeId::of::<T>()))).and_then(|v| v.downcast::<T>().ok())
  }

  pub fn has_ext<T: 'static>(&self) -> bool {
    self.inner.lazy.get().is_some_and(|l| read(&l.extensions).as_ref().is_some_and(|m| m.contains_key(&TypeId::of::<T>())))
  }

  #[inline]
  fn scoped_state(&self) -> Option<&AppStateMap> {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(s) = self.step.as_deref().and_then(|s| s.state.as_deref()) {
      return Some(s);
    }
    None
  }

  pub fn state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.scoped_state().and_then(downcast_arc).or_else(|| self.inner.app_state.get().and_then(|m| downcast_arc(m)))
  }

  pub fn has_state<T: 'static>(&self) -> bool {
    self.scoped_state().is_some_and(|m| m.contains_key(&TypeId::of::<T>())) || self.inner.app_state.get().is_some_and(|m| m.contains_key(&TypeId::of::<T>()))
  }

  pub fn state_from<Outer, Inner>(&self) -> Option<Inner>
  where
    Outer: Send + Sync + 'static,
    Inner: crate::extract::FromRef<Outer>,
  {
    self.state::<Outer>().map(|outer| Inner::from_ref(&outer))
  }

  pub fn signed_cookie_verified(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<http::cookie::VerifiedCookie<'_>> {
    http::cookie::verify_cookie_value(name, self.cookie(name)?, ring)
  }

  pub fn signed_cookie(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<&str> {
    self.signed_cookie_verified(name, ring).map(|v| v.value)
  }

  pub fn private_cookie_decrypted(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<http::cookie::DecryptedCookie> {
    http::cookie::decrypt_cookie_value(name, self.cookie(name)?, ring)
  }

  pub fn private_cookie(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<String> {
    self.private_cookie_decrypted(name, ring).map(|v| v.value)
  }

  pub(super) fn effective_body_limit(&self) -> Option<usize> {
    decode_body_limit(self.inner.body_limit.load(Ordering::Acquire))
  }

  pub fn query(&self) -> &[(String, String)] {
    let Some(raw) = self.raw_query() else { return &[] };
    self.lazy().query.get_or_init(|| url::form_urlencoded::parse(raw.as_bytes()).into_owned().collect())
  }

  pub fn cookies(&self) -> &HashMap<String, String> {
    self.lazy().cookies.get_or_init(|| {
      let mut m = HashMap::new();
      self.inner.headers.get_all_iter("cookie").for_each(|v| http::cookie::parse_cookie_header_into(v, &mut m));
      m
    })
  }

  fn new_inner(method: Cow<'static, str>, url: String, path_len: usize, headers: Headers, body: IncomingBody, limit: usize, remote_ip: Option<std::net::IpAddr>) -> RequestInner {
    RequestInner { method, url, path_len, headers, remote_ip, body: Mutex::new(body), body_limit: AtomicUsize::new(limit), ..Default::default() }
  }

  fn reset_lazy(inner: &mut RequestInner, f: impl FnOnce(&mut LazyRequestData)) {
    if let Some(l) = inner.lazy.get_mut() {
      f(l);
    }
  }

  fn invalidate_header_caches(inner: &mut RequestInner, cookie: bool, #[cfg(feature = "forwarded")] forwarded: bool) {
    if cookie {
      Self::reset_lazy(inner, |l| l.cookies = OnceLock::new());
    }
    #[cfg(feature = "forwarded")]
    if forwarded {
      Self::reset_lazy(inner, |l| l.forwarded_host = OnceLock::new());
    }
  }

  fn apply_header(&mut self, k: &str, v: String, append: bool) {
    bail_if!(!cordis_http::is_valid_http_token(k));
    let v = match cordis_http::sanitize_header_value(&v) {
      Cow::Borrowed(_) => v,
      Cow::Owned(s) => s,
    };
    let inner = Arc::make_mut(&mut self.inner);
    (if append { Headers::append } else { Headers::set })(&mut inner.headers, k, v);
    Self::invalidate_header_caches(
      inner,
      k.eq_ignore_ascii_case("cookie"),
      #[cfg(feature = "forwarded")]
      k.eq_ignore_ascii_case("forwarded"),
    );
  }

  #[inline]
  fn active_params(&self) -> Option<&MatchedParams> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      if let Some(step) = self.step.as_deref() {
        return step.params.as_ref();
      }
      self.inner.matched_active.load(Ordering::Acquire).then(|| self.inner.matched_params.get()).flatten()
    }
    #[cfg(target_arch = "wasm32")]
    None
  }

  pub fn with_headers(mut self, headers: Headers) -> Self {
    let has_cookie = headers.contains("cookie");
    #[cfg(feature = "forwarded")]
    let has_forwarded = headers.contains("forwarded");
    let inner = Arc::make_mut(&mut self.inner);
    inner.headers.extend_from(&headers);
    Self::invalidate_header_caches(
      inner, has_cookie, #[cfg(feature = "forwarded")]
      has_forwarded,
    );
    self
  }

  pub fn with_remote_ip(mut self, ip: std::net::IpAddr) -> Self {
    let inner = Arc::make_mut(&mut self.inner);
    inner.remote_ip = Some(ip);
    Self::reset_lazy(inner, |l| {
      l.remote_addr = OnceLock::new();
      #[cfg(feature = "forwarded")]
      {
        l.forwarded_host = OnceLock::new();
      }
    });
    self
  }

  fn build(method: Cow<'static, str>, url: String, headers: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    let path_len = cordis_integrity::find_byte_swar(url.as_bytes(), b'?').unwrap_or(url.len());
    Self {
      inner: Arc::new(Self::new_inner(method, url, path_len, headers, body, encode_body_limit(lim), remote_ip)),
      #[cfg(not(target_arch = "wasm32"))]
      step: None,
    }
  }

  pub fn param_as<T: FromStr>(&self, key: &str) -> Res<T>
  where
    T::Err: Display,
  {
    let raw = self.param(key).ok_or_else(|| ServerError::bad_request(format!("missing route parameter: {key}")).with_code("INVALID_PARAM"))?;
    raw.parse::<T>().map_err(|e| ServerError::bad_request(format!("invalid route parameter '{key}': {e}")).with_code("INVALID_PARAM"))
  }

  fn active_route(&self) -> Option<&Arc<RouteDescriptor>> {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(r) = self.step.as_deref().and_then(|s| s.route.as_ref()) {
      return Some(r);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if !self.inner.matched_active.load(Ordering::Acquire) {
      return None;
    }
    self.inner.matched_route.get()
  }

  pub fn matched_route(&self) -> Option<&str> {
    self.active_route().map(|r| r.pattern.full_pattern())
  }

  pub(crate) fn matched_route_descriptor(&self) -> Option<Arc<RouteDescriptor>> {
    self.active_route().map(Arc::clone)
  }

  #[inline]
  pub fn cookie(&self, name: &str) -> Option<&str> {
    (!name.is_empty() && !self.inner.headers.is_empty()).then_some(())?;
    if let Some(map) = self.inner.lazy.get().and_then(|l| l.cookies.get()) {
      return map.get(name).map(String::as_str);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
      let first = self.inner.headers.get_ntex_first(&ntex::http::header::COOKIE)?;
      http::cookie::find_cookie_value(first, name).or_else(|| self.inner.headers.get_all_iter("cookie").skip(1).find_map(|h| http::cookie::find_cookie_value(h, name)))
    }
    #[cfg(target_arch = "wasm32")]
    self.inner.headers.get_all_iter("cookie").find_map(|h| http::cookie::find_cookie_value(h, name))
  }

  #[inline]
  pub fn has_valid_target(&self) -> bool {
    let (m, t) = (self.method().as_bytes(), self.url());
    let bytes = t.as_bytes();
    bail_if!(bytes.is_empty(), false);
    let acc = http::scan_lut_or(bytes, &TARGET_BYTE_LUT);
    if (acc & 2) != 0 || ((acc & 1) != 0 && cordis_http::decode_percent_strict(t).is_err()) {
      false
    } else if bytes[0] == b'/' && m != b"CONNECT" {
      bytes.get(1) != Some(&b'/')
    } else if t == "*" {
      m == b"OPTIONS"
    } else if m == b"CONNECT" {
      !t.contains(['/', '?', '@']) && t.rsplit_once(':').is_some_and(|(h, p)| cordis_http::parse_port_bytes(p.as_bytes()).is_some_and(|port| port != 0) && url::Host::parse(h).is_ok())
    } else {
      url::Url::parse(t).is_ok_and(|u| u.has_host() && !u.authority().contains('@'))
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(in crate::runtime) fn is_valid_live_target(method: &[u8], scheme: Option<&str>, authority: Option<&str>, path_and_query: &str) -> bool {
    #[inline]
    fn valid_percent_escapes(bytes: &[u8]) -> bool {
      let mut i = 0;
      while i < bytes.len() {
        if bytes[i] == b'%' {
          if i + 2 >= bytes.len() || !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
            return false;
          }
          i += 3;
        } else {
          i += 1;
        }
      }
      true
    }
    #[inline]
    fn valid_target_bytes(s: &str) -> bool {
      let bytes = s.as_bytes();
      let acc = http::scan_lut_or(bytes, &TARGET_BYTE_LUT);
      (acc & 2) == 0 && ((acc & 1) == 0 || valid_percent_escapes(bytes))
    }
    match (scheme, authority) {
      (None, None) => {
        if path_and_query.is_empty() || !valid_target_bytes(path_and_query) {
          return false;
        }
        if path_and_query.starts_with('/') && method != b"CONNECT" {
          true
        } else if path_and_query == "*" {
          method == b"OPTIONS"
        } else {
          false
        }
      }
      (None, Some(auth)) => {
        method == b"CONNECT"
          && valid_target_bytes(auth)
          && !auth.contains(['/', '?', '@'])
          && auth.rsplit_once(':').is_some_and(|(h, p)| cordis_http::parse_port_bytes(p.as_bytes()).is_some_and(|port| port != 0) && url::Host::parse(h).is_ok())
      }
      (Some(_), Some(auth)) => method != b"CONNECT" && !auth.is_empty() && !auth.contains('@') && valid_target_bytes(auth) && (path_and_query.is_empty() || valid_target_bytes(path_and_query)),
      (Some(_), None) => false,
    }
  }

  #[inline]
  pub fn query_param(&self, key: &str) -> Option<&str> {
    let raw = self.raw_query()?;
    if self.inner.lazy.get().and_then(|l| l.query.get()).is_none() {
      let has_enc = |s: &str| s.as_bytes().iter().any(|&b| b == b'%' || b == b'+');
      let mut saw_enc = false;
      for part in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if has_enc(k) || (k == key && has_enc(v)) {
          saw_enc = true;
          break;
        }
        bail_if!(k == key, Some(v));
      }
      saw_enc.then_some(())?;
    }
    let q = self.query();
    bail_if!(q.len() <= 12, q.iter().find_map(|(k, v)| (k == key).then_some(v.as_str())));
    let idx = self.lazy().query_index.get_or_init(|| q.iter().enumerate().rev().map(|(i, (k, _))| (k.clone(), i)).collect());
    idx.get(key).and_then(|&i| q.get(i)).map(|(_, v)| v.as_str())
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(in crate::runtime) struct RequestOverrideGuard<'a> {
  req: &'a Request,
  prev_body_limit: Option<usize>,
  #[cfg(feature = "compression")]
  prev_decompression: Option<u8>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for RequestOverrideGuard<'_> {
  #[inline]
  fn drop(&mut self) {
    if let Some(prev) = self.prev_body_limit {
      self.req.inner.body_limit.store(prev, Ordering::Release);
    }
    #[cfg(feature = "compression")]
    if let Some(prev) = self.prev_decompression {
      self.req.inner.decompression_override.store(prev, Ordering::Release);
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Request {
  pub fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    self.inner.named_routes.get().map_or_else(|| Err(NamedRouteIndex::unknown_route_err(name)), |idx| idx.url_for(name, params))
  }

  #[inline]
  pub(in crate::runtime) fn try_activate_direct(&self, route: &Arc<RouteDescriptor>, params: &mut Option<MatchedParams>) -> bool {
    if self.step.is_some() || self.inner.matched_route.get().is_some() || self.inner.matched_route.set(Arc::clone(route)).is_err() {
      return false;
    }
    if let Some(p) = params.take() {
      let _ = self.inner.matched_params.set(p);
    }
    self.inner.matched_active.store(true, Ordering::Release);
    true
  }

  #[inline]
  pub(in crate::runtime) fn deactivate_direct(&self) {
    self.inner.matched_active.store(false, Ordering::Release);
  }

  #[inline]
  pub(in crate::runtime) fn set_matched_step(&self, step: &Arc<RouteStep>) {
    if let Some(r) = step.route.as_ref()
      && self.inner.matched_route.set(Arc::clone(r)).is_ok()
    {
      if let Some(p) = step.params.as_ref() {
        let _ = self.inner.matched_params.set(p.clone());
      }
      self.inner.matched_active.store(true, Ordering::Release);
    }
  }

  #[inline]
  pub(in crate::runtime) fn with_prebuilt_step(&self, step: &Arc<RouteStep>) -> Self {
    Self { inner: Arc::clone(&self.inner), step: Some(Arc::clone(step)) }
  }

  #[inline]
  pub(in crate::runtime) fn with_step(&self, params: Option<MatchedParams>, route: Option<Arc<RouteDescriptor>>, state: Option<Arc<AppStateMap>>) -> Self {
    Self { inner: Arc::clone(&self.inner), step: Some(RouteStep::new(params, route, state)) }
  }

  #[inline]
  pub(in crate::runtime) fn with_scoped_state(&self, state: Option<Arc<AppStateMap>>) -> Self {
    let Some(state) = state else { return self.clone() };
    let (params, route) = (self.active_params().cloned(), self.active_route().cloned());
    Self { inner: Arc::clone(&self.inner), step: Some(RouteStep::new(params, route, Some(state))) }
  }

  #[inline]
  pub(in crate::runtime) fn attach_context(
    &self, app_state: Option<&Arc<AppStateMap>>, named: Option<&Arc<NamedRouteIndex>>, #[cfg(feature = "compression")] decomp: Option<&Arc<RequestDecompressionConfig>>, is_tls: bool,
    #[cfg(feature = "forwarded")] trust_proxy: Option<&Arc<crate::middleware::forwarded::TrustProxyMatcher>>,
  ) {
    fn set_once<T>(src: Option<&Arc<T>>, dst: &OnceLock<Arc<T>>) {
      if let Some(v) = src {
        let _ = dst.set(Arc::clone(v));
      }
    }
    set_once(app_state, &self.inner.app_state);
    set_once(named, &self.inner.named_routes);
    #[cfg(feature = "compression")]
    set_once(decomp, &self.inner.decompression);
    if is_tls {
      self.inner.is_tls.store(true, Ordering::Release);
    }
    #[cfg(feature = "forwarded")]
    set_once(trust_proxy, &self.inner.trust_proxy);
  }

  #[inline]
  pub(in crate::runtime) fn override_guard(&self, lim: BodyLimit, #[cfg(feature = "compression")] decomp: Option<bool>) -> RequestOverrideGuard<'_> {
    fn swap_if<T: PartialEq + Copy>(prev: T, next: T, store: impl FnOnce(T)) -> Option<T> {
      (prev != next).then(|| {
        store(next);
        prev
      })
    }
    let prev_body_limit = swap_if(self.inner.body_limit.load(Ordering::Acquire), encode_body_limit(lim), |v| self.inner.body_limit.store(v, Ordering::Release));
    #[cfg(feature = "compression")]
    let prev_decompression =
      swap_if(self.inner.decompression_override.load(Ordering::Acquire), decomp.map_or(0, |b| 1 + u8::from(b)), |v| self.inner.decompression_override.store(v, Ordering::Release));
    RequestOverrideGuard {
      req: self,
      prev_body_limit,
      #[cfg(feature = "compression")]
      prev_decompression,
    }
  }
}
