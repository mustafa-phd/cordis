#[cfg(not(target_arch = "wasm32"))]
use crate::NativeBytes;
use crate::protocol::{RouteDescriptor, RoutePatternDescriptor};
#[cfg(not(target_arch = "wasm32"))]
use crate::router::{NamedRouteIndex, UrlParam};
#[cfg(not(target_arch = "wasm32"))]
use crate::server::NtexPayloadHandle;
use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError, downcast_arc, http};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use crate::{CompressionEncoding, RequestDecompressionConfig};
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits};
use futures_util::stream;
#[cfg(feature = "json")]
use serde::Serialize;
use serde::de::{self, DeserializeOwned, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicUsize, Ordering};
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
pub(crate) fn payload_too_large() -> ServerError {
  ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE")
}
fn into_bytes(b: InnerBytes) -> Bytes {
  #[cfg(not(target_arch = "wasm32"))]
  return Bytes::from_owner(b);
  #[cfg(target_arch = "wasm32")]
  b
}
pub(crate) fn descriptor_full_pattern(desc: &RouteDescriptor) -> &str {
  let RoutePatternDescriptor::Pattern { full_pattern, .. } = &desc.pattern;
  full_pattern.as_str()
}
fn canonical_method(m: &str) -> Cow<'static, str> {
  ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"].into_iter().find(|&k| k == m).map_or_else(|| Cow::Owned(m.to_ascii_uppercase()), Cow::Borrowed)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum NtexSlabBody {
  Unique(NtexPayloadHandle),
  Shared(Arc<Mutex<Option<NtexPayloadHandle>>>),
}
#[derive(Default)]
pub(crate) enum IncomingBody {
  #[default]
  Empty,
  Buffered(InnerBytes),
  #[cfg(not(target_arch = "wasm32"))]
  NtexSlab(NtexSlabBody),
  #[cfg(not(target_arch = "wasm32"))]
  PayloadError(Box<(Option<InnerBytes>, ServerError)>),
  Consumed,
}
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
mod params {
  use super::RouteParams;
  #[cfg(not(target_arch = "wasm32"))]
  use std::borrow::Cow;
  use std::collections::BTreeMap;
  use std::sync::{Arc, OnceLock};
  const NO_WILDCARD: (u32, u32) = (u32::MAX, u32::MAX);
  pub(super) enum ParamVal {
    Slice(u32, u32),
    Owned(String),
  }
  impl ParamVal {
    #[inline]
    fn as_str<'a>(&'a self, path: &'a str) -> &'a str {
      match self {
        Self::Slice(s, e) => &path[*s as usize..*e as usize],
        Self::Owned(s) => s.as_str(),
      }
    }
  }
  pub struct ParamSchema {
    pub(super) names: Box<[Box<str>]>,
    pub(super) wildcard_name: Option<Box<str>>,
    pub(super) has_dup_names: bool,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl ParamSchema {
    pub fn new(names: Box<[Box<str>]>, wildcard_name: Option<Box<str>>) -> Self {
      let has_dup_names = (0..names.len()).any(|i| names[i + 1..].iter().any(|p| p == &names[i]));
      Self { names, wildcard_name, has_dup_names }
    }
  }
  pub(super) enum MatchedVals {
    Slices { vals: [(u32, u32); 4], len: u8, wildcard: (u32, u32) },
    General(Box<(Box<[ParamVal]>, Option<ParamVal>)>),
  }
  impl MatchedVals {
    #[inline]
    pub(super) fn len(&self) -> usize {
      match self {
        Self::Slices { len, .. } => *len as usize,
        Self::General(g) => g.0.len(),
      }
    }
    #[inline]
    pub(super) fn get_val<'a>(&'a self, idx: usize, path: &'a str) -> Option<&'a str> {
      match self {
        Self::Slices { vals, len, .. } => (idx < *len as usize).then(|| &path[vals[idx].0 as usize..vals[idx].1 as usize]),
        Self::General(g) => g.0.get(idx).map(|v| v.as_str(path)),
      }
    }
    #[inline]
    pub(super) fn wildcard<'a>(&'a self, path: &'a str) -> Option<&'a str> {
      match self {
        Self::Slices { wildcard, .. } => (*wildcard != NO_WILDCARD).then(|| &path[wildcard.0 as usize..wildcard.1 as usize]),
        Self::General(g) => g.1.as_ref().map(|w| w.as_str(path)),
      }
    }
  }
  pub struct MatchedParams {
    pub(super) schema: Arc<ParamSchema>,
    pub(super) vals: MatchedVals,
    pub(super) materialized: OnceLock<Box<RouteParams>>,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl MatchedParams {
    #[inline(always)]
    fn sub_range(full_path: &str, sub: &str) -> Option<(u32, u32)> {
      let (base, ptr) = (full_path.as_ptr() as usize, sub.as_ptr() as usize);
      let end = ptr.saturating_add(sub.len());
      (ptr >= base && end <= base.saturating_add(full_path.len())).then(|| Some((u32::try_from(ptr - base).ok()?, u32::try_from(end - base).ok()?))).flatten()
    }
    #[cold]
    #[inline(never)]
    fn build_general_vals<'a>(full_path: &'a str, vals: &[&'a str], wc: Option<Cow<'a, str>>) -> MatchedVals {
      let to_val = |s: Cow<'_, str>| match s {
        Cow::Borrowed("") => ParamVal::Slice(0, 0),
        Cow::Borrowed(sub) => Self::sub_range(full_path, sub).map_or_else(|| ParamVal::Owned(sub.to_owned()), |(st, en)| ParamVal::Slice(st, en)),
        Cow::Owned(owned) => ParamVal::Owned(owned),
      };
      let pvals: Box<[ParamVal]> = vals.iter().map(|&v| to_val(if v.as_bytes().contains(&b'%') { crate::http::decode_percent_lenient(v) } else { Cow::Borrowed(v) })).collect();
      MatchedVals::General(Box::new((pvals, wc.map(to_val))))
    }
    #[inline(always)]
    pub fn build<'a>(full_path: &'a str, schema: &Arc<ParamSchema>, vals: &[&'a str], wc: Option<Cow<'a, str>>) -> Self {
      let count = schema.names.len().min(vals.len());
      let wc_slice = match &wc {
        None => Some(NO_WILDCARD),
        Some(Cow::Borrowed("")) => Some((0, 0)),
        Some(Cow::Borrowed(sub)) => Self::sub_range(full_path, sub),
        Some(Cow::Owned(_)) => None,
      };
      let mut arr = [(0u32, 0u32); 4];
      let vals_body = if count <= 4
        && let Some(wildcard) = wc_slice
        && vals[..count].iter().enumerate().all(|(i, &v)| {
          !v.as_bytes().contains(&b'%')
            && Self::sub_range(full_path, v).is_some_and(|r| {
              arr[i] = r;
              true
            })
        }) {
        MatchedVals::Slices { vals: arr, len: count as u8, wildcard }
      } else {
        Self::build_general_vals(full_path, &vals[..count], wc)
      };
      Self { schema: Arc::clone(schema), vals: vals_body, materialized: OnceLock::new() }
    }
  }
  impl MatchedParams {
    #[inline]
    pub(super) fn named_len(&self) -> usize {
      self.vals.len().min(self.schema.names.len())
    }
    #[inline]
    pub(super) fn get<'a>(&'a self, key: &str, path: &'a str) -> Option<&'a str> {
      if self.schema.wildcard_name.as_deref() == Some(key)
        && let Some(w) = self.vals.wildcard(path)
      {
        return Some(w);
      }
      (0..self.named_len()).rev().find_map(|i| (self.schema.names[i].as_ref() == key).then(|| self.vals.get_val(i, path)).flatten())
    }
    pub(super) fn to_route_params(&self, path: &str) -> Box<RouteParams> {
      let mut named: BTreeMap<String, String> = (0..self.named_len()).filter_map(|i| self.vals.get_val(i, path).map(|v| (self.schema.names[i].to_string(), v.to_owned()))).collect();
      let wildcard = self.vals.wildcard(path).map(str::to_owned);
      if let (Some(wn), Some(wv)) = (&self.schema.wildcard_name, &wildcard) {
        named.insert(wn.to_string(), wv.clone());
      }
      Box::new(RouteParams { named, wildcard })
    }
  }
}
#[cfg_attr(target_arch = "wasm32", allow(unused_imports))]
pub(crate) use params::MatchedParams;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use params::ParamSchema;
pub(crate) type AppStateMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;
#[derive(Default)]
struct LazyRequestData {
  query: OnceLock<Vec<(String, String)>>,
  query_index: OnceLock<HashMap<String, usize>>,
  remote_addr: OnceLock<String>,
  cookies: OnceLock<HashMap<String, String>>,
  extensions: RwLock<Option<AppStateMap>>,
  app_state: OnceLock<Arc<AppStateMap>>,
  #[cfg(not(target_arch = "wasm32"))]
  named_routes: OnceLock<Arc<NamedRouteIndex>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  decompression: OnceLock<Arc<RequestDecompressionConfig>>,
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
  lazy: OnceLock<Box<LazyRequestData>>,
  matched_route: OnceLock<Arc<RouteDescriptor>>,
}
impl Clone for RequestInner {
  #[cold]
  #[inline(never)]
  fn clone(&self) -> Self {
    fn clone_once<T>(src: &OnceLock<Arc<T>>, dst: &OnceLock<Arc<T>>) -> bool {
      src.get().is_some_and(|v| dst.set(Arc::clone(v)).is_ok())
    }
    let body = match &mut *lock(&self.body) {
      IncomingBody::Empty => IncomingBody::Empty,
      IncomingBody::Buffered(b) => IncomingBody::Buffered(b.clone()),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlab(slot) => {
        let shared = match slot {
          NtexSlabBody::Shared(s) => Arc::clone(s),
          NtexSlabBody::Unique(_) => {
            let shared = Arc::new(Mutex::new(None));
            if let NtexSlabBody::Unique(h) = std::mem::replace(slot, NtexSlabBody::Shared(Arc::clone(&shared))) {
              *lock(&shared) = Some(h);
            }
            shared
          }
        };
        IncomingBody::NtexSlab(NtexSlabBody::Shared(shared))
      }
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::PayloadError(e) => IncomingBody::PayloadError(Box::new((e.0.clone(), e.1.clone()))),
      IncomingBody::Consumed => IncomingBody::Consumed,
    };
    let cloned = Request::new_inner(self.method.clone(), self.url.clone(), self.path_len, self.headers.clone(), body, self.body_limit.load(Ordering::Acquire), self.remote_ip);
    if let Some(l) = self.lazy.get() {
      let mut lazy = Box::<LazyRequestData>::default();
      let any = read(&l.extensions).clone().is_some_and(|e| {
        lazy.extensions = RwLock::new(Some(e));
        true
      }) | clone_once(&l.app_state, &lazy.app_state);
      #[cfg(not(target_arch = "wasm32"))]
      let any = any | clone_once(&l.named_routes, &lazy.named_routes);
      #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
      let any = any | clone_once(&l.decompression, &lazy.decompression);
      any.then(|| cloned.lazy.set(lazy));
    }
    clone_once(&self.matched_route, &cloned.matched_route);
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
enum RouteStep {
  Params(MatchedParams),
  Step { params: Option<Arc<MatchedParams>>, route: Option<Arc<RouteDescriptor>>, state: Option<Arc<AppStateMap>> },
}
#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  #[cfg(not(target_arch = "wasm32"))]
  step: Option<Arc<RouteStep>>,
}
#[cfg(not(target_arch = "wasm32"))]
const _: () = assert!(std::mem::size_of::<Request>() == 2 * std::mem::size_of::<usize>());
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
    (!self.inner.headers.has("content-type")).then(|| Arc::make_mut(&mut self.inner).headers.set_sanitized("content-type", "text/plain; charset=utf-8"));
    self.with_body(text.into().into_bytes())
  }
  #[cfg(feature = "json")]
  pub fn with_json<T: Serialize + ?Sized>(self, value: &T) -> Res<Self> {
    Ok(self.with_header("content-type", "application/json").with_body(serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?))
  }
  pub fn with_body_limit(mut self, lim: BodyLimit) -> Self {
    Arc::make_mut(&mut self.inner).body_limit.store(encode_body_limit(lim), Ordering::Release);
    self
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn from_ntex(m: &str, url: String, h: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    Self::build(canonical_method(m), url, h, body, lim, remote_ip)
  }
  #[inline]
  pub fn method(&self) -> &str {
    &self.inner.method
  }
  #[inline]
  pub fn url(&self) -> &str {
    &self.inner.url
  }
  #[inline]
  pub fn path(&self) -> &str {
    &self.inner.url[..self.inner.path_len]
  }
  pub fn query_as<T: DeserializeOwned>(&self) -> Res<T> {
    serde_urlencoded::from_str(if self.inner.path_len == self.inner.url.len() { "" } else { &self.inner.url[self.inner.path_len + 1..] })
      .map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_QUERY"))
  }
  pub fn remote_addr(&self) -> Option<&str> {
    self.inner.remote_ip.map(|ip| self.lazy().remote_addr.get_or_init(|| ip.to_string()).as_str())
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
  pub(crate) fn remote_ip(&self) -> Option<std::net::IpAddr> {
    self.inner.remote_ip
  }
  #[inline]
  pub fn headers(&self) -> &Headers {
    &self.inner.headers
  }
  pub fn header(&self, k: &str) -> Option<Cow<'_, str>> {
    self.inner.headers.get_joined(k)
  }
  pub fn header_first(&self, k: &str) -> Option<&str> {
    self.inner.headers.get_first(k)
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
    if let Some(RouteStep::Step { state: Some(s), .. }) = self.step.as_deref() {
      return Some(s);
    }
    None
  }
  pub fn state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.scoped_state().and_then(downcast_arc).or_else(|| self.inner.lazy.get().and_then(|l| l.app_state.get()).and_then(|m| downcast_arc(m)))
  }
  pub fn has_state<T: 'static>(&self) -> bool {
    self.scoped_state().is_some_and(|m| m.contains_key(&TypeId::of::<T>())) || self.inner.lazy.get().and_then(|l| l.app_state.get()).is_some_and(|m| m.contains_key(&TypeId::of::<T>()))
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
  fn effective_body_limit(&self) -> Option<usize> {
    decode_body_limit(self.inner.body_limit.load(Ordering::Acquire))
  }
  pub fn query(&self) -> &[(String, String)] {
    if self.inner.path_len == self.inner.url.len() {
      &[]
    } else {
      self.lazy().query.get_or_init(|| url::form_urlencoded::parse(&self.inner.url.as_bytes()[self.inner.path_len + 1..]).into_owned().collect())
    }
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
  fn apply_header(&mut self, k: &str, v: String, append: bool) {
    bail_if!(!cordis_http::is_valid_http_token(k));
    let v = match cordis_http::sanitize_header_value(&v) {
      Cow::Borrowed(_) => v,
      Cow::Owned(s) => s,
    };
    let inner = Arc::make_mut(&mut self.inner);
    (if append { Headers::append } else { Headers::set })(&mut inner.headers, k, v);
    k.eq_ignore_ascii_case("cookie").then(|| Self::reset_lazy(inner, |l| l.cookies = OnceLock::new()));
  }
  #[inline]
  fn active_params(&self) -> Option<&MatchedParams> {
    #[cfg(not(target_arch = "wasm32"))]
    match self.step.as_deref()? {
      RouteStep::Params(p) => Some(p),
      RouteStep::Step { params, .. } => params.as_deref(),
    }
    #[cfg(target_arch = "wasm32")]
    None
  }
  pub fn with_headers(mut self, headers: Headers) -> Self {
    let (has_cookie, inner) = (headers.has("cookie"), Arc::make_mut(&mut self.inner));
    inner.headers.extend_from(&headers);
    has_cookie.then(|| Self::reset_lazy(inner, |l| l.cookies = OnceLock::new()));
    self
  }
  pub fn with_remote_ip(mut self, ip: std::net::IpAddr) -> Self {
    let inner = Arc::make_mut(&mut self.inner);
    inner.remote_ip = Some(ip);
    Self::reset_lazy(inner, |l| l.remote_addr = OnceLock::new());
    self
  }
  fn check_form_content_type(&self) -> Res<()> {
    let bad = self
      .inner
      .headers
      .get_first("content-type")
      .and_then(|ct| ct.split(';').next())
      .map(http::trim_http_ows)
      .is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    ensure!(!bad, ServerError::unsupported_media_type("Unsupported Media Type"));
    Ok(())
  }
  fn take_checked_body(&self) -> Res<(Option<usize>, IncomingBody)> {
    let lim = self.effective_body_limit();
    match std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed) {
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      other => Ok((lim, other)),
    }
  }
  fn build(method: Cow<'static, str>, url: String, headers: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self {
    const QMARK: u64 = u64::from_ne_bytes([b'?'; 8]);
    let path_len = http::find_byte_swar(url.as_bytes(), |w| cordis_integrity::ascii::has_zero_byte(w ^ QMARK), |b| b == b'?').unwrap_or(url.len());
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
    if let Some(RouteStep::Step { route: Some(route), .. }) = self.step.as_deref() {
      return Some(route);
    }
    self.inner.matched_route.get()
  }
  pub fn matched_route(&self) -> Option<&str> {
    self.active_route().map(|r| descriptor_full_pattern(r))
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
  #[inline]
  pub fn query_param(&self, key: &str) -> Option<&str> {
    (self.inner.path_len != self.inner.url.len()).then_some(())?;
    if self.inner.lazy.get().and_then(|l| l.query.get()).is_none() {
      let has_enc = |s: &str| s.as_bytes().iter().any(|&b| b == b'%' || b == b'+');
      let mut saw_enc = false;
      for part in self.inner.url[self.inner.path_len + 1..].split('&').filter(|p| !p.is_empty()) {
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
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  fn resolve_content_encodings(&self) -> Res<Option<(Vec<CompressionEncoding>, usize)>> {
    let ovr = self.inner.decompression_override.load(Ordering::Acquire);
    bail_if!(ovr == 1 || !self.inner.headers.contains_ntex(&ntex::http::header::CONTENT_ENCODING), Ok(None));
    static DEFAULT_DECOMP: LazyLock<RequestDecompressionConfig> = LazyLock::new(RequestDecompressionConfig::default);
    let cfg = self.inner.lazy.get().and_then(|l| l.decompression.get()).map_or(&*DEFAULT_DECOMP, Arc::as_ref);
    bail_if!(ovr == 0 && !cfg.enabled, Ok(None));
    let mut encs = Vec::new();
    for tok in cordis_http::iter_content_encoding_tokens(self.inner.headers.get_all_iter("content-encoding")) {
      ensure!(encs.len() < cfg.max_layers, ServerError::bad_request("too many Content-Encoding layers").with_code("INVALID_CONTENT_ENCODING"));
      let Some(enc) = CompressionEncoding::parse(tok).filter(|e| cfg.encodings.contains(e)) else {
        let accept = if cfg.encodings.is_empty() { "identity".to_owned() } else { cfg.encodings.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ") };
        return Err(ServerError::unsupported_media_type(format!("unsupported Content-Encoding: {tok}")).with_code("UNSUPPORTED_CONTENT_ENCODING").with_header("accept-encoding", accept));
      };
      encs.push(enc);
    }
    Ok((!encs.is_empty()).then_some((encs, cfg.max_decompression_ratio)))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn take_slab_handle(s: NtexSlabBody) -> Res<NtexPayloadHandle> {
    match s {
      NtexSlabBody::Unique(h) => Ok(h),
      NtexSlabBody::Shared(s) => lock(&s).take().ok_or_else(|| ServerError::internal("request body already consumed")),
    }
  }
  pub async fn raw_stream(&self) -> Res<BoxByteStream> {
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
    let (lim, body) = self.take_checked_body()?;
    match body {
      IncomingBody::Empty | IncomingBody::Consumed => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(std::future::ready(Ok(into_bytes(b)))))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlab(s) => Ok(Box::pin(Self::take_slab_handle(s)?.into_stream(lim))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::PayloadError(e) => {
        let (pre, err) = *e;
        Ok(match pre {
          Some(c) if lim.is_some_and(|m| c.len() > m) => Box::pin(stream::once(std::future::ready(Err(payload_too_large())))),
          Some(c) => Box::pin(stream::iter([Ok(Bytes::from_owner(c)), Err(err)])),
          None => Box::pin(stream::once(std::future::ready(Err(err)))),
        })
      }
    }
  }
  pub async fn raw_body_bytes(&self) -> Res<Bytes> {
    #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
    let (lim, body) = self.take_checked_body()?;
    match body {
      IncomingBody::Empty | IncomingBody::Consumed => Ok(Bytes::new()),
      IncomingBody::Buffered(b) => Ok(into_bytes(b)),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NtexSlab(s) => Self::take_slab_handle(s)?.read_all(lim).await,
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::PayloadError(e) => {
        let (pre, err) = *e;
        ensure!(!pre.is_some_and(|c| lim.is_some_and(|m| c.len() > m)), payload_too_large());
        Err(err)
      }
    }
  }

  pub async fn stream(&self) -> Res<BoxByteStream> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some((layers, max_ratio)) = self.resolve_content_encodings()? {
      return cordis_http::codec::decompress_stream(self.raw_stream().await?, &layers, self.effective_body_limit(), (max_ratio > 0).then_some(max_ratio), map_decompress_err);
    }
    self.raw_stream().await
  }
  pub async fn body_bytes(&self) -> Res<Bytes> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some((layers, max_ratio)) = self.resolve_content_encodings()? {
      let raw = self.raw_body_bytes().await?;
      bail_if!(raw.is_empty(), Ok(raw));
      return cordis_http::codec::decompress_bytes_layers(raw, layers, self.effective_body_limit(), (max_ratio > 0).then_some(max_ratio)).await.map_err(map_decompress_err);
    }
    self.raw_body_bytes().await
  }
  pub async fn bytes(&self) -> Res<Vec<u8>> {
    Ok(Vec::from(self.body_bytes().await?))
  }
  pub async fn text(&self) -> Res<String> {
    std::str::from_utf8(&self.body_bytes().await?).map(str::to_owned).map_err(|e| ServerError::bad_request(format!("invalid UTF-8: {e}")))
  }
  #[cfg(feature = "json")]
  pub async fn json<T: DeserializeOwned>(&self) -> Res<T> {
    serde_json::from_slice(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_JSON"))
  }
  pub async fn form(&self) -> Res<Vec<(String, String)>> {
    self.check_form_content_type()?;
    Ok(url::form_urlencoded::parse(&self.body_bytes().await?).into_owned().collect())
  }
  pub async fn form_as<T: DeserializeOwned>(&self) -> Res<T> {
    self.check_form_content_type()?;
    serde_urlencoded::from_bytes(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_FORM"))
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    decode_postcard_with_limits(&self.body_bytes().await?, self.effective_body_limit().unwrap_or(usize::MAX), DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => ServerError::bad_request(other.to_string()).with_code("INVALID_POSTCARD"),
    })
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct RequestOverrideGuard<'a> {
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
    self.inner.lazy.get().and_then(|l| l.named_routes.get()).map_or_else(|| Err(NamedRouteIndex::unknown_route_err(name)), |idx| idx.url_for(name, params))
  }
  #[inline]
  pub(crate) fn set_matched_route(&self, route: &Arc<RouteDescriptor>) {
    let _ = self.inner.matched_route.get_or_init(|| Arc::clone(route));
  }
  #[inline]
  pub(crate) fn with_params(&self, params: MatchedParams) -> Self {
    Self { inner: Arc::clone(&self.inner), step: Some(Arc::new(RouteStep::Params(params))) }
  }
  #[inline]
  pub(crate) fn with_step(&self, params: Option<Arc<MatchedParams>>, route: Option<Arc<RouteDescriptor>>, state: Option<Arc<AppStateMap>>) -> Self {
    Self { inner: Arc::clone(&self.inner), step: Some(Arc::new(RouteStep::Step { params, route, state })) }
  }
  #[inline]
  pub(crate) fn with_scoped_state(&self, state: Option<Arc<AppStateMap>>) -> Self {
    let Some(state) = state else { return self.clone() };
    let (params, route) = match self.step.as_deref() {
      Some(RouteStep::Step { params, route, .. }) => (params.clone(), route.clone()),
      _ => (None, None),
    };
    Self { inner: Arc::clone(&self.inner), step: Some(Arc::new(RouteStep::Step { params, route, state: Some(state) })) }
  }

  #[inline]
  pub(crate) fn attach_context(&self, app_state: Option<&Arc<AppStateMap>>, named: Option<&Arc<NamedRouteIndex>>, #[cfg(feature = "compression")] decomp: Option<&Arc<RequestDecompressionConfig>>) {
    fn set_once<T>(src: Option<&Arc<T>>, dst: &OnceLock<Arc<T>>) {
      if let Some(v) = src {
        let _ = dst.set(Arc::clone(v));
      }
    }
    #[cfg(feature = "compression")]
    let any = app_state.is_some() || named.is_some() || decomp.is_some();
    #[cfg(not(feature = "compression"))]
    let any = app_state.is_some() || named.is_some();
    bail_if!(!any);
    let lazy = self.lazy();
    set_once(app_state, &lazy.app_state);
    set_once(named, &lazy.named_routes);
    #[cfg(feature = "compression")]
    set_once(decomp, &lazy.decompression);
  }
  #[inline]
  pub(crate) fn override_guard(&self, lim: BodyLimit, #[cfg(feature = "compression")] decomp: Option<bool>) -> RequestOverrideGuard<'_> {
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(pub(crate) String);
impl RoutePath {
  pub fn new(raw: impl AsRef<str>) -> Self {
    let t = raw.as_ref().trim().trim_matches('/');
    Self(if t.is_empty() { "/".into() } else { format!("/{t}") })
  }
  pub fn as_str(&self) -> &str {
    &self.0
  }
}
impl_from!(&str => RoutePath : |s| Self::new(s); String => RoutePath : |s| Self::new(s));
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  pub named: BTreeMap<String, String>,
  pub wildcard: Option<String>,
}
impl RouteParams {
  pub fn get(&self, key: &str) -> Option<&str> {
    self.named.get(key).map(String::as_str)
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn map_decompress_err(e: cordis_http::HttpError) -> ServerError {
  if e.message().contains("exceeded max_body_bytes") || e.message().contains("exceeded safety ratio") {
    payload_too_large()
  } else {
    ServerError::bad_request(e.to_string()).with_code("INVALID_CONTENT_ENCODING")
  }
}
fn param_err(msg: impl Display) -> de::value::Error {
  de::Error::custom(msg)
}

#[derive(Clone, Copy)]
struct ParamValueDeserializer<'de>(&'de str);
macro_rules! impl_param_de {
  (parse: $($fn_name:ident => $ty:ty, $visit:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      v.$visit(self.0.parse::<$ty>().map_err(|e| param_err(format!("invalid route parameter '{}': {e}", self.0)))?)
    })*
  };
  (unsupported: $($fn_name:ident($($arg:ident: $ty:ty),*) => $msg:literal);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, $($arg: $ty,)* _: V) -> Result<V::Value, Self::Error> {
      Err(param_err($msg))
    })*
  };
  (forward: $($fn_name:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      ParamValueDeserializer(self.single_value()?).$fn_name(v)
    })*
  };
}
impl<'de> de::Deserializer<'de> for ParamValueDeserializer<'de> {
  type Error = de::value::Error;
  serde::forward_to_deserialize_any! { str string identifier }
  #[inline]
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_str(self.0)
  }
  fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_bytes(self.0.as_bytes())
  }
  fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_bytes(v)
  }
  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_some(self)
  }
  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { v.visit_unit() } else { Err(param_err(format!("expected empty unit parameter, got '{}'", self.0))) }
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(v)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    v.visit_newtype_struct(self)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_unit()
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    v.visit_enum(self.0.into_deserializer())
  }
  impl_param_de!(
    parse:
      deserialize_bool => bool, visit_bool;
      deserialize_i8 => i8, visit_i8;
      deserialize_i16 => i16, visit_i16;
      deserialize_i32 => i32, visit_i32;
      deserialize_i64 => i64, visit_i64;
      deserialize_i128 => i128, visit_i128;
      deserialize_u8 => u8, visit_u8;
      deserialize_u16 => u16, visit_u16;
      deserialize_u32 => u32, visit_u32;
      deserialize_u128 => u128, visit_u128;
      deserialize_f32 => f32, visit_f32;
      deserialize_f64 => f64, visit_f64
  );
  #[inline]
  fn deserialize_u64<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let b = self.0.as_bytes();
    if !b.is_empty()
      && b.len() <= 19
      && let Some(acc) = b.iter().try_fold(0u64, |a, &c| (c.wrapping_sub(b'0') <= 9).then(|| a * 10 + u64::from(c - b'0')))
    {
      return v.visit_u64(acc);
    }
    v.visit_u64(self.0.parse::<u64>().map_err(|e| param_err(format!("invalid route parameter '{}': {e}", self.0)))?)
  }
  impl_param_de!(
    unsupported:
      deserialize_seq() => "unsupported sequence inside single route parameter";
      deserialize_tuple(_len: usize) => "unsupported tuple inside single route parameter";
      deserialize_tuple_struct(_name: &'static str, _len: usize) => "unsupported tuple struct inside single route parameter";
      deserialize_map() => "unsupported map inside single route parameter";
      deserialize_struct(_name: &'static str, _fields: &'static [&'static str]) => "unsupported struct inside single route parameter"
  );
  fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let mut c = self.0.chars();
    c.next().filter(|_| c.next().is_none()).map_or_else(|| Err(param_err(format!("invalid char route parameter '{}'", self.0))), |ch| v.visit_char(ch))
  }
}
#[derive(Clone, Copy)]
struct ParamsDeserializer<'de> {
  params: Option<&'de MatchedParams>,
  path: &'de str,
}
impl<'de> ParamsDeserializer<'de> {
  fn seq_len(&self) -> usize {
    self.params.map_or(0, |p| p.named_len() + usize::from(p.vals.wildcard(self.path).is_some()))
  }
  fn seq_get(&self, idx: usize) -> Option<&'de str> {
    let p = self.params?;
    let n = p.named_len();
    if idx < n { p.vals.get_val(idx, self.path) } else { (idx == n).then(|| p.vals.wildcard(self.path)).flatten() }
  }
  fn single_value(&self) -> Result<&'de str, de::value::Error> {
    let n = self.seq_len();
    bail_if!(n > 1, Err(param_err(format!("expected 1 route parameter, found {n}"))));
    self.seq_get(0).ok_or_else(|| param_err("missing route parameter"))
  }
}
struct ParamsSeqAccess<'de>(ParamsDeserializer<'de>, usize, usize);
impl<'de> SeqAccess<'de> for ParamsSeqAccess<'de> {
  type Error = de::value::Error;
  fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    bail_if!(self.1 >= self.2, Ok(None));
    let val = self.0.seq_get(self.1).ok_or_else(|| param_err("missing route parameter"))?;
    self.1 += 1;
    seed.deserialize(ParamValueDeserializer(val)).map(Some)
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.2.saturating_sub(self.1))
  }
}
struct ParamsMapAccess<'de> {
  de: ParamsDeserializer<'de>,
  idx: usize,
  wildcard_done: bool,
  pending_val: Option<&'de str>,
}
impl<'de> MapAccess<'de> for ParamsMapAccess<'de> {
  type Error = de::value::Error;
  #[inline(always)]
  fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some(p) = self.de.params else { return Ok(None) };
    let (n, wn) = (p.named_len(), p.schema.wildcard_name.as_deref());
    if wn.is_none() && !p.schema.has_dup_names {
      let i = self.idx;
      bail_if!(i >= n, Ok(None));
      self.idx = i + 1;
      let Some(v) = p.vals.get_val(i, self.de.path) else { return Ok(None) };
      self.pending_val = Some(v);
      return seed.deserialize(p.schema.names[i].as_ref().into_deserializer()).map(Some);
    }
    let wc = wn.and_then(|_| p.vals.wildcard(self.de.path));
    while self.idx < n {
      let i = self.idx;
      self.idx += 1;
      let k = p.schema.names[i].as_ref();
      if (wn == Some(k) && wc.is_some()) || (p.schema.has_dup_names && (i + 1..n).any(|j| p.schema.names[j].as_ref() == k)) {
        continue;
      }
      if let Some(v) = p.vals.get_val(i, self.de.path) {
        self.pending_val = Some(v);
        return seed.deserialize(k.into_deserializer()).map(Some);
      }
    }
    if !std::mem::replace(&mut self.wildcard_done, true)
      && let (Some(k), Some(w)) = (wn, wc)
    {
      self.pending_val = Some(w);
      return seed.deserialize(k.into_deserializer()).map(Some);
    }
    Ok(None)
  }
  #[inline(always)]
  fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    seed.deserialize(ParamValueDeserializer(self.pending_val.take().ok_or_else(|| param_err("missing route parameter value"))?))
  }
}
impl<'de> de::Deserializer<'de> for ParamsDeserializer<'de> {
  type Error = de::value::Error;
  serde::forward_to_deserialize_any! { map struct }
  #[inline]
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_map(ParamsMapAccess { de: self, idx: 0, wildcard_done: false, pending_val: None })
  }
  fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_seq(ParamsSeqAccess(self, 0, self.seq_len()))
  }
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, len: usize, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, v)
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(v)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    v.visit_newtype_struct(self)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_unit()
  }
  fn deserialize_enum<V: Visitor<'de>>(self, name: &'static str, variants: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    ParamValueDeserializer(self.single_value()?).deserialize_enum(name, variants, v)
  }
  impl_param_de!(
    forward:
      deserialize_bool; deserialize_i8; deserialize_i16; deserialize_i32; deserialize_i64; deserialize_i128;
      deserialize_u8; deserialize_u16; deserialize_u32; deserialize_u64; deserialize_u128;
      deserialize_f32; deserialize_f64; deserialize_char; deserialize_str; deserialize_string;
      deserialize_bytes; deserialize_byte_buf; deserialize_identifier
  );
  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    match self.seq_len() {
      0 => v.visit_none(),
      1 => v.visit_some(ParamValueDeserializer(self.single_value()?)),
      n => Err(param_err(format!("expected at most 1 route parameter, found {n}"))),
    }
  }
  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let n = self.seq_len();
    if n == 0 { v.visit_unit() } else { Err(param_err(format!("expected 0 route parameters, found {n}"))) }
  }
  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Self::Error> {
    let count = self.seq_len();
    if count != len { Err(param_err(format!("expected {len} route parameters, found {count}"))) } else { v.visit_seq(ParamsSeqAccess(self, 0, count)) }
  }
}
