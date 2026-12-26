use crate::protocol::{RouteDescriptor, RoutePatternDescriptor};
use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError, downcast_arc, http};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use crate::{CompressionEncoding, RequestDecompressionConfig};
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;
use futures_util::stream;
#[cfg(feature = "json")]
use serde::Serialize;
use serde::de::{self, DeserializeOwned, IntoDeserializer, MapAccess, SeqAccess, Visitor};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use std::sync::atomic::AtomicU8;
use std::{
  any::{Any, TypeId},
  borrow::Cow,
  collections::{BTreeMap, HashMap},
  fmt::Display,
  str::FromStr,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock,
    atomic::{AtomicUsize, Ordering},
  },
};

#[cfg(not(target_arch = "wasm32"))]
type InnerBytes = NativeBytes;
#[cfg(target_arch = "wasm32")]
type InnerBytes = Bytes;

fn payload_too_large() -> ServerError {
  ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE")
}

pub(crate) enum IncomingBody {
  Empty,
  Buffered(InnerBytes),
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream(Arc<Mutex<Option<BoxNativeByteStream>>>),
  Consumed,
}
#[cfg(not(target_arch = "wasm32"))]
impl IncomingBody {
  #[inline]
  pub(crate) fn native_stream(s: BoxNativeByteStream) -> Self {
    Self::NativeStream(Arc::new(Mutex::new(Some(s))))
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct NativeChunkAcc {
  first: Option<NativeBytes>,
  buf: Option<ntex::util::BytesMut>,
  pub(crate) total: usize,
}
#[cfg(not(target_arch = "wasm32"))]
impl NativeChunkAcc {
  pub(crate) fn push(&mut self, chunk: NativeBytes) {
    if chunk.is_empty() {
      return;
    }
    self.total = self.total.saturating_add(chunk.len());
    if let Some(b) = self.buf.as_mut() {
      b.extend_from_slice(&chunk);
    } else if let Some(prev) = self.first.take() {
      let mut b = ntex::util::BytesMut::with_capacity(prev.len().saturating_add(chunk.len()));
      b.extend_from_slice(&prev);
      b.extend_from_slice(&chunk);
      self.buf = Some(b);
    } else {
      self.first = Some(chunk);
    }
  }
  pub(crate) fn finish(self) -> Option<NativeBytes> {
    self.buf.map(ntex::util::BytesMut::freeze).or(self.first)
  }
}

#[derive(Default)]
struct Extensions(RwLock<Option<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>);

macro_rules! define_method_normalizers {
  ($($up:literal),* $(,)?) => {
    #[inline]
    fn canonical_method(m: &str) -> Cow<'static, str> {
      match m {
        $($up => Cow::Borrowed($up),)*
        _ => Cow::Owned(m.to_ascii_uppercase()),
      }
    }
  };
}
define_method_normalizers!("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE");
fn empty_params_ref() -> &'static RouteParams {
  static EMPTY: LazyLock<RouteParams> = LazyLock::new(RouteParams::default);
  &EMPTY
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) const NO_WILDCARD: (u32, u32) = (u32::MAX, u32::MAX);

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) enum ParamVal {
  #[default]
  Empty,
  Slice(u32, u32),
  Owned(String),
}
#[cfg(not(target_arch = "wasm32"))]
impl ParamVal {
  #[inline]
  fn as_str<'a>(&'a self, path: &'a str) -> &'a str {
    match self {
      Self::Empty => "",
      Self::Slice(s, e) => &path[*s as usize..*e as usize],
      Self::Owned(s) => s.as_str(),
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum ParamVals {
  Inline { buf: [ParamVal; 4], len: u8 },
  Heap(Vec<ParamVal>),
}
#[cfg(not(target_arch = "wasm32"))]
impl ParamVals {
  #[inline]
  pub(crate) fn from_iter_exact(len: usize, mut iter: impl Iterator<Item = ParamVal>) -> Self {
    if len <= 4 {
      let mut buf = [ParamVal::Empty, ParamVal::Empty, ParamVal::Empty, ParamVal::Empty];
      let mut n = 0u8;
      for v in iter.by_ref().take(4) {
        buf[n as usize] = v;
        n += 1;
      }
      Self::Inline { buf, len: n }
    } else {
      let mut v = Vec::with_capacity(len);
      v.extend(iter);
      Self::Heap(v)
    }
  }
  #[inline]
  fn as_slice(&self) -> &[ParamVal] {
    match self {
      Self::Inline { buf, len } => &buf[..*len as usize],
      Self::Heap(v) => v.as_slice(),
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ParamSchema {
  pub(crate) names: Box<[Box<str>]>,
  pub(crate) wildcard_name: Option<Box<str>>,
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct MatchedParams {
  pub(crate) schema: Arc<ParamSchema>,
  pub(crate) vals: MatchedVals,
  pub(crate) materialized: OnceLock<Box<RouteParams>>,
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum MatchedVals {
  Slices { vals: [(u32, u32); 4], len: u8, wildcard: (u32, u32) },
  General(Box<(ParamVals, Option<ParamVal>)>),
}
#[cfg(not(target_arch = "wasm32"))]
impl MatchedVals {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Slices { len, .. } => *len as usize,
      Self::General(g) => g.0.as_slice().len(),
    }
  }
  #[inline]
  fn get_val<'a>(&'a self, idx: usize, path: &'a str) -> Option<&'a str> {
    match self {
      Self::Slices { vals, len, .. } => (idx < *len as usize).then(|| {
        let (s, e) = vals[idx];
        &path[s as usize..e as usize]
      }),
      Self::General(g) => g.0.as_slice().get(idx).map(|v| v.as_str(path)),
    }
  }
  #[inline]
  fn wildcard<'a>(&'a self, path: &'a str) -> Option<&'a str> {
    match self {
      Self::Slices { wildcard, .. } => (*wildcard != NO_WILDCARD).then(|| &path[wildcard.0 as usize..wildcard.1 as usize]),
      Self::General(g) => g.1.as_ref().map(|w| w.as_str(path)),
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl MatchedParams {
  #[inline]
  fn get<'a>(&'a self, key: &str, path: &'a str) -> Option<&'a str> {
    let schema = &*self.schema;
    if schema.wildcard_name.as_deref() == Some(key)
      && let Some(w) = self.vals.wildcard(path)
    {
      return Some(w);
    }
    let n = self.vals.len().min(schema.names.len());
    for i in (0..n).rev() {
      if schema.names[i].as_ref() == key {
        return self.vals.get_val(i, path);
      }
    }
    None
  }
  fn to_route_params(&self, path: &str) -> Box<RouteParams> {
    let schema = &*self.schema;
    let mut named = BTreeMap::new();
    let n = self.vals.len().min(schema.names.len());
    for i in 0..n {
      if let Some(v) = self.vals.get_val(i, path) {
        named.insert(schema.names[i].to_string(), v.to_owned());
      }
    }
    let wildcard = self.vals.wildcard(path).map(str::to_owned);
    if let (Some(wn), Some(wv)) = (&schema.wildcard_name, &wildcard) {
      named.insert(wn.to_string(), wv.clone());
    }
    Box::new(RouteParams { named, wildcard })
  }
}

pub(crate) type AppStateMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;

#[derive(Default)]
struct LazyRequestData {
  query: OnceLock<Vec<(String, String)>>,
  query_index: OnceLock<HashMap<String, usize>>,
  remote_addr: OnceLock<String>,
  cookies: OnceLock<HashMap<String, String>>,
  extensions: Extensions,
}

struct RequestInner {
  method: Cow<'static, str>,
  url: String,
  path_len: usize,
  headers: Headers,
  body: Mutex<IncomingBody>,
  body_limit: AtomicUsize,
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  decompression: OnceLock<Arc<RequestDecompressionConfig>>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  decompression_override: AtomicU8,
  remote_ip: Option<std::net::IpAddr>,
  lazy: OnceLock<Box<LazyRequestData>>,
  app_state: OnceLock<Arc<AppStateMap>>,
  matched_route: OnceLock<Arc<RouteDescriptor>>,
}
impl Clone for RequestInner {
  #[cold]
  #[inline(never)]
  fn clone(&self) -> Self {
    let body = match &*lock(&self.body) {
      IncomingBody::Empty => IncomingBody::Empty,
      IncomingBody::Buffered(b) => IncomingBody::Buffered(b.clone()),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => IncomingBody::NativeStream(Arc::clone(s)),
      IncomingBody::Consumed => IncomingBody::Consumed,
    };
    let cloned = Request::new_inner(self.method.clone(), self.url.clone(), self.path_len, self.headers.clone(), body, self.body_limit.load(Ordering::Acquire), self.remote_ip);
    if let Some(state) = self.app_state.get() {
      let _ = cloned.app_state.set(Arc::clone(state));
    }
    if let Some(exts) = self.lazy.get().and_then(|l| read(&l.extensions.0).clone()) {
      let mut lazy = Box::<LazyRequestData>::default();
      lazy.extensions = Extensions(RwLock::new(Some(exts)));
      let _ = cloned.lazy.set(lazy);
    }
    if let Some(route) = self.matched_route.get() {
      let _ = cloned.matched_route.set(Arc::clone(route));
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    {
      if let Some(cfg) = self.decompression.get() {
        let _ = cloned.decompression.set(Arc::clone(cfg));
      }
      cloned.decompression_override.store(self.decompression_override.load(Ordering::Acquire), Ordering::Release);
    }
    cloned
  }
}

// 0 = valid target byte, 1 = '%', 2 = invalid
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

#[inline]
pub(crate) fn descriptor_full_pattern(desc: &RouteDescriptor) -> &str {
  let RoutePatternDescriptor::Pattern { full_pattern, .. } = &desc.pattern;
  full_pattern.as_str()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum RouteStep {
  Params(MatchedParams),
  Step { params: Option<Arc<MatchedParams>>, route: Option<Arc<RouteDescriptor>> },
}

#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  #[cfg(not(target_arch = "wasm32"))]
  step: Option<Arc<RouteStep>>,
}
#[cfg(not(target_arch = "wasm32"))]
const _: () = assert!(std::mem::size_of::<Request>() == 2 * std::mem::size_of::<usize>());
impl Request {
  pub fn new(m: impl Into<String>, u: impl Into<String>, h: Headers, b: Option<Vec<u8>>, lim: BodyLimit) -> Self {
    let inc = b.filter(|x| !x.is_empty()).map_or(IncomingBody::Empty, |x| IncomingBody::Buffered(x.into()));
    Self::build(canonical_method(&m.into()), u.into(), h, inc, lim, None)
  }
  impl_delegators! {
    pub fn method_url(m: impl AsRef<str>, u: impl Into<String>) -> Self => Self::build(canonical_method(m.as_ref()), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn get(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("GET"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn post(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("POST"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn put(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("PUT"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn patch(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("PATCH"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn delete(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("DELETE"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn head(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("HEAD"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
    pub fn options(u: impl Into<String>) -> Self => Self::build(Cow::Borrowed("OPTIONS"), u.into(), Headers::new(), IncomingBody::Empty, BodyLimit::default(), None);
  }
  #[inline]
  fn new_inner(method: Cow<'static, str>, url: String, path_len: usize, headers: Headers, body: IncomingBody, limit: usize, remote_ip: Option<std::net::IpAddr>) -> RequestInner {
    RequestInner {
      method,
      url,
      path_len,
      headers,
      remote_ip,
      body: Mutex::new(body),
      body_limit: AtomicUsize::new(limit),
      #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
      decompression: OnceLock::new(),
      #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
      decompression_override: AtomicU8::new(0),
      lazy: OnceLock::new(),
      app_state: OnceLock::new(),
      matched_route: OnceLock::new(),
    }
  }
  #[inline]
  fn inner_mut(&mut self) -> &mut RequestInner {
    Arc::make_mut(&mut self.inner)
  }
  #[inline]
  fn apply_header(&mut self, k: &str, v: String, append: bool) {
    if cordis_http::is_valid_http_token(k) {
      let v = match cordis_http::sanitize_header_value(&v) {
        Cow::Borrowed(_) => v,
        Cow::Owned(s) => s,
      };
      let inner = self.inner_mut();
      if append {
        inner.headers.append(k, v)
      } else {
        inner.headers.set(k, v)
      }
      if k.eq_ignore_ascii_case("cookie")
        && let Some(l) = inner.lazy.get_mut()
      {
        l.cookies = OnceLock::new();
      }
    }
  }
  #[inline]
  fn lazy(&self) -> &LazyRequestData {
    self.inner.lazy.get_or_init(|| Box::new(LazyRequestData::default()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn active_params(&self) -> Option<&MatchedParams> {
    match self.step.as_deref()? {
      RouteStep::Params(p) => Some(p),
      RouteStep::Step { params, .. } => params.as_deref(),
    }
  }
  impl_delegators! {
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => { self.apply_header(k.as_ref(), v.into(), false); self };
    pub fn with_append_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => { self.apply_header(k.as_ref(), v.into(), true); self };
    pub fn with_headers(mut self, headers: Headers) -> Self => {
      let has_cookie = headers.has("cookie");
      let inner = self.inner_mut();
      inner.headers.extend_from(&headers);
      if has_cookie
        && let Some(l) = inner.lazy.get_mut()
      {
        l.cookies = OnceLock::new();
      }
      self
    };
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self => { let b = body.into(); *lock(&self.inner_mut().body) = if b.is_empty() { IncomingBody::Empty } else { IncomingBody::Buffered(b.into()) }; self };
    pub fn with_text(mut self, text: impl Into<String>) -> Self => { if !self.inner.headers.has("content-type") { self.inner_mut().headers.set_sanitized("content-type", "text/plain; charset=utf-8"); } self.with_body(text.into().into_bytes()) };
    #[cfg(feature = "json")]
    pub fn with_json[T: Serialize + ?Sized](self, value: &T) -> Res<Self> => Ok(self.with_header("content-type", "application/json").with_body(serde_json::to_vec(value).map_err(|e| ServerError::internal(e.to_string()))?));
    pub fn with_body_limit(mut self, lim: BodyLimit) -> Self => { self.inner_mut().body_limit.store(Self::limit_to_usize(lim), Ordering::Release); self };
    pub fn with_remote_ip(mut self, ip: std::net::IpAddr) -> Self => { let inner = self.inner_mut(); inner.remote_ip = Some(ip); if let Some(l) = inner.lazy.get_mut() { l.remote_addr = OnceLock::new(); } self };
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_ntex(m: &str, url: String, h: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self => Self::build(canonical_method(m), url, h, body, lim, remote_ip);
    fn limit_to_usize(lim: BodyLimit) -> usize => match lim { BodyLimit::Bytes(n) => n, BodyLimit::Unlimited => 0 };
    #[inline]
    fn build(method: Cow<'static, str>, url: String, headers: Headers, body: IncomingBody, lim: BodyLimit, remote_ip: Option<std::net::IpAddr>) -> Self => {
      const QMARK: u64 = u64::from_ne_bytes([b'?'; 8]);
      let path_len = http::find_byte_swar(url.as_bytes(), |w| http::has_zero_byte(w ^ QMARK), |b| b == b'?').unwrap_or(url.len());
      Self { inner: Arc::new(Self::new_inner(method, url, path_len, headers, body, Self::limit_to_usize(lim), remote_ip)), #[cfg(not(target_arch = "wasm32"))] step: None }
    };
  }
  #[inline]
  pub fn has_valid_target(&self) -> bool {
    let (m, t) = (self.method(), self.url());
    let bytes = t.as_bytes();
    if bytes.is_empty() {
      return false;
    }
    let mut acc = 0u8;
    let (chunks, rem) = bytes.as_chunks::<4>();
    for c in chunks {
      acc |= TARGET_BYTE_LUT[c[0] as usize] | TARGET_BYTE_LUT[c[1] as usize] | TARGET_BYTE_LUT[c[2] as usize] | TARGET_BYTE_LUT[c[3] as usize];
    }
    for &c in rem {
      acc |= TARGET_BYTE_LUT[c as usize];
    }
    if (acc & 2) != 0 {
      return false;
    }
    if (acc & 1) != 0 && cordis_http::decode_percent_strict(t).is_err() {
      return false;
    }
    if bytes[0] == b'/' && m.as_bytes() != b"CONNECT" {
      return true;
    }
    if t == "*" {
      return m.as_bytes() == b"OPTIONS";
    }
    if m.as_bytes() == b"CONNECT" {
      return !t.contains(['/', '?', '@']) && t.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    }
    url::Url::parse(t).is_ok_and(|u| u.has_host() && !u.authority().contains('@'))
  }
  impl_delegators! {
    #[inline]
    pub fn method(&self) -> &str => &self.inner.method;
    #[inline]
    pub fn url(&self) -> &str => &self.inner.url;
    #[inline]
    pub fn path(&self) -> &str => &self.inner.url[..self.inner.path_len];
    pub fn query_param(&self, key: &str) -> Option<&str> => {
      if self.inner.path_len == self.inner.url.len() { return None; }
      if self.inner.lazy.get().and_then(|l| l.query.get()).is_none() {
        let raw = &self.inner.url[self.inner.path_len + 1..];
        let mut saw_encoded_key = false;
        let mut fallback = false;
        for part in raw.split('&') {
          if part.is_empty() { continue; }
          let (k, v) = part.split_once('=').unwrap_or((part, ""));
          if !saw_encoded_key && k == key {
            if !v.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
              return Some(v);
            }
            fallback = true;
            break;
          }
          if !saw_encoded_key && k.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
            saw_encoded_key = true;
          }
        }
        if !saw_encoded_key && !fallback {
          return None;
        }
      }
      let q = self.query();
      if q.len() <= 12 {
        return q.iter().find_map(|(k, v)| (k == key).then_some(v.as_str()));
      }
      let idx = self.lazy().query_index.get_or_init(|| {
        let mut m = HashMap::with_capacity(q.len());
        for (i, (k, _)) in q.iter().enumerate() { m.entry(k.clone()).or_insert(i); }
        m
      });
      idx.get(key).and_then(|&i| q.get(i)).map(|(_, v)| v.as_str())
    };
    pub fn query_as[T: DeserializeOwned](&self) -> Res<T> => serde_urlencoded::from_str(if self.inner.path_len == self.inner.url.len() { "" } else { &self.inner.url[self.inner.path_len + 1..] }).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_QUERY"));
    pub fn remote_addr(&self) -> Option<&str> => self.inner.remote_ip.map(|ip| self.lazy().remote_addr.get_or_init(|| ip.to_string()).as_str());
    #[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
    pub(crate) fn remote_ip(&self) -> Option<std::net::IpAddr> => self.inner.remote_ip;
    #[inline]
    pub fn headers(&self) -> &Headers => &self.inner.headers;
    pub fn header(&self, k: &str) -> Option<Cow<'_, str>> => self.inner.headers.get_joined(k);
    pub fn header_first(&self, k: &str) -> Option<&str> => self.inner.headers.get_first(k);
    pub fn accepts['a](&self, offered: &'a [&'a str]) -> Option<&'a str> => http::accept::negotiate_media_type(self.inner.headers.get_joined("accept").as_deref(), offered);
    #[cfg(not(target_arch = "wasm32"))]
    pub fn params(&self) -> &RouteParams => match self.active_params() { Some(p) => p.materialized.get_or_init(|| p.to_route_params(self.path())).as_ref(), None => empty_params_ref() };
    #[cfg(target_arch = "wasm32")]
    pub fn params(&self) -> &RouteParams => empty_params_ref();
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub fn param(&self, k: &str) -> Option<&str> => self.active_params().and_then(|p| p.get(k, self.path()));
    #[cfg(target_arch = "wasm32")]
    pub fn param(&self, _k: &str) -> Option<&str> => None;
    pub fn param_as[T: FromStr](&self, key: &str) -> Res<T> where [T::Err: Display] => self.param(key).ok_or_else(|| ServerError::bad_request(format!("missing route parameter: {key}")).with_code("INVALID_PARAM"))?.parse::<T>().map_err(|e| ServerError::bad_request(format!("invalid route parameter '{key}': {e}")).with_code("INVALID_PARAM"));
    #[cfg(not(target_arch = "wasm32"))]
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => T::deserialize(ParamsDeserializer { params: self.active_params(), path: self.path() }).map_err(|e| ServerError::bad_request(e.0).with_code("INVALID_PARAM"));
    #[cfg(target_arch = "wasm32")]
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => T::deserialize(ParamsDeserializer { _marker: std::marker::PhantomData }).map_err(|e| ServerError::bad_request(e.0).with_code("INVALID_PARAM"));
    pub fn insert_ext[T: Send + Sync + 'static](&self, value: T) -> Option<Arc<T>> => write(&self.lazy().extensions.0).get_or_insert_with(HashMap::new).insert(TypeId::of::<T>(), Arc::new(value)).and_then(|p| p.downcast::<T>().ok());
    pub fn ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.lazy.get().and_then(|l| read(&l.extensions.0).as_ref().and_then(downcast_arc));
    pub fn remove_ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.lazy.get().and_then(|l| write(&l.extensions.0).as_mut().and_then(|m| m.remove(&TypeId::of::<T>()))).and_then(|v| v.downcast::<T>().ok());
    pub fn has_ext[T: 'static](&self) -> bool => self.inner.lazy.get().is_some_and(|l| read(&l.extensions.0).as_ref().is_some_and(|m| m.contains_key(&TypeId::of::<T>())));
    pub fn state[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.app_state.get().and_then(|m| downcast_arc(m));
    pub fn has_state[T: 'static](&self) -> bool => self.inner.app_state.get().is_some_and(|m| m.contains_key(&TypeId::of::<T>()));
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn attach_app_state(&self, state: Arc<AppStateMap>) => { let _ = self.inner.app_state.set(state); };
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    #[inline]
    pub(crate) fn attach_decompression(&self, cfg: &Arc<RequestDecompressionConfig>) => {
      if self.inner.decompression.get().is_none() {
        let _ = self.inner.decompression.set(Arc::clone(cfg));
      }
    };
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    #[inline]
    pub(crate) fn swap_request_decompression_raw(&self, enabled: Option<bool>) -> u8 => {
      let v = match enabled { None => 0, Some(false) => 1, Some(true) => 2 };
      let prev = self.inner.decompression_override.load(Ordering::Acquire);
      if prev != v {
        self.inner.decompression_override.store(v, Ordering::Release);
      }
      prev
    };
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    #[inline]
    pub(crate) fn restore_request_decompression_raw(&self, prev: u8) => {
      if self.inner.decompression_override.load(Ordering::Relaxed) != prev {
        self.inner.decompression_override.store(prev, Ordering::Release);
      }
    };
    #[inline]
    pub fn matched_route(&self) -> Option<&str> => {
      #[cfg(not(target_arch = "wasm32"))]
      if let Some(RouteStep::Step { route: Some(route), .. }) = self.step.as_deref() {
        return Some(descriptor_full_pattern(route));
      }
      self.inner.matched_route.get().map(|r| descriptor_full_pattern(r))
    };
    #[inline]
    pub(crate) fn matched_route_descriptor(&self) -> Option<Arc<RouteDescriptor>> => {
      #[cfg(not(target_arch = "wasm32"))]
      if let Some(RouteStep::Step { route: Some(route), .. }) = self.step.as_deref() {
        return Some(Arc::clone(route));
      }
      self.inner.matched_route.get().map(Arc::clone)
    };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn set_matched_route(&self, route: &Arc<RouteDescriptor>) => {
      if self.inner.matched_route.get().is_none() {
        let _ = self.inner.matched_route.set(Arc::clone(route));
      }
    };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn with_params(&self, params: MatchedParams) -> Self => Self { inner: Arc::clone(&self.inner), step: Some(Arc::new(RouteStep::Params(params))) };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn with_step(&self, params: Option<Arc<MatchedParams>>, route: Option<Arc<RouteDescriptor>>) -> Self => Self { inner: Arc::clone(&self.inner), step: Some(Arc::new(RouteStep::Step { params, route })) };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn swap_body_limit_raw(&self, lim: BodyLimit) -> usize => {
      let n = Self::limit_to_usize(lim);
      let prev = self.inner.body_limit.load(Ordering::Acquire);
      if prev != n {
        self.inner.body_limit.store(n, Ordering::Release);
      }
      prev
    };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn restore_body_limit_raw(&self, prev: usize) => {
      if self.inner.body_limit.load(Ordering::Relaxed) != prev {
        self.inner.body_limit.store(prev, Ordering::Release);
      }
    };
    pub fn cookie(&self, name: &str) -> Option<&str> => {
      if name.is_empty() { return None; }
      if let Some(map) = self.inner.lazy.get().and_then(|l| l.cookies.get()) {
        return map.get(name).map(String::as_str);
      }
      for header in self.inner.headers.get_all_iter("cookie") {
        for (k, v) in http::cookie::iter_cookie_pairs(header) {
          if k == name {
            return Some(v);
          }
        }
      }
      None
    };
    /// Reads and verifies a signed cookie against `ring`, returning the verified value and whether a fallback key matched.
    pub fn signed_cookie_verified(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<http::cookie::VerifiedCookie<'_>> => {
      http::cookie::verify_cookie_value(name, self.cookie(name)?, ring)
    };
    /// Reads and verifies a signed cookie against `ring`, returning the verified plaintext value.
    pub fn signed_cookie(&self, name: &str, ring: &http::cookie::CookieKeyRing) -> Option<&str> => self.signed_cookie_verified(name, ring).map(|v| v.value);
    fn effective_body_limit(&self) -> Option<usize> => { let n = self.inner.body_limit.load(Ordering::Acquire); (n > 0).then_some(n) };
    fn take_body(&self) -> IncomingBody => std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed);
    pub fn query(&self) -> &[(String, String)] => if self.inner.path_len == self.inner.url.len() { &[] } else { self.lazy().query.get_or_init(|| url::form_urlencoded::parse(&self.inner.url.as_bytes()[self.inner.path_len + 1..]).into_owned().collect()) };
    pub fn cookies(&self) -> &HashMap<String, String> => self.lazy().cookies.get_or_init(|| { let mut m = HashMap::new(); for v in self.inner.headers.get_all_iter("cookie") { http::cookie::parse_cookie_header_into(v, &mut m); } m });
    #[cfg(not(target_arch = "wasm32"))]
    fn inner_to_bytes(b: InnerBytes) -> Bytes => Bytes::from_owner(b);
    #[cfg(target_arch = "wasm32")]
    fn inner_to_bytes(b: InnerBytes) -> Bytes => b;
    fn check_form_content_type(&self) -> Res<()> => if self.inner.headers.get_first("content-type").and_then(|ct| ct.split(';').next()).map(http::trim_http_ows).is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded")) { Err(ServerError::unsupported_media_type("Unsupported Media Type")) } else { Ok(()) };
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  fn resolve_content_encodings(&self) -> Res<Option<(Vec<CompressionEncoding>, usize)>> {
    if !self.inner.headers.contains_ntex(&ntex::http::header::CONTENT_ENCODING) {
      return Ok(None);
    }
    let ovr = self.inner.decompression_override.load(Ordering::Acquire);
    if ovr == 1 {
      return Ok(None);
    }
    static DEFAULT_DECOMP: LazyLock<RequestDecompressionConfig> = LazyLock::new(RequestDecompressionConfig::default);
    let cfg = self.inner.decompression.get().map_or(&*DEFAULT_DECOMP, Arc::as_ref);
    if ovr == 0 && !cfg.enabled {
      return Ok(None);
    }
    let mut encs = Vec::new();
    for raw_hdr in self.inner.headers.get_all_iter("content-encoding") {
      for part in raw_hdr.split(',') {
        let tok = http::trim_http_ows(part);
        if tok.is_empty() || tok.eq_ignore_ascii_case("identity") {
          continue;
        }
        if encs.len() >= cfg.max_layers {
          return Err(ServerError::bad_request("too many Content-Encoding layers").with_code("INVALID_CONTENT_ENCODING"));
        }
        match CompressionEncoding::parse(tok) {
          Some(enc) if cfg.encodings.contains(&enc) => encs.push(enc),
          _ => {
            let accept = if cfg.encodings.is_empty() { "identity".to_owned() } else { cfg.encodings.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ") };
            return Err(ServerError::unsupported_media_type(format!("unsupported Content-Encoding: {tok}")).with_code("UNSUPPORTED_CONTENT_ENCODING").with_header("accept-encoding", accept));
          }
        }
      }
    }
    Ok((!encs.is_empty()).then_some((encs, cfg.max_decompression_ratio)))
  }
  pub async fn raw_stream(&self) -> Res<BoxByteStream> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(std::future::ready(Ok(Self::inner_to_bytes(b)))))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => {
        let Some(s) = lock(&s).take() else { return Err(ServerError::internal("request body already consumed")) };
        match lim {
          None => Ok(Box::pin(s.map(|item| item.map(Bytes::from_owner)))),
          Some(max) => Ok(Box::pin(stream::unfold((Some(s), 0usize), move |(s, mut seen)| async move {
            let mut s = s?;
            match s.next().await? {
              Ok(c) if seen.saturating_add(c.len()) > max => Some((Err(payload_too_large()), (None, seen))),
              Ok(c) => {
                seen += c.len();
                Some((Ok(Bytes::from_owner(c)), (Some(s), seen)))
              }
              Err(e) => Some((Err(e), (None, seen))),
            }
          }))),
        }
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  pub async fn raw_body_bytes(&self) -> Res<Bytes> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Bytes::new()),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Self::inner_to_bytes(b)),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => {
        let Some(mut s) = lock(&s).take() else { return Err(ServerError::internal("request body already consumed")) };
        let mut acc = NativeChunkAcc::default();
        while let Some(c) = s.next().await {
          let chunk = c?;
          if lim.is_some_and(|max| acc.total.saturating_add(chunk.len()) > max) {
            return Err(payload_too_large());
          }
          acc.push(chunk);
        }
        Ok(acc.finish().map_or_else(Bytes::new, Bytes::from_owner))
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  async fn decompressed_body(&self) -> Res<Option<Bytes>> {
    let Some((layers, max_ratio)) = self.resolve_content_encodings()? else { return Ok(None) };
    let raw = self.raw_body_bytes().await?;
    if raw.is_empty() {
      return Ok(Some(raw));
    }
    decompress_layers(raw, layers, self.effective_body_limit(), max_ratio).await.map(Some)
  }
  pub async fn stream(&self) -> Res<BoxByteStream> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some((layers, max_ratio)) = self.resolve_content_encodings()? {
      let raw = self.raw_stream().await?;
      return decompress_stream_layers(raw, layers, self.effective_body_limit(), max_ratio).await;
    }
    self.raw_stream().await
  }
  pub async fn body_bytes(&self) -> Res<Bytes> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
    if let Some(out) = self.decompressed_body().await? {
      return Ok(out);
    }
    self.raw_body_bytes().await
  }
  impl_async_delegators! {
    pub fn bytes(&self) -> Res<Vec<u8>> => Ok(Vec::from(self.body_bytes().await?));
    pub fn text(&self) -> Res<String> => std::str::from_utf8(&self.body_bytes().await?).map(str::to_owned).map_err(|e| ServerError::bad_request(format!("invalid UTF-8: {e}")));
    #[cfg(feature = "json")]
    pub fn json[T: DeserializeOwned](&self) -> Res<T> => serde_json::from_slice(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_JSON"));
    pub fn form(&self) -> Res<Vec<(String, String)>> => { self.check_form_content_type()?; Ok(url::form_urlencoded::parse(&self.body_bytes().await?).into_owned().collect()) };
    pub fn form_as[T: DeserializeOwned](&self) -> Res<T> => { self.check_form_content_type()?; serde_urlencoded::from_bytes(&self.body_bytes().await?).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_FORM")) };
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Res<T> {
    let bytes = self.body_bytes().await?;
    decode_postcard_with_limits(&bytes, self.effective_body_limit().unwrap_or(usize::MAX), DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => payload_too_large(),
      other => ServerError::bad_request(other.to_string()).with_code("INVALID_POSTCARD"),
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(pub(crate) String);
impl RoutePath {
  impl_delegators! {
    pub fn new(raw: impl AsRef<str>) -> Self => { let t = raw.as_ref().trim().trim_matches('/'); Self(if t.is_empty() { "/".into() } else { format!("/{t}") }) };
    pub fn as_str(&self) -> &str => &self.0;
  }
}
impl_from!(&str => RoutePath : |s| Self::new(s); String => RoutePath : |s| Self::new(s));

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  pub named: BTreeMap<String, String>,
  pub wildcard: Option<String>,
}
impl RouteParams {
  impl_delegators! { pub fn get(&self, key: &str) -> Option<&str> => self.named.get(key).map(String::as_str); }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn map_decompress_err(e: cordis_http::HttpError) -> ServerError {
  let msg = e.message();
  if msg.contains("exceeded max_body_bytes") || msg.contains("exceeded safety ratio") { payload_too_large() } else { ServerError::bad_request(e.to_string()).with_code("INVALID_CONTENT_ENCODING") }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
async fn decompress_layers(raw: Bytes, layers: Vec<CompressionEncoding>, lim: Option<usize>, max_ratio: usize) -> Res<Bytes> {
  const DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024;
  const INLINE_DECOMPRESS_OUTPUT_BUDGET: usize = 64 * 1024;
  let wire_len = raw.len();
  let ratio_cap = (max_ratio > 0).then(|| wire_len.max(1).saturating_mul(max_ratio).max(64 * 1024));
  let effective_max = match (lim, ratio_cap) {
    (Some(m), Some(rc)) => Some(m.min(rc)),
    (a, b) => a.or(b),
  };
  let mut offload = layers.len() > 1 || wire_len >= DECOMPRESS_OFFLOAD_THRESHOLD;
  if !offload {
    let inline_cap = effective_max.map_or(INLINE_DECOMPRESS_OUTPUT_BUDGET, |m| m.min(INLINE_DECOMPRESS_OUTPUT_BUDGET));
    match cordis_http::codec::decompress_bytes(layers[0], raw.as_ref(), Some(inline_cap), None) {
      Ok(buf) => return Ok(Bytes::from(buf)),
      Err(e) if e.message().contains("exceeded max_body_bytes") && effective_max.is_none_or(|m| m > inline_cap) => {
        offload = true;
      }
      Err(e) => return Err(map_decompress_err(e)),
    }
  }
  let run = move || -> Res<Bytes> {
    let mut buf: Vec<u8> = Vec::new();
    let mut first = true;
    for &enc in layers.iter().rev() {
      let input = if first { raw.as_ref() } else { buf.as_slice() };
      first = false;
      buf = cordis_http::codec::decompress_bytes(enc, input, effective_max, None).map_err(map_decompress_err)?;
    }
    Ok(Bytes::from(buf))
  };
  if offload && let Ok(handle) = tokio::runtime::Handle::try_current() { handle.spawn_blocking(run).await.map_err(|e| ServerError::internal(format!("decompress task failed: {e}")))? } else { run() }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
struct StreamDecompressTransport;

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
impl cordis_http::HttpTransport for StreamDecompressTransport {
  fn fetch(&self, _url: url::Url, init: cordis_http::FetchInit) -> cordis_http::FetchFuture {
    let ce = init.headers.get("x-ce").unwrap_or_default().to_owned();
    let st = init.body.take_stream().unwrap_or_else(|| Box::pin(stream::empty()));
    let resp = cordis_http::HttpResponse::streaming(200, "OK", st).with_header("content-encoding", ce);
    Box::pin(std::future::ready(Ok(resp)))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
async fn decompress_stream_layers(raw: BoxByteStream, layers: Vec<CompressionEncoding>, lim: Option<usize>, max_ratio: usize) -> Res<BoxByteStream> {
  static DECOMPRESS_HTTP: LazyLock<cordis_http::Http> = LazyLock::new(|| {
    let ctx = cordis_core::Context::new();
    let cfg = cordis_http::HttpConfig::new().auto_decompress(true).block_private_ips(false).allow_loopback(true);
    cordis_http::Http::register_with_transport(&ctx, cfg, Arc::new(StreamDecompressTransport)).expect("register internal stream decompress transport")
  });
  let upstream_err: Arc<Mutex<Option<ServerError>>> = Arc::new(Mutex::new(None));
  let mut cur: cordis_http::BoxByteStream = Box::pin(raw.map({
    let upstream_err = Arc::clone(&upstream_err);
    move |item| {
      item.map_err(|e| {
        *lock(&upstream_err) = Some(e);
        cordis_http::HttpError::decode_error("upstream request body error")
      })
    }
  }));
  for group in layers.rchunks(4) {
    let ce = group.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ");
    let req_cfg = cordis_http::RequestConfig::new()
      .method("POST")
      .max_body_bytes(lim.unwrap_or(0))
      .max_decompression_ratio(max_ratio)
      .auto_decompress(true)
      .block_private_ips(false)
      .allow_loopback(true)
      .header("x-ce", ce)
      .body(cordis_http::RequestBody::stream(cur, None));
    let resp = DECOMPRESS_HTTP.request("http://decompress.local/", req_cfg).await.map_err(map_decompress_err)?;
    cur = resp.stream();
  }
  Ok(Box::pin(cur.map(move |item| item.map_err(|e| lock(&upstream_err).take().unwrap_or_else(|| map_decompress_err(e))))))
}

#[derive(Debug)]
struct ParamDeError(String);
impl Display for ParamDeError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for ParamDeError {}
impl de::Error for ParamDeError {
  fn custom<T: Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

#[derive(Clone, Copy)]
struct ParamValueDeserializer<'de>(&'de str);

macro_rules! impl_param_val_parse {
  ($($fn_name:ident => $ty:ty, $visit:ident);* $(;)?) => {
    $(
      fn $fn_name<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v = self.0.parse::<$ty>().map_err(|e| ParamDeError(format!("invalid route parameter '{}': {e}", self.0)))?;
        visitor.$visit(v)
      }
    )*
  };
}

macro_rules! impl_param_val_unsupported {
  ($($fn_name:ident($($arg:ident: $ty:ty),*) => $msg:literal);* $(;)?) => {
    $(
      fn $fn_name<V: Visitor<'de>>(self, $($arg: $ty,)* _visitor: V) -> Result<V::Value, Self::Error> {
        Err(ParamDeError($msg.into()))
      }
    )*
  };
}

impl<'de> de::Deserializer<'de> for ParamValueDeserializer<'de> {
  type Error = ParamDeError;
  serde::forward_to_deserialize_any! { str string identifier }
  impl_param_val_parse! {
    deserialize_bool => bool, visit_bool;
    deserialize_i8 => i8, visit_i8;
    deserialize_i16 => i16, visit_i16;
    deserialize_i32 => i32, visit_i32;
    deserialize_i64 => i64, visit_i64;
    deserialize_i128 => i128, visit_i128;
    deserialize_u8 => u8, visit_u8;
    deserialize_u16 => u16, visit_u16;
    deserialize_u32 => u32, visit_u32;
    deserialize_u64 => u64, visit_u64;
    deserialize_u128 => u128, visit_u128;
    deserialize_f32 => f32, visit_f32;
    deserialize_f64 => f64, visit_f64;
  }
  impl_param_val_unsupported! {
    deserialize_seq() => "unsupported sequence inside single route parameter";
    deserialize_tuple(_len: usize) => "unsupported tuple inside single route parameter";
    deserialize_tuple_struct(_name: &'static str, _len: usize) => "unsupported tuple struct inside single route parameter";
    deserialize_map() => "unsupported map inside single route parameter";
    deserialize_struct(_name: &'static str, _fields: &'static [&'static str]) => "unsupported struct inside single route parameter";
  }
  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_str(self.0)
  }
  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    let mut chars = self.0.chars();
    match (chars.next(), chars.next()) {
      (Some(c), None) => visitor.visit_char(c),
      _ => Err(ParamDeError(format!("invalid char route parameter '{}'", self.0))),
    }
  }
  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_borrowed_bytes(self.0.as_bytes())
  }
  fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_bytes(visitor)
  }
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_some(self)
  }
  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { visitor.visit_unit() } else { Err(ParamDeError(format!("expected empty unit parameter, got '{}'", self.0))) }
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(visitor)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_enum(self.0.into_deserializer())
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_unit()
  }
}

#[derive(Clone, Copy)]
struct ParamsDeserializer<'de> {
  #[cfg(not(target_arch = "wasm32"))]
  params: Option<&'de MatchedParams>,
  #[cfg(not(target_arch = "wasm32"))]
  path: &'de str,
  #[cfg(target_arch = "wasm32")]
  _marker: std::marker::PhantomData<&'de str>,
}
impl<'de> ParamsDeserializer<'de> {
  #[inline]
  fn seq_len(&self) -> usize {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.params.map_or(0, |p| p.vals.len().min(p.schema.names.len()) + usize::from(p.vals.wildcard(self.path).is_some()))
    }
    #[cfg(target_arch = "wasm32")]
    {
      0
    }
  }
  #[inline]
  fn seq_get(&self, idx: usize) -> Option<&'de str> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let p = self.params?;
      let n = p.vals.len().min(p.schema.names.len());
      if idx < n {
        p.vals.get_val(idx, self.path)
      } else if idx == n {
        p.vals.wildcard(self.path)
      } else {
        None
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = idx;
      None
    }
  }
  #[inline]
  fn single_value(&self) -> Result<&'de str, ParamDeError> {
    match self.seq_len() {
      1 => self.seq_get(0).ok_or_else(|| ParamDeError("missing route parameter".into())),
      0 => Err(ParamDeError("missing route parameter".into())),
      n => Err(ParamDeError(format!("expected 1 route parameter, found {n}"))),
    }
  }
}

struct ParamsSeqAccess<'de> {
  de: ParamsDeserializer<'de>,
  idx: usize,
  len: usize,
}
impl<'de> SeqAccess<'de> for ParamsSeqAccess<'de> {
  type Error = ParamDeError;
  fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    if self.idx >= self.len {
      return Ok(None);
    }
    let val = self.de.seq_get(self.idx).ok_or_else(|| ParamDeError("missing route parameter".into()))?;
    self.idx += 1;
    seed.deserialize(ParamValueDeserializer(val)).map(Some)
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.len.saturating_sub(self.idx))
  }
}

struct ParamsMapAccess<'de> {
  #[cfg(not(target_arch = "wasm32"))]
  params: Option<&'de MatchedParams>,
  #[cfg(not(target_arch = "wasm32"))]
  path: &'de str,
  #[cfg(not(target_arch = "wasm32"))]
  idx: usize,
  #[cfg(not(target_arch = "wasm32"))]
  wildcard_done: bool,
  #[cfg(not(target_arch = "wasm32"))]
  pending_val: Option<&'de str>,
  #[cfg(target_arch = "wasm32")]
  _marker: std::marker::PhantomData<&'de str>,
}
impl<'de> ParamsMapAccess<'de> {
  #[inline]
  fn new(de: ParamsDeserializer<'de>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self { params: de.params, path: de.path, idx: 0, wildcard_done: false, pending_val: None }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = de;
      Self { _marker: std::marker::PhantomData }
    }
  }
}
impl<'de> MapAccess<'de> for ParamsMapAccess<'de> {
  type Error = ParamDeError;
  fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let Some(p) = self.params else { return Ok(None) };
      let schema = &*p.schema;
      let wn = schema.wildcard_name.as_deref();
      let wc = p.vals.wildcard(self.path);
      let n = p.vals.len().min(schema.names.len());
      while self.idx < n {
        let i = self.idx;
        self.idx += 1;
        let k = schema.names[i].as_ref();
        if (wn == Some(k) && wc.is_some()) || schema.names[i + 1..n].iter().any(|later| later.as_ref() == k) {
          continue;
        }
        if let Some(v) = p.vals.get_val(i, self.path) {
          self.pending_val = Some(v);
          return seed.deserialize(k.into_deserializer()).map(Some);
        }
      }
      if !self.wildcard_done {
        self.wildcard_done = true;
        if let (Some(k), Some(w)) = (wn, wc) {
          self.pending_val = Some(w);
          return seed.deserialize(k.into_deserializer()).map(Some);
        }
      }
      Ok(None)
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = seed;
      Ok(None)
    }
  }
  fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let val = self.pending_val.take().ok_or_else(|| ParamDeError("missing route parameter value".into()))?;
      seed.deserialize(ParamValueDeserializer(val))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = seed;
      Err(ParamDeError("missing route parameter value".into()))
    }
  }
}

macro_rules! forward_single_param {
  ($($fn_name:ident);* $(;)?) => {
    $(
      fn $fn_name<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        ParamValueDeserializer(self.single_value()?).$fn_name(visitor)
      }
    )*
  };
}

impl<'de> de::Deserializer<'de> for ParamsDeserializer<'de> {
  type Error = ParamDeError;
  forward_single_param! {
    deserialize_bool; deserialize_i8; deserialize_i16; deserialize_i32; deserialize_i64; deserialize_i128;
    deserialize_u8; deserialize_u16; deserialize_u32; deserialize_u64; deserialize_u128;
    deserialize_f32; deserialize_f64; deserialize_char; deserialize_str; deserialize_string;
    deserialize_bytes; deserialize_byte_buf; deserialize_identifier;
  }
  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.seq_len() {
      0 => visitor.visit_none(),
      1 => visitor.visit_some(ParamValueDeserializer(self.single_value()?)),
      n => Err(ParamDeError(format!("expected at most 1 route parameter, found {n}"))),
    }
  }
  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.seq_len() {
      0 => visitor.visit_unit(),
      n => Err(ParamDeError(format!("expected 0 route parameters, found {n}"))),
    }
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(visitor)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    let len = self.seq_len();
    visitor.visit_seq(ParamsSeqAccess { de: self, idx: 0, len })
  }
  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    let count = self.seq_len();
    if count != len {
      return Err(ParamDeError(format!("expected {len} route parameters, found {count}")));
    }
    visitor.visit_seq(ParamsSeqAccess { de: self, idx: 0, len: count })
  }
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, visitor)
  }
  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(ParamsMapAccess::new(self))
  }
  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, name: &'static str, variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    ParamValueDeserializer(self.single_value()?).deserialize_enum(name, variants, visitor)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_unit()
  }
}
