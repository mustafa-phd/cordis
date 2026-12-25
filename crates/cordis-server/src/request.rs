use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError, downcast_arc, http};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use cordis_core::lock::{lock, read, write};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;
use futures_util::stream;
#[cfg(feature = "json")]
use serde::Serialize;
use serde::de::DeserializeOwned;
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
  NativeStream(BoxNativeByteStream),
  Consumed,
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
  ($(($up:literal, $lo:literal)),* $(,)?) => {
    #[inline]
    fn canonical_method(m: &str) -> Cow<'static, str> {
      match m {
        $($up => Cow::Borrowed($up),)*
        _ => Cow::Owned(m.to_ascii_uppercase()),
      }
    }
  };
}
define_method_normalizers!(
  ("GET", "get"),
  ("POST", "post"),
  ("PUT", "put"),
  ("DELETE", "delete"),
  ("HEAD", "head"),
  ("OPTIONS", "options"),
  ("PATCH", "patch"),
  ("CONNECT", "connect"),
  ("TRACE", "trace"),
);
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
impl MatchedParams {
  #[inline]
  fn get<'a>(&'a self, key: &str, path: &'a str) -> Option<&'a str> {
    let schema = &*self.schema;
    match &self.vals {
      MatchedVals::Slices { vals, len, wildcard } => {
        if schema.wildcard_name.as_deref() == Some(key) && *wildcard != NO_WILDCARD {
          return Some(&path[wildcard.0 as usize..wildcard.1 as usize]);
        }
        let n = (*len as usize).min(schema.names.len());
        for i in (0..n).rev() {
          if schema.names[i].as_ref() == key {
            let (s, e) = vals[i];
            return Some(&path[s as usize..e as usize]);
          }
        }
        None
      }
      MatchedVals::General(g) => {
        let (vals, wildcard) = &**g;
        if schema.wildcard_name.as_deref() == Some(key)
          && let Some(w) = wildcard
        {
          return Some(w.as_str(path));
        }
        let vals = vals.as_slice();
        schema.names.iter().enumerate().rev().find(|(_, n)| n.as_ref() == key).and_then(|(i, _)| vals.get(i).map(|v| v.as_str(path)))
      }
    }
  }
  fn for_each_named<'a>(&'a self, path: &'a str, mut f: impl FnMut(&'a str, &'a str)) {
    let schema = &*self.schema;
    let wn = schema.wildcard_name.as_deref();
    match &self.vals {
      MatchedVals::Slices { vals, len, wildcard } => {
        let has_wc = *wildcard != NO_WILDCARD;
        let n = (*len as usize).min(schema.names.len());
        for i in 0..n {
          let k = schema.names[i].as_ref();
          if (wn == Some(k) && has_wc) || schema.names[i + 1..n].iter().any(|later| later.as_ref() == k) {
            continue;
          }
          let (s, e) = vals[i];
          f(k, &path[s as usize..e as usize]);
        }
        if let Some(k) = wn
          && has_wc
        {
          f(k, &path[wildcard.0 as usize..wildcard.1 as usize]);
        }
      }
      MatchedVals::General(g) => {
        let (vals, wildcard) = &**g;
        let vals = vals.as_slice();
        for (i, name) in schema.names.iter().enumerate() {
          let k = name.as_ref();
          if (wn == Some(k) && wildcard.is_some()) || schema.names[i + 1..].iter().any(|later| later.as_ref() == k) {
            continue;
          }
          if let Some(v) = vals.get(i) {
            f(k, v.as_str(path));
          }
        }
        if let (Some(k), Some(w)) = (wn, wildcard) {
          f(k, w.as_str(path));
        }
      }
    }
  }
  fn to_route_params(&self, path: &str) -> Box<RouteParams> {
    let schema = &*self.schema;
    let mut named = BTreeMap::new();
    let wildcard = match &self.vals {
      MatchedVals::Slices { vals, len, wildcard } => {
        let n = (*len as usize).min(schema.names.len());
        for i in 0..n {
          let (s, e) = vals[i];
          named.insert(schema.names[i].to_string(), path[s as usize..e as usize].to_owned());
        }
        (*wildcard != NO_WILDCARD).then(|| path[wildcard.0 as usize..wildcard.1 as usize].to_owned())
      }
      MatchedVals::General(g) => {
        let (vals, wildcard) = &**g;
        for (n, v) in schema.names.iter().zip(vals.as_slice()) {
          named.insert(n.to_string(), v.as_str(path).to_owned());
        }
        wildcard.as_ref().map(|w| w.as_str(path).to_owned())
      }
    };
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
  remote_ip: Option<std::net::IpAddr>,
  lazy: OnceLock<Box<LazyRequestData>>,
  app_state: OnceLock<Arc<AppStateMap>>,
}
impl Clone for RequestInner {
  #[cold]
  #[inline(never)]
  fn clone(&self) -> Self {
    let body = match &*lock(&self.body) {
      IncomingBody::Buffered(b) => IncomingBody::Buffered(b.clone()),
      _ => IncomingBody::Empty,
    };
    Request::new_inner(self.method.clone(), self.url.clone(), self.path_len, self.headers.clone(), body, self.body_limit.load(Ordering::Acquire), self.remote_ip)
  }
}

// 0 = invalid, 1 = valid target byte, 2 = '%'
const TARGET_BYTE_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0x21usize;
  while i < 0x7f {
    let b = i as u8;
    if !matches!(b, b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}') {
      t[i] = if b == b'%' { 2 } else { 1 };
    }
    i += 1;
  }
  t
};

#[derive(Clone)]
pub struct Request {
  inner: Arc<RequestInner>,
  #[cfg(not(target_arch = "wasm32"))]
  params: Option<Arc<MatchedParams>>,
}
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
    RequestInner { method, url, path_len, headers, remote_ip, body: Mutex::new(body), body_limit: AtomicUsize::new(limit), lazy: OnceLock::new(), app_state: OnceLock::new() }
  }
  #[inline]
  fn inner_mut(&mut self) -> &mut RequestInner {
    Arc::make_mut(&mut self.inner)
  }
  #[inline]
  fn lazy(&self) -> &LazyRequestData {
    self.inner.lazy.get_or_init(|| Box::new(LazyRequestData::default()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn active_params(&self) -> Option<&MatchedParams> {
    self.params.as_deref()
  }
  impl_delegators! {
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => {
      let (k, v) = (k.as_ref(), v.into());
      if cordis_http::is_valid_http_token(k) {
        match cordis_http::sanitize_header_value(&v) {
          Cow::Borrowed(_) => self.inner_mut().headers.set(k, v),
          Cow::Owned(s) => self.inner_mut().headers.set(k, s),
        }
      }
      self
    };
    pub fn with_append_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => {
      let (k, v) = (k.as_ref(), v.into());
      if cordis_http::is_valid_http_token(k) {
        match cordis_http::sanitize_header_value(&v) {
          Cow::Borrowed(_) => self.inner_mut().headers.append(k, v),
          Cow::Owned(s) => self.inner_mut().headers.append(k, s),
        }
      }
      self
    };
    pub fn with_headers(mut self, headers: Headers) -> Self => { self.inner_mut().headers.extend_from(&headers); self };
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
      let path_len = url.as_bytes().iter().position(|&b| b == b'?').unwrap_or(url.len());
      Self { inner: Arc::new(Self::new_inner(method, url, path_len, headers, body, Self::limit_to_usize(lim), remote_ip)), #[cfg(not(target_arch = "wasm32"))] params: None }
    };
  }
  #[inline]
  pub fn has_valid_target(&self) -> bool {
    let (m, t) = (self.method(), self.url());
    let bytes = t.as_bytes();
    if bytes.is_empty() {
      return false;
    }
    let mut has_pct = false;
    for &c in bytes {
      match TARGET_BYTE_LUT[c as usize] {
        1 => {}
        2 => has_pct = true,
        _ => return false,
      }
    }
    if has_pct && cordis_http::decode_percent_strict(t).is_err() {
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
      let raw = &self.inner.url[self.inner.path_len + 1..];
      if self.inner.lazy.get().and_then(|l| l.query.get()).is_none() && !raw.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        for part in raw.split('&') {
          if part.is_empty() { continue; }
          let (k, v) = part.split_once('=').unwrap_or((part, ""));
          if k == key { return Some(v); }
        }
        return None;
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
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => {
      let mut ser = url::form_urlencoded::Serializer::new(String::new());
      if let Some(p) = self.active_params() {
        p.for_each_named(self.path(), |k, v| { ser.append_pair(k, v); });
      }
      serde_urlencoded::from_str(&ser.finish()).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"))
    };
    #[cfg(target_arch = "wasm32")]
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => serde_urlencoded::from_str("").map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"));
    pub fn insert_ext[T: Send + Sync + 'static](&self, value: T) -> Option<Arc<T>> => write(&self.lazy().extensions.0).get_or_insert_with(HashMap::new).insert(TypeId::of::<T>(), Arc::new(value)).and_then(|p| p.downcast::<T>().ok());
    pub fn ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.lazy.get().and_then(|l| read(&l.extensions.0).as_ref().and_then(downcast_arc));
    pub fn remove_ext[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.lazy.get().and_then(|l| write(&l.extensions.0).as_mut().and_then(|m| m.remove(&TypeId::of::<T>()))).and_then(|v| v.downcast::<T>().ok());
    pub fn has_ext[T: 'static](&self) -> bool => self.inner.lazy.get().is_some_and(|l| read(&l.extensions.0).as_ref().is_some_and(|m| m.contains_key(&TypeId::of::<T>())));
    pub fn state[T: Send + Sync + 'static](&self) -> Option<Arc<T>> => self.inner.app_state.get().and_then(|m| downcast_arc(m));
    pub fn has_state[T: 'static](&self) -> bool => self.inner.app_state.get().is_some_and(|m| m.contains_key(&TypeId::of::<T>()));
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn attach_app_state(&self, state: Arc<AppStateMap>) => { let _ = self.inner.app_state.set(state); };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn with_params_arc(&self, params: Arc<MatchedParams>) -> Self => Self { inner: Arc::clone(&self.inner), params: Some(params) };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn set_body_limit(&self, lim: BodyLimit) => { self.inner.body_limit.store(Self::limit_to_usize(lim), Ordering::Release); };
    pub fn cookie(&self, name: &str) -> Option<&str> => self.cookies().get(name).map(String::as_str);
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
  pub async fn stream(&self) -> Res<BoxByteStream> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Box::pin(stream::empty())),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(std::future::ready(Ok(Self::inner_to_bytes(b)))))),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(s) => match lim {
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
      },
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
  }
  pub async fn body_bytes(&self) -> Res<Bytes> {
    let lim = self.effective_body_limit();
    match self.take_body() {
      IncomingBody::Empty => Ok(Bytes::new()),
      IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(payload_too_large()),
      IncomingBody::Buffered(b) => Ok(Self::inner_to_bytes(b)),
      #[cfg(not(target_arch = "wasm32"))]
      IncomingBody::NativeStream(mut s) => {
        let mut acc = NativeChunkAcc::default();
        while let Some(c) = s.next().await {
          acc.push(c?);
          if lim.is_some_and(|max| acc.total > max) {
            return Err(payload_too_large());
          }
        }
        Ok(acc.finish().map_or_else(Bytes::new, Bytes::from_owner))
      }
      IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
    }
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
