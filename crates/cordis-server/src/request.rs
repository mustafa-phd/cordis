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
  fn for_each_named<'a>(&'a self, path: &'a str, mut f: impl FnMut(&'a str, &'a str)) {
    let schema = &*self.schema;
    let wn = schema.wildcard_name.as_deref();
    let wc = self.vals.wildcard(path);
    let n = self.vals.len().min(schema.names.len());
    for i in 0..n {
      let k = schema.names[i].as_ref();
      if (wn == Some(k) && wc.is_some()) || schema.names[i + 1..n].iter().any(|later| later.as_ref() == k) {
        continue;
      }
      if let Some(v) = self.vals.get_val(i, path) {
        f(k, v);
      }
    }
    if let (Some(k), Some(w)) = (wn, wc) {
      f(k, w);
    }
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
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
  let mask = u64::from_ne_bytes([needle; 8]);
  let (chunks, rem) = haystack.as_chunks::<8>();
  for (ci, chunk) in chunks.iter().enumerate() {
    let v = u64::from_ne_bytes(*chunk) ^ mask;
    let z = v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080;
    if z != 0 {
      let base = ci * 8;
      for (j, &b) in chunk.iter().enumerate() {
        if b == needle {
          return Some(base + j);
        }
      }
    }
  }
  let tail_start = chunks.len() * 8;
  for (j, &b) in rem.iter().enumerate() {
    if b == needle {
      return Some(tail_start + j);
    }
  }
  None
}

#[cfg(not(target_arch = "wasm32"))]
mod params_de {
  use super::MatchedParams;
  use serde::de::{self, Deserializer, IntoDeserializer, MapAccess, Visitor};
  use std::fmt;

  #[derive(Debug)]
  pub(super) struct ParamDeError(String);
  impl fmt::Display for ParamDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for ParamDeError {}
  impl de::Error for ParamDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
      Self(msg.to_string())
    }
  }

  struct Pairs<'a> {
    inline: [(&'a str, &'a str); 6],
    len: usize,
    heap: Vec<(&'a str, &'a str)>,
  }
  impl<'a> Pairs<'a> {
    #[inline]
    fn collect(params: Option<&'a MatchedParams>, path: &'a str) -> Self {
      let mut out = Self { inline: [("", ""); 6], len: 0, heap: Vec::new() };
      if let Some(p) = params {
        p.for_each_named(path, |k, v| {
          if !out.heap.is_empty() {
            out.heap.push((k, v));
          } else if out.len < out.inline.len() {
            out.inline[out.len] = (k, v);
            out.len += 1;
          } else {
            out.heap.reserve(out.len + 4);
            out.heap.extend_from_slice(&out.inline[..out.len]);
            out.heap.push((k, v));
          }
        });
      }
      out
    }
    #[inline]
    fn as_slice(&self) -> &[(&'a str, &'a str)] {
      if self.heap.is_empty() { &self.inline[..self.len] } else { self.heap.as_slice() }
    }
  }

  struct StrValDe<'a>(&'a str);
  macro_rules! parse_prim {
    ($fn_name:ident, $visit:ident, $ty:ty) => {
      #[inline]
      fn $fn_name<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v = self.0.parse::<$ty>().map_err(de::Error::custom)?;
        visitor.$visit(v)
      }
    };
  }
  impl<'de> Deserializer<'de> for StrValDe<'de> {
    type Error = ParamDeError;
    #[inline]
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_borrowed_str(self.0)
    }
    #[inline]
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_borrowed_str(self.0)
    }
    #[inline]
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_borrowed_str(self.0)
    }
    #[inline]
    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_borrowed_str(self.0)
    }
    parse_prim!(deserialize_bool, visit_bool, bool);
    parse_prim!(deserialize_i8, visit_i8, i8);
    parse_prim!(deserialize_i16, visit_i16, i16);
    parse_prim!(deserialize_i32, visit_i32, i32);
    parse_prim!(deserialize_i64, visit_i64, i64);
    parse_prim!(deserialize_i128, visit_i128, i128);
    parse_prim!(deserialize_u8, visit_u8, u8);
    parse_prim!(deserialize_u16, visit_u16, u16);
    parse_prim!(deserialize_u32, visit_u32, u32);
    parse_prim!(deserialize_u64, visit_u64, u64);
    parse_prim!(deserialize_u128, visit_u128, u128);
    parse_prim!(deserialize_f32, visit_f32, f32);
    parse_prim!(deserialize_f64, visit_f64, f64);
    #[inline]
    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      let mut it = self.0.chars();
      match (it.next(), it.next()) {
        (Some(c), None) => visitor.visit_char(c),
        _ => Err(de::Error::custom("expected a single character")),
      }
    }
    #[inline]
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_some(self)
    }
    #[inline]
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_unit()
    }
    #[inline]
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_unit()
    }
    #[inline]
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }
    #[inline]
    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_enum(self.0.into_deserializer())
    }
    serde::forward_to_deserialize_any! { bytes byte_buf seq tuple tuple_struct map struct ignored_any }
  }

  struct ParamsMap<'a> {
    pairs: &'a [(&'a str, &'a str)],
    idx: usize,
  }
  impl<'de> MapAccess<'de> for ParamsMap<'de> {
    type Error = ParamDeError;
    #[inline]
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      if self.idx >= self.pairs.len() {
        return Ok(None);
      }
      seed.deserialize(StrValDe(self.pairs[self.idx].0)).map(Some)
    }
    #[inline]
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let val = self.pairs[self.idx].1;
      self.idx += 1;
      seed.deserialize(StrValDe(val))
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
      Some(self.pairs.len() - self.idx)
    }
  }

  struct ParamsDe<'a>(&'a [(&'a str, &'a str)]);
  impl<'de> Deserializer<'de> for ParamsDe<'de> {
    type Error = ParamDeError;
    #[inline]
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_map(ParamsMap { pairs: self.0, idx: 0 })
    }
    #[inline]
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }
    #[inline]
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_some(self)
    }
    #[inline]
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_unit()
    }
    #[inline]
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_unit()
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf seq tuple tuple_struct map struct enum identifier ignored_any
    }
  }

  #[inline]
  pub(super) fn deserialize<T: de::DeserializeOwned>(params: Option<&MatchedParams>, path: &str) -> Result<T, ParamDeError> {
    let pairs = Pairs::collect(params, path);
    T::deserialize(ParamsDe(pairs.as_slice()))
  }
}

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
      let path_len = find_byte_swar(url.as_bytes(), b'?').unwrap_or(url.len());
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
    pub fn params_as[T: DeserializeOwned](&self) -> Res<T> => params_de::deserialize(self.active_params(), self.path()).map_err(|e| ServerError::bad_request(e.to_string()).with_code("INVALID_PARAM"));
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
    pub(crate) fn set_body_limit(&self, lim: BodyLimit) => {
      let n = Self::limit_to_usize(lim);
      if self.inner.body_limit.load(Ordering::Relaxed) != n {
        self.inner.body_limit.store(n, Ordering::Release);
      }
    };
    pub fn cookie(&self, name: &str) -> Option<&str> => {
      if name.is_empty() { return None; }
      if let Some(map) = self.inner.lazy.get().and_then(|l| l.cookies.get()) {
        return map.get(name).map(String::as_str);
      }
      for header in self.inner.headers.get_all_iter("cookie") {
        for part in header.split(';') {
          if let Some((k, v)) = part.split_once('=')
            && http::trim_http_ows(k) == name
          {
            return Some(http::trim_http_ows(v).trim_matches('"'));
          }
        }
      }
      None
    };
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
