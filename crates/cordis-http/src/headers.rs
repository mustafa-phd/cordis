pub use cordis_integrity::{
  is_valid_http_field_value, is_valid_http_header_value, is_valid_http_host, is_valid_http_host_bytes, is_valid_http_token, validate_authority_and_host, validate_http_headers,
};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{ACCEPT_ENCODING, HeaderName, HeaderValue, SET_COOKIE};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock};
const VALID_FIELD_BYTE: [bool; 256] = {
  let (mut t, mut i) = ([true; 256], 0usize);
  while i < 256 {
    let b = i as u8;
    t[i] = !(b <= 0x08 || (b >= 0x0A && b <= 0x1F) || b == 0x7F);
    i += 1;
  }
  t
};
#[inline]
pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
  let bytes = v.as_bytes();
  let Some(first_bad) = bytes.iter().position(|&b| !VALID_FIELD_BYTE[b as usize]) else { return Cow::Borrowed(v) };
  let (mut out, mut seg) = (String::with_capacity(bytes.len() - 1), first_bad + 1);
  if first_bad > 0 {
    out.push_str(&v[..first_bad]);
  }
  for i in (first_bad + 1)..bytes.len() {
    if !VALID_FIELD_BYTE[bytes[i] as usize] {
      if seg < i {
        out.push_str(&v[seg..i]);
      }
      seg = i + 1;
    }
  }
  if seg < bytes.len() {
    out.push_str(&v[seg..]);
  }
  Cow::Owned(out)
}

fn into_lower(mut s: String) -> String {
  if s.bytes().any(|b| b.is_ascii_uppercase()) {
    s.make_ascii_lowercase();
  }
  s
}
fn join_header_vals<'a>(mut it: impl Iterator<Item = &'a str>) -> Option<Cow<'a, str>> {
  let first = it.next()?;
  let Some(second) = it.next() else { return Some(Cow::Borrowed(first)) };
  let mut joined = String::with_capacity(first.len() + 2 + second.len());
  joined.push_str(first);
  for v in std::iter::once(second).chain(it) {
    joined.push_str(", ");
    joined.push_str(v);
  }
  Some(Cow::Owned(joined))
}
#[cfg(target_arch = "wasm32")]
fn lower_key(k: &str) -> Cow<'_, str> {
  if k.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(k.to_ascii_lowercase()) } else { Cow::Borrowed(k) }
}
#[cfg(not(target_arch = "wasm32"))]
type HeaderMapInner = ntex::http::HeaderMap;
#[cfg(target_arch = "wasm32")]
type HeaderMapInner = HashMap<String, Vec<String>>;
static EMPTY_HEADERS: LazyLock<Arc<HeaderMapInner>> = LazyLock::new(|| Arc::new(HeaderMapInner::default()));
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaders {
  map: Arc<HeaderMapInner>,
}
impl Default for HttpHeaders {
  fn default() -> Self {
    Self { map: Arc::clone(&EMPTY_HEADERS) }
  }
}
impl Serialize for HttpHeaders {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut entries: HashMap<&str, Vec<&str>> = HashMap::with_capacity(self.map.len());
    self.iter().for_each(|(k, v)| entries.entry(k).or_default().push(v));
    let mut st = s.serialize_struct("W", 1)?;
    (st.serialize_field("entries", &entries)?, st.end()).1
  }
}
impl<'de> Deserialize<'de> for HttpHeaders {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct W {
      #[serde(default)]
      entries: HashMap<String, Vec<String>>,
    }
    let mut out = Self::new();
    W::deserialize(d)?.entries.into_iter().for_each(|(k, vs)| vs.into_iter().for_each(|v| out.append(&k, v)));
    Ok(out)
  }
}

impl HttpHeaders {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.set(k, v);
    self
  }
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  pub fn len(&self) -> usize {
    self.map.len()
  }
  pub fn has(&self, k: &str) -> bool {
    self.contains(k)
  }
  pub fn delete(&mut self, k: &str) {
    self.remove_discard(k)
  }
  pub fn get_first(&self, k: &str) -> Option<&str> {
    self.get(k)
  }
  pub fn get_all(&self, k: &str) -> Vec<&str> {
    self.get_all_iter(k).collect()
  }
  pub fn get_joined(&self, k: &str) -> Option<Cow<'_, str>> {
    join_header_vals(self.get_all_iter(k))
  }
  pub fn set_sanitized(&mut self, k: &str, v: &str) {
    if is_valid_http_token(k) {
      self.set_str(k, sanitize_header_value(v).as_ref());
    }
  }
  pub fn append_sanitized(&mut self, k: &str, v: &str) {
    if is_valid_http_token(k) {
      self.append_str(k, sanitize_header_value(v).as_ref());
    }
  }
  pub(crate) fn has_ae_or_range(&self) -> bool {
    self.contains("accept-encoding") || self.contains("range")
  }
  pub(crate) fn set_auto_accept_encoding(&mut self) {
    #[cfg(not(target_arch = "wasm32"))]
    self.set_ntex_header(ACCEPT_ENCODING, HeaderValue::from_static(crate::settings::AUTO_ACCEPT_ENCODING));
    #[cfg(target_arch = "wasm32")]
    self.set_str("accept-encoding", crate::settings::AUTO_ACCEPT_ENCODING);
  }
  pub(crate) fn set_if_absent(&mut self, k: &str, v: &str) {
    if !self.contains(k) {
      self.set_str(k, v);
    }
  }
  pub fn extend_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    bail_if!(self.is_empty(), self.map = Arc::clone(&other.map));
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.map.len());
    #[cfg(not(target_arch = "wasm32"))]
    other.map.iter().for_each(|(k, v)| map.append(k.clone(), v.clone()));
    #[cfg(target_arch = "wasm32")]
    other.map.iter().for_each(|(k, vs)| map.entry(k.clone()).or_default().extend(vs.iter().cloned()));
  }
  pub fn override_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    bail_if!(self.is_empty(), self.map = Arc::clone(&other.map));
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.map.len());
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut prev_key: Option<&HeaderName> = None;
      for (k, v) in other.map.iter() {
        if k == SET_COOKIE || prev_key == Some(k) {
          map.append(k.clone(), v.clone());
        } else {
          map.insert(k.clone(), v.clone());
          prev_key = Some(k);
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    for (k, vs) in other.map.iter() {
      if k == "set-cookie" {
        map.entry(k.clone()).or_default().extend(vs.iter().cloned());
      } else {
        map.insert(k.clone(), vs.clone());
      }
    }
  }
  pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    self.set_owned(k.as_ref(), v.into(), false)
  }
  pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
    self.set_owned(k.as_ref(), v.into(), true)
  }
  pub fn set_str(&mut self, k: &str, v: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    self.mutate_pair(k, HeaderValue::from_bytes(v.as_bytes()), false);
    #[cfg(target_arch = "wasm32")]
    self.set_owned(k, v.to_owned(), false);
  }
  pub fn append_str(&mut self, k: &str, v: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    self.mutate_pair(k, HeaderValue::from_bytes(v.as_bytes()), true);
    #[cfg(target_arch = "wasm32")]
    self.set_owned(k, v.to_owned(), true);
  }
  fn set_owned(&mut self, k: &str, v: String, append: bool) {
    #[cfg(not(target_arch = "wasm32"))]
    self.mutate_pair(k, HeaderValue::from_shared(v), append);
    #[cfg(target_arch = "wasm32")]
    if is_valid_http_token(k) && is_valid_http_field_value(&v) {
      let (key, map) = (k.to_ascii_lowercase(), Arc::make_mut(&mut self.map));
      if append {
        map.entry(key).or_default().push(v);
      } else {
        map.insert(key, vec![v]);
      }
    }
  }
  pub fn contains(&self, k: &str) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    return self.map.contains_key(k);
    #[cfg(target_arch = "wasm32")]
    self.map.contains_key(lower_key(k).as_ref())
  }
  pub fn get(&self, k: &str) -> Option<&str> {
    #[cfg(not(target_arch = "wasm32"))]
    return self.map.get(k).and_then(|v| v.to_str().ok());
    #[cfg(target_arch = "wasm32")]
    self.map.get(lower_key(k).as_ref()).and_then(|v| v.first()).map(String::as_str)
  }
  pub fn remove_discard(&mut self, k: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    if self.map.contains_key(k) {
      Arc::make_mut(&mut self.map).remove(k);
    }
    #[cfg(target_arch = "wasm32")]
    {
      let lk = lower_key(k);
      if self.map.contains_key(lk.as_ref()) {
        Arc::make_mut(&mut self.map).remove(lk.as_ref());
      }
    }
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      bail_if!(!self.map.contains_key(k), None);
      let prev = self.map.get_all(k).filter_map(|v| v.to_str().ok().map(str::to_owned)).collect();
      Arc::make_mut(&mut self.map).remove(k);
      Some(prev)
    }
    #[cfg(target_arch = "wasm32")]
    {
      let lk = lower_key(k);
      self.map.contains_key(lk.as_ref()).then(|| Arc::make_mut(&mut self.map).remove(lk.as_ref())).flatten()
    }
  }
  pub fn get_all_iter<'a>(&'a self, k: &str) -> impl Iterator<Item = &'a str> {
    #[cfg(not(target_arch = "wasm32"))]
    return self.map.get_all(k).filter_map(|v| v.to_str().ok());
    #[cfg(target_arch = "wasm32")]
    self.map.get(lower_key(k).as_ref()).into_iter().flat_map(|v| v.iter().map(String::as_str))
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    #[cfg(not(target_arch = "wasm32"))]
    return self.map.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)));
    #[cfg(target_arch = "wasm32")]
    self.map.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let drop_keys: Vec<_> = self.map.keys().filter(|k| !keep(k.as_str())).cloned().collect();
      if !drop_keys.is_empty() {
        let map = Arc::make_mut(&mut self.map);
        drop_keys.into_iter().for_each(|k| {
          map.remove(k);
        });
      }
    }
    #[cfg(target_arch = "wasm32")]
    if !self.map.keys().all(|k| keep(k.as_str())) {
      Arc::make_mut(&mut self.map).retain(|k, _| keep(k.as_str()));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpHeaders {
  fn mutate_pair(&mut self, k: &str, hv: Result<HeaderValue, impl std::fmt::Debug>, append: bool) {
    if let (Ok(n), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), hv) {
      let map = Arc::make_mut(&mut self.map);
      if append {
        map.append(n, hv);
      } else {
        map.insert(n, hv);
      }
    }
  }
  pub fn from_ntex(map: &ntex::http::HeaderMap) -> Self {
    if map.is_empty() { Self::new() } else { Self { map: Arc::new(map.clone()) } }
  }
  pub fn from_ntex_owned(map: ntex::http::HeaderMap) -> Self {
    if map.is_empty() { Self::new() } else { Self { map: Arc::new(map) } }
  }
  pub fn into_ntex(self) -> ntex::http::HeaderMap {
    Arc::unwrap_or_clone(self.map)
  }
  pub(crate) fn as_ntex(&self) -> &ntex::http::HeaderMap {
    &self.map
  }
  pub fn set_ntex_header(&mut self, name: HeaderName, value: HeaderValue) {
    Arc::make_mut(&mut self.map).insert(name, value);
  }
  pub fn append_ntex_header(&mut self, name: HeaderName, value: HeaderValue) {
    Arc::make_mut(&mut self.map).append(name, value)
  }
  pub fn set_ntex_if_absent(&mut self, name: &HeaderName, value: &HeaderValue) {
    if !self.map.contains_key(name) {
      Arc::make_mut(&mut self.map).insert(name.clone(), value.clone());
    }
  }
  pub fn contains_ntex(&self, name: &HeaderName) -> bool {
    self.map.contains_key(name)
  }
  pub fn remove_ntex(&mut self, name: &HeaderName) {
    if self.map.contains_key(name) {
      Arc::make_mut(&mut self.map).remove(name);
    }
  }
  pub fn get_ntex_first(&self, name: &HeaderName) -> Option<&str> {
    self.map.get(name).and_then(|v| v.to_str().ok())
  }
  pub fn get_ntex_joined(&self, name: &HeaderName) -> Option<Cow<'_, str>> {
    join_header_vals(self.map.get_all(name).filter_map(|v| v.to_str().ok()))
  }
  pub fn write_to_ntex(&self, out: &mut ntex::http::HeaderMap) {
    bail_if!(self.map.is_empty());
    bail_if!(out.is_empty(), *out = (*self.map).clone());
    out.reserve(self.map.len());
    self.map.iter().for_each(|(k, v)| out.append(k.clone(), v.clone()));
  }
  pub fn set_ntex_if_absent_batch(&mut self, extra: Option<(&HeaderName, &HeaderValue)>, pairs: &[(HeaderName, HeaderValue)]) {
    let missing = usize::from(extra.is_some_and(|(k, _)| !self.map.contains_key(k))) + pairs.iter().filter(|(k, _)| !self.map.contains_key(k)).count();
    bail_if!(missing == 0);
    let map = Arc::make_mut(&mut self.map);
    map.reserve(missing);
    for (k, v) in extra.into_iter().chain(pairs.iter().map(|(k, v)| (k, v))) {
      if !map.contains_key(k) {
        map.insert(k.clone(), v.clone());
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
  Set(String),
  Append(String),
  Omit,
}
#[inline]
fn check_patch_op(k: &str, op: &HeaderPatchOp) -> (Option<&'static str>, bool) {
  let touches = k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range");
  bail_if!(!is_valid_http_token(k), (Some("invalid HTTP header name"), touches));
  bail_if!(matches!(op, HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) if !is_valid_http_field_value(v)), (Some("invalid HTTP header value"), touches));
  (None, touches)
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
enum CompiledPatchOp {
  Set(HeaderName, HeaderValue),
  Append(HeaderName, HeaderValue),
  Omit(HeaderName),
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct CompiledPatch {
  ops: Vec<CompiledPatchOp>,
  validation_err: Option<(String, &'static str)>,
  touches_ae_or_range: bool,
  write_count: usize,
  prebaked: Option<Arc<HeaderMapInner>>,
  omitted_keys: Vec<HeaderName>,
}
#[derive(Debug)]
struct HeaderPatchInner {
  ops: Vec<(String, HeaderPatchOp)>,
  #[cfg(not(target_arch = "wasm32"))]
  compiled: OnceLock<CompiledPatch>,
}
impl Clone for HeaderPatchInner {
  fn clone(&self) -> Self {
    Self::new(self.ops.clone())
  }
}
impl HeaderPatchInner {
  fn new(ops: Vec<(String, HeaderPatchOp)>) -> Self {
    Self {
      ops,
      #[cfg(not(target_arch = "wasm32"))]
      compiled: OnceLock::new(),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn compiled_patch(&self) -> &CompiledPatch {
    self.compiled.get_or_init(|| {
      let (mut out, mut validation_err, mut touches_ae_or_range, mut write_count, mut has_append) = (Vec::with_capacity(self.ops.len()), None, false, 0usize, false);
      for (k, op) in &self.ops {
        let (err, touches) = check_patch_op(k, op);
        touches_ae_or_range |= touches;
        if let Some(msg) = err {
          validation_err.get_or_insert_with(|| (k.clone(), msg));
          continue;
        }
        let Ok(n) = HeaderName::from_bytes(k.as_bytes()) else { continue };
        let compiled = match op {
          HeaderPatchOp::Set(v) => HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Set(n, hv)),
          HeaderPatchOp::Append(v) => HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Append(n, hv)),
          HeaderPatchOp::Omit => Some(CompiledPatchOp::Omit(n)),
        };
        if let Some(c) = compiled {
          write_count += usize::from(!matches!(c, CompiledPatchOp::Omit(_)));
          has_append |= matches!(c, CompiledPatchOp::Append(_, _));
          out.push(c);
        }
      }
      let (prebaked, omitted_keys) = if !has_append && write_count >= 2 {
        let (mut pre, mut omitted) = (HeaderMapInner::with_capacity(write_count), Vec::new());
        for op in &out {
          match op {
            CompiledPatchOp::Set(n, hv) => (pre.insert(n.clone(), hv.clone()), omitted.retain(|o| o != n)).1,
            CompiledPatchOp::Omit(n) => {
              pre.remove(n);
              if !omitted.contains(n) {
                omitted.push(n.clone());
              }
            }
            CompiledPatchOp::Append(_, _) => {}
          }
        }
        (Some(Arc::new(pre)), omitted)
      } else {
        (None, Vec::new())
      };
      CompiledPatch { ops: out, validation_err, touches_ae_or_range, write_count, prebaked, omitted_keys }
    })
  }
}

#[derive(Debug, Clone, Default)]
pub struct HeaderPatch {
  inner: Option<Arc<HeaderPatchInner>>,
}
impl PartialEq for HeaderPatch {
  fn eq(&self, other: &Self) -> bool {
    matches!((&self.inner, &other.inner), (None, None)) || matches!((&self.inner, &other.inner), (Some(a), Some(b)) if Arc::ptr_eq(a, b)) || self.entries() == other.entries()
  }
}
impl Eq for HeaderPatch {}
impl Serialize for HeaderPatch {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut st = s.serialize_struct("Wire", 1)?;
    st.serialize_field("ops", self.entries())?;
    st.end()
  }
}
impl<'de> Deserialize<'de> for HeaderPatch {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct Wire {
      ops: Vec<(String, HeaderPatchOp)>,
    }
    Ok(Self::from_ops(Wire::deserialize(d)?.ops.into_iter().map(|(k, op)| (into_lower(k), op)).collect()))
  }
}
macro_rules! patch_builders {
  ($($pf:ident, $bf:ident => $op:ident),*) => {
    $(pub fn $pf(&mut self, k: impl Into<String>, v: impl Into<String>) { self.ops_mut(1).push((into_lower(k.into()), HeaderPatchOp::$op(v.into()))); }
      pub fn $bf(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$pf(k, v); self })*
  };
}
impl HeaderPatch {
  patch_builders!(push_set, set => Set, push_append, append => Append);
  pub fn new() -> Self {
    Self::default()
  }
  pub(crate) fn from_ops(ops: Vec<(String, HeaderPatchOp)>) -> Self {
    Self { inner: (!ops.is_empty()).then(|| Arc::new(HeaderPatchInner::new(ops))) }
  }
  pub fn push_omit(&mut self, k: impl Into<String>) {
    self.ops_mut(1).push((into_lower(k.into()), HeaderPatchOp::Omit))
  }
  pub fn omit(mut self, k: impl Into<String>) -> Self {
    self.push_omit(k);
    self
  }
  pub fn is_empty(&self) -> bool {
    self.inner.is_none()
  }
  pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
    self.inner.as_deref().map_or(&[], |i| i.ops.as_slice())
  }
  fn validate_ops(ops: &[(String, HeaderPatchOp)]) -> Result<bool, (String, &'static str)> {
    ops.iter().try_fold(false, |touches, (name, op)| {
      let (err, t) = check_patch_op(name, op);
      err.map_or(Ok(touches | t), |msg| Err((name.clone(), msg)))
    })
  }
  pub fn extend_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    if self.is_empty() {
      return self.inner = other.inner.clone();
    }
    let extra = other.entries();
    self.ops_mut(extra.len()).extend_from_slice(extra);
  }
  fn ops_mut(&mut self, extra_len: usize) -> &mut Vec<(String, HeaderPatchOp)> {
    let arc = self.inner.get_or_insert_with(|| Arc::new(HeaderPatchInner::new(Vec::with_capacity(extra_len.max(4)))));
    if Arc::strong_count(arc) > 1 {
      let mut ops = Vec::with_capacity((arc.ops.len() + extra_len).max(4));
      ops.extend_from_slice(&arc.ops);
      *arc = Arc::new(HeaderPatchInner::new(ops));
    }
    let inner = Arc::make_mut(arc);
    #[cfg(not(target_arch = "wasm32"))]
    if inner.compiled.get().is_some() {
      inner.compiled = OnceLock::new();
    }
    &mut inner.ops
  }
  #[inline]
  pub(crate) fn validate_for_overlay(&self) -> Result<bool, (String, &'static str)> {
    #[cfg(not(target_arch = "wasm32"))]
    match &self.inner {
      None => Ok(false),
      Some(inner) => match inner.compiled.get() {
        Some(c) => c.validation_err.as_ref().map_or(Ok(c.touches_ae_or_range), |(k, msg)| Err((k.clone(), *msg))),
        None => Self::validate_ops(&inner.ops),
      },
    }
    #[cfg(target_arch = "wasm32")]
    Self::validate_ops(self.entries())
  }
  pub(crate) fn apply_one_shot_owned(self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(arc) = self.inner {
      bail_if!(arc.compiled.get().is_some(), Self { inner: Some(arc) }.apply_to(target));
      let inner = match Arc::try_unwrap(arc) {
        Ok(i) => i,
        Err(a) => return Self { inner: Some(a) }.apply_to(target),
      };
      let map = Arc::make_mut(&mut target.map);
      if inner.ops.len() > 1 {
        map.reserve(inner.ops.len());
      }
      for (k, op) in inner.ops {
        let is_append = matches!(op, HeaderPatchOp::Append(_));
        match op {
          HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) => {
            if let (Ok(n), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_shared(v)) {
              if is_append {
                map.append(n, hv);
              } else {
                map.insert(n, hv);
              }
            }
          }
          HeaderPatchOp::Omit => {
            map.remove(k.as_str());
          }
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    self.apply_to(target);
  }
  pub fn apply_to(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(inner) = &self.inner {
      let compiled = inner.compiled_patch();
      bail_if!(compiled.ops.is_empty());
      if let Some(pre) = &compiled.prebaked {
        bail_if!(target.map.is_empty(), target.map = Arc::clone(pre));
        if target.map.len() < pre.len() {
          let mut out = (**pre).clone();
          out.reserve(target.map.len());
          for (k, v) in target.map.iter() {
            if !out.contains_key(k) && !compiled.omitted_keys.contains(k) {
              out.append(k.clone(), v.clone());
            }
          }
          return target.map = Arc::new(out);
        }
      }
      bail_if!(compiled.write_count == 0 && !compiled.ops.iter().any(|op| matches!(op, CompiledPatchOp::Omit(n) if target.map.contains_key(n))));
      let map = Arc::make_mut(&mut target.map);
      if compiled.write_count > 1 {
        map.reserve(compiled.write_count);
      }
      for op in &compiled.ops {
        match op {
          CompiledPatchOp::Set(n, hv) => {
            map.insert(n.clone(), hv.clone());
          }
          CompiledPatchOp::Append(n, hv) => map.append(n.clone(), hv.clone()),
          CompiledPatchOp::Omit(n) => {
            map.remove(n);
          }
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    for (k, op) in self.entries() {
      match op {
        HeaderPatchOp::Set(v) => target.set_str(k, v),
        HeaderPatchOp::Append(v) => target.append_str(k, v),
        HeaderPatchOp::Omit => target.remove_discard(k),
      }
    }
  }
}
