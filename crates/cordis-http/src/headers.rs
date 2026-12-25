use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};

const TCHAR_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

const FIELD_VAL_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b == b'\t' || (b >= 0x20 && b != 0x7F) {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

#[inline]
fn is_valid_field_bytes(bytes: &[u8]) -> bool {
  const LO: u64 = 0x2020_2020_2020_2020;
  const ONE: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;
  let (chunks, rem) = bytes.as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_ne_bytes(*chunk);
    // Fast-path: all 8 bytes in 0x20..=0x7E (printable ASCII).
    if ((w.wrapping_sub(LO) | w.wrapping_add(ONE)) & HI) != 0 && !chunk.iter().all(|&b| FIELD_VAL_LUT[b as usize] != 0) {
      return false;
    }
  }
  rem.iter().all(|&b| FIELD_VAL_LUT[b as usize] != 0)
}

#[inline]
fn is_valid_token_bytes(bytes: &[u8]) -> bool {
  if bytes.is_empty() {
    return false;
  }
  let (chunks, rem) = bytes.as_chunks::<4>();
  for c in chunks {
    if (TCHAR_LUT[c[0] as usize] & TCHAR_LUT[c[1] as usize] & TCHAR_LUT[c[2] as usize] & TCHAR_LUT[c[3] as usize]) == 0 {
      return false;
    }
  }
  rem.iter().all(|&b| TCHAR_LUT[b as usize] != 0)
}

fwd_methods! {
  /// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
  #[inline]
  pub fn is_valid_http_token(s: &str) -> bool { is_valid_token_bytes(s.as_bytes()) }
  /// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
  #[inline]
  pub fn is_valid_http_field_value(value: &str) -> bool { is_valid_field_bytes(value.as_bytes()) }
  /// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
  #[inline]
  pub fn is_valid_http_header_value(s: &str) -> bool { is_valid_http_field_value(s) }
  #[inline]
  pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
    if is_valid_http_field_value(v) {
      Cow::Borrowed(v)
    } else {
      let mut out = String::with_capacity(v.len());
      for c in v.chars() {
        if !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F') {
          out.push(c);
        }
      }
      Cow::Owned(out)
    }
  }
  fn into_lower(mut s: String) -> String { if s.bytes().any(|b| b.is_ascii_uppercase()) { s.make_ascii_lowercase(); } s }
}
/// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations,
/// rejecting invalid RFC 9110 header names, C0 control bytes, and DEL (`0x7F`).
#[inline]
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
  for (name, value) in headers {
    if !is_valid_http_token(name) {
      return Err("invalid HTTP header name");
    }
    if !is_valid_http_field_value(value) {
      return Err("invalid HTTP header value");
    }
  }
  Ok(())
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
    #[derive(Serialize)]
    struct W<'a> {
      entries: HashMap<&'a str, Vec<&'a str>>,
    }
    let mut entries: HashMap<&str, Vec<&str>> = HashMap::with_capacity(self.map.len());
    for (k, v) in self.iter() {
      entries.entry(k).or_default().push(v);
    }
    W { entries }.serialize(s)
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
    for (k, vs) in W::deserialize(d)?.entries {
      for v in vs {
        out.append(&k, v);
      }
    }
    Ok(out)
  }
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

impl HttpHeaders {
  fwd_methods! {
    pub fn new() -> Self { Self::default() }
    pub fn is_empty(&self) -> bool { self.map.is_empty() }
    pub fn len(&self) -> usize { self.map.len() }
    pub fn with(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self { self.set(k, v); self }
    pub fn set_sanitized(&mut self, k: &str, v: &str) { if is_valid_http_token(k) { self.set_str(k, sanitize_header_value(v).as_ref()); } }
    pub fn append_sanitized(&mut self, k: &str, v: &str) { if is_valid_http_token(k) { self.append_str(k, sanitize_header_value(v).as_ref()); } }
    pub fn has(&self, k: &str) -> bool { self.contains(k) }
    pub fn delete(&mut self, k: &str) { self.remove_discard(k); }
    pub fn get_first(&self, k: &str) -> Option<&str> { self.get(k) }
    pub fn get_all(&self, k: &str) -> Vec<&str> { self.get_all_iter(k).collect() }
    pub fn get_joined(&self, k: &str) -> Option<Cow<'_, str>> { join_header_vals(self.get_all_iter(k)) }
  }
  pub fn extend_from(&mut self, other: &Self) {
    if other.is_empty() {
      return;
    }
    if self.is_empty() {
      self.map = Arc::clone(&other.map);
      return;
    }
    let map = Arc::make_mut(&mut self.map);
    #[cfg(not(target_arch = "wasm32"))]
    {
      map.reserve(other.map.len());
      for (k, v) in other.map.iter() {
        map.append(k.clone(), v.clone());
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      map.reserve(other.map.len());
      for (k, vs) in other.map.iter() {
        map.entry(k.clone()).or_default().extend(vs.iter().cloned());
      }
    }
  }
  pub fn override_from(&mut self, other: &Self) {
    if other.is_empty() {
      return;
    }
    if self.is_empty() {
      self.map = Arc::clone(&other.map);
      return;
    }
    let map = Arc::make_mut(&mut self.map);
    #[cfg(not(target_arch = "wasm32"))]
    {
      map.reserve(other.map.len());
      let mut prev_key: Option<&ntex::http::header::HeaderName> = None;
      for (k, v) in other.map.iter() {
        if k == ntex::http::header::SET_COOKIE || prev_key == Some(k) {
          map.append(k.clone(), v.clone());
        } else {
          map.insert(k.clone(), v.clone());
          prev_key = Some(k);
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      map.reserve(other.map.len());
      for (k, vs) in other.map.iter() {
        if k == "set-cookie" {
          map.entry(k.clone()).or_default().extend(vs.iter().cloned());
        } else {
          map.insert(k.clone(), vs.clone());
        }
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpHeaders {
  pub(crate) fn as_ntex(&self) -> &ntex::http::HeaderMap {
    &self.map
  }
  fn mutate_pair(&mut self, k: &str, hv: Result<ntex::http::header::HeaderValue, impl std::fmt::Debug>, append: bool) {
    if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
      && let Ok(hv) = hv
    {
      let map = Arc::make_mut(&mut self.map);
      if append {
        map.append(n, hv);
      } else {
        map.insert(n, hv);
      }
    }
  }
  fwd_methods! {
    pub fn set_str(&mut self, k: &str, v: &str) { self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), false); }
    pub fn append_str(&mut self, k: &str, v: &str) { self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), true); }
    pub fn remove_discard(&mut self, k: &str) { if self.map.contains_key(k) { Arc::make_mut(&mut self.map).remove(k); } }
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), false); }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), true); }
    pub fn contains(&self, k: &str) -> bool { self.map.contains_key(k) }
    pub fn get(&self, k: &str) -> Option<&str> { self.map.get(k).and_then(|v| v.to_str().ok()) }
    pub fn get_all_iter<'a>(&'a self, k: &str) -> impl Iterator<Item = &'a str> { self.map.get_all(k).filter_map(|v| v.to_str().ok()) }
    pub fn set_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) { Arc::make_mut(&mut self.map).insert(name, value); }
    pub fn append_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) { Arc::make_mut(&mut self.map).append(name, value); }
    pub fn set_ntex_if_absent(&mut self, name: &ntex::http::header::HeaderName, value: &ntex::http::header::HeaderValue) { if !self.map.contains_key(name) { Arc::make_mut(&mut self.map).insert(name.clone(), value.clone()); } }
    pub fn contains_ntex(&self, name: &ntex::http::header::HeaderName) -> bool { self.map.contains_key(name) }
    pub fn remove_ntex(&mut self, name: &ntex::http::header::HeaderName) { if self.map.contains_key(name) { Arc::make_mut(&mut self.map).remove(name); } }
    pub fn get_ntex_first(&self, name: &ntex::http::header::HeaderName) -> Option<&str> { self.map.get(name).and_then(|v| v.to_str().ok()) }
    pub fn get_ntex_joined(&self, name: &ntex::http::header::HeaderName) -> Option<Cow<'_, str>> { join_header_vals(self.map.get_all(name).filter_map(|v| v.to_str().ok())) }
    pub fn set_ntex_if_absent_batch(&mut self, extra: Option<(&ntex::http::header::HeaderName, &ntex::http::header::HeaderValue)>, pairs: &[(ntex::http::header::HeaderName, ntex::http::header::HeaderValue)]) {
      let need_extra = extra.is_some_and(|(k, _)| !self.map.contains_key(k));
      let missing_pairs = pairs.iter().filter(|(k, _)| !self.map.contains_key(k)).count();
      if !need_extra && missing_pairs == 0 {
        return;
      }
      let map = Arc::make_mut(&mut self.map);
      map.reserve(usize::from(need_extra) + missing_pairs);
      if let Some((k, v)) = extra
        && !map.contains_key(k)
      {
        map.insert(k.clone(), v.clone());
      }
      for (k, v) in pairs {
        if !map.contains_key(k) {
          map.insert(k.clone(), v.clone());
        }
      }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> { self.map.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s))) }
    pub fn from_ntex(map: &ntex::http::HeaderMap) -> Self { if map.is_empty() { Self::new() } else { Self { map: Arc::new(map.clone()) } } }
    pub fn from_ntex_owned(map: ntex::http::HeaderMap) -> Self { if map.is_empty() { Self::new() } else { Self { map: Arc::new(map) } } }
    pub fn into_ntex(self) -> ntex::http::HeaderMap { Arc::unwrap_or_clone(self.map) }
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    if !self.map.contains_key(k) {
      return None;
    }
    let prev = self.map.get_all(k).filter_map(|v| v.to_str().ok().map(str::to_owned)).collect();
    Arc::make_mut(&mut self.map).remove(k);
    Some(prev)
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    let mut drop_keys: Option<Vec<ntex::http::header::HeaderName>> = None;
    for k in self.map.keys() {
      if !keep(k.as_str()) {
        drop_keys.get_or_insert_with(Vec::new).push(k.clone());
      }
    }
    if let Some(drop_keys) = drop_keys {
      let map = Arc::make_mut(&mut self.map);
      for k in drop_keys {
        map.remove(k);
      }
    }
  }
  pub fn write_to_ntex(&self, out: &mut ntex::http::HeaderMap) {
    if self.map.is_empty() {
      return;
    }
    if out.is_empty() {
      *out = (*self.map).clone();
      return;
    }
    out.reserve(self.map.len());
    self.map.iter().for_each(|(k, v)| {
      out.append(k.clone(), v.clone());
    });
  }
}

#[cfg(target_arch = "wasm32")]
impl HttpHeaders {
  fn mutate_wasm(&mut self, k: &str, v: String, append: bool) {
    if is_valid_http_token(k) && is_valid_http_field_value(&v) {
      let key = k.to_ascii_lowercase();
      let map = Arc::make_mut(&mut self.map);
      if append {
        map.entry(key).or_default().push(v);
      } else {
        map.insert(key, vec![v]);
      }
    }
  }
  fwd_methods! {
    pub fn set_str(&mut self, k: &str, v: &str) { if is_valid_http_token(k) && is_valid_http_field_value(v) { self.mutate_wasm(k, v.to_owned(), false); } }
    pub fn append_str(&mut self, k: &str, v: &str) { if is_valid_http_token(k) && is_valid_http_field_value(v) { self.mutate_wasm(k, v.to_owned(), true); } }
    pub fn remove_discard(&mut self, k: &str) { let lk = lower_key(k); if self.map.contains_key(lk.as_ref()) { Arc::make_mut(&mut self.map).remove(lk.as_ref()); } }
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_wasm(k.as_ref(), v.into(), false); }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) { self.mutate_wasm(k.as_ref(), v.into(), true); }
    pub fn remove(&mut self, k: &str) -> Option<Vec<String>> { let lk = lower_key(k); self.map.contains_key(lk.as_ref()).then(|| Arc::make_mut(&mut self.map).remove(lk.as_ref())).flatten() }
    pub fn contains(&self, k: &str) -> bool { self.map.contains_key(lower_key(k).as_ref()) }
    pub fn get(&self, k: &str) -> Option<&str> { self.map.get(lower_key(k).as_ref()).and_then(|v| v.first()).map(String::as_str) }
    pub fn get_all_iter<'a>(&'a self, k: &str) -> impl Iterator<Item = &'a str> { self.map.get(lower_key(k).as_ref()).into_iter().flat_map(|v| v.iter().map(String::as_str)) }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> { self.map.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str()))) }
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) { if !self.map.keys().all(|k| keep(k.as_str())) { Arc::make_mut(&mut self.map).retain(|k, _| keep(k.as_str())); } }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
  Set(String),
  Append(String),
  Omit,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
enum CompiledPatchOp {
  Set(ntex::http::header::HeaderName, ntex::http::header::HeaderValue),
  Append(ntex::http::header::HeaderName, ntex::http::header::HeaderValue),
  Omit(ntex::http::header::HeaderName),
}

#[derive(Debug)]
struct HeaderPatchInner {
  ops: Vec<(String, HeaderPatchOp)>,
  #[cfg(not(target_arch = "wasm32"))]
  compiled: OnceLock<Vec<CompiledPatchOp>>,
}
impl Clone for HeaderPatchInner {
  fn clone(&self) -> Self {
    Self {
      ops: self.ops.clone(),
      #[cfg(not(target_arch = "wasm32"))]
      compiled: OnceLock::new(),
    }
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
  fn compiled_ops(&self) -> &[CompiledPatchOp] {
    self.compiled.get_or_init(|| {
      let mut out = Vec::with_capacity(self.ops.len());
      for (k, op) in &self.ops {
        let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes()) else {
          continue;
        };
        match op {
          HeaderPatchOp::Set(v) => {
            if let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes()) {
              out.push(CompiledPatchOp::Set(n, hv));
            }
          }
          HeaderPatchOp::Append(v) => {
            if let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes()) {
              out.push(CompiledPatchOp::Append(n, hv));
            }
          }
          HeaderPatchOp::Omit => out.push(CompiledPatchOp::Omit(n)),
        }
      }
      out
    })
  }
}

#[derive(Debug, Clone, Default)]
enum PatchRepr {
  #[default]
  Empty,
  One((String, HeaderPatchOp)),
  Many(Arc<HeaderPatchInner>),
}

#[derive(Debug, Clone, Default)]
pub struct HeaderPatch {
  repr: PatchRepr,
}
impl PartialEq for HeaderPatch {
  fn eq(&self, other: &Self) -> bool {
    match (&self.repr, &other.repr) {
      (PatchRepr::Empty, PatchRepr::Empty) => true,
      (PatchRepr::Many(a), PatchRepr::Many(b)) if Arc::ptr_eq(a, b) => true,
      _ => self.entries() == other.entries(),
    }
  }
}
impl Eq for HeaderPatch {}
impl Serialize for HeaderPatch {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
      ops: &'a [(String, HeaderPatchOp)],
    }
    Wire { ops: self.entries() }.serialize(serializer)
  }
}
impl<'de> Deserialize<'de> for HeaderPatch {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    #[derive(Deserialize)]
    struct Wire {
      ops: Vec<(String, HeaderPatchOp)>,
    }
    let mut w = Wire::deserialize(deserializer)?;
    let repr = match w.ops.len() {
      0 => PatchRepr::Empty,
      1 => PatchRepr::One(w.ops.pop().unwrap_or_else(|| (String::new(), HeaderPatchOp::Omit))),
      _ => PatchRepr::Many(Arc::new(HeaderPatchInner::new(w.ops))),
    };
    Ok(Self { repr })
  }
}
impl HeaderPatch {
  fn push_op(&mut self, k: String, op: HeaderPatchOp) {
    match &mut self.repr {
      PatchRepr::Empty => self.repr = PatchRepr::One((k, op)),
      PatchRepr::One(_) => {
        if let PatchRepr::One(first) = std::mem::replace(&mut self.repr, PatchRepr::Empty) {
          self.repr = PatchRepr::Many(Arc::new(HeaderPatchInner::new(vec![first, (k, op)])));
        }
      }
      PatchRepr::Many(arc) => {
        let inner = Arc::make_mut(arc);
        #[cfg(not(target_arch = "wasm32"))]
        if inner.compiled.get().is_some() {
          inner.compiled = OnceLock::new();
        }
        inner.ops.push((k, op));
      }
    }
  }
  pub(crate) fn merged(&self, other: &Self) -> Self {
    if other.is_empty() {
      return self.clone();
    }
    if self.is_empty() {
      return other.clone();
    }
    let a = self.entries();
    let b = other.entries();
    let mut ops = Vec::with_capacity(a.len() + b.len());
    ops.extend_from_slice(a);
    ops.extend_from_slice(b);
    Self { repr: PatchRepr::Many(Arc::new(HeaderPatchInner::new(ops))) }
  }
  fwd_methods! {
    pub fn new() -> Self { Self::default() }
    #[inline]
    pub fn is_empty(&self) -> bool { matches!(self.repr, PatchRepr::Empty) }
    #[inline]
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
      match &self.repr {
        PatchRepr::Empty => &[],
        PatchRepr::One(e) => std::slice::from_ref(e),
        PatchRepr::Many(i) => i.ops.as_slice(),
      }
    }
    pub fn extend_from(&mut self, other: &Self) {
      if other.is_empty() {
        return;
      }
      if self.is_empty() {
        self.repr = other.repr.clone();
        return;
      }
      let extra = other.entries();
      match &mut self.repr {
        PatchRepr::Empty => self.repr = other.repr.clone(),
        PatchRepr::One(_) => {
          if let PatchRepr::One(first) = std::mem::replace(&mut self.repr, PatchRepr::Empty) {
            let mut ops = Vec::with_capacity(1 + extra.len());
            ops.push(first);
            ops.extend_from_slice(extra);
            self.repr = PatchRepr::Many(Arc::new(HeaderPatchInner::new(ops)));
          }
        }
        PatchRepr::Many(arc) => {
          let inner = Arc::make_mut(arc);
          #[cfg(not(target_arch = "wasm32"))]
          if inner.compiled.get().is_some() {
            inner.compiled = OnceLock::new();
          }
          inner.ops.extend_from_slice(extra);
        }
      }
    }
    pub fn push_set(&mut self, k: impl Into<String>, v: impl Into<String>) { self.push_op(into_lower(k.into()), HeaderPatchOp::Set(v.into())); }
    pub fn push_append(&mut self, k: impl Into<String>, v: impl Into<String>) { self.push_op(into_lower(k.into()), HeaderPatchOp::Append(v.into())); }
    pub fn push_omit(&mut self, k: impl Into<String>) { self.push_op(into_lower(k.into()), HeaderPatchOp::Omit); }
    pub fn set(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.push_set(k, v); self }
    pub fn append(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.push_append(k, v); self }
    pub fn omit(mut self, k: impl Into<String>) -> Self { self.push_omit(k); self }
  }
  pub fn apply_to(&self, target: &mut HttpHeaders) {
    match &self.repr {
      PatchRepr::Empty => {}
      PatchRepr::One((k, op)) => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          match op {
            HeaderPatchOp::Set(v) => {
              if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
                && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes())
              {
                Arc::make_mut(&mut target.map).insert(n, hv);
              }
            }
            HeaderPatchOp::Append(v) => {
              if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
                && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes())
              {
                Arc::make_mut(&mut target.map).append(n, hv);
              }
            }
            HeaderPatchOp::Omit => {
              if target.map.contains_key(k.as_str()) {
                Arc::make_mut(&mut target.map).remove(k.as_str());
              }
            }
          }
        }
        #[cfg(target_arch = "wasm32")]
        {
          match op {
            HeaderPatchOp::Set(v) => target.set_str(k, v),
            HeaderPatchOp::Append(v) => target.append_str(k, v),
            HeaderPatchOp::Omit => target.remove_discard(k),
          }
        }
      }
      PatchRepr::Many(inner) => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          let compiled = inner.compiled_ops();
          if compiled.is_empty() {
            return;
          }
          let map = Arc::make_mut(&mut target.map);
          map.reserve(compiled.len());
          for op in compiled {
            match op {
              CompiledPatchOp::Set(n, hv) => {
                map.insert(n.clone(), hv.clone());
              }
              CompiledPatchOp::Append(n, hv) => {
                map.append(n.clone(), hv.clone());
              }
              CompiledPatchOp::Omit(n) => {
                map.remove(n);
              }
            }
          }
        }
        #[cfg(target_arch = "wasm32")]
        {
          for (k, op) in &inner.ops {
            match op {
              HeaderPatchOp::Set(v) => target.set_str(k, v),
              HeaderPatchOp::Append(v) => target.append_str(k, v),
              HeaderPatchOp::Omit => target.remove_discard(k),
            }
          }
        }
      }
    }
  }
}
