use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};

pub use cordis_integrity::{
  is_valid_http_field_value, is_valid_http_header_value, is_valid_http_host, is_valid_http_host_bytes, is_valid_http_token, validate_authority_and_host, validate_http_headers,
};

fwd_methods! {
  #[inline]
  pub fn sanitize_header_value(v: &str) -> Cow<'_, str> => {
    bail_if!(is_valid_http_field_value(v), Cow::Borrowed(v));
    let (bytes, mut out, mut seg_start) = (v.as_bytes(), String::with_capacity(v.len()), 0usize);
    for (i, &b) in bytes.iter().enumerate() {
      if b <= 0x08 || (0x0A..=0x1F).contains(&b) || b == 0x7F {
        if seg_start < i { out.push_str(&v[seg_start..i]); }
        seg_start = i + 1;
      }
    }
    if seg_start < bytes.len() { out.push_str(&v[seg_start..]); }
    Cow::Owned(out)
  };
  fn into_lower(mut s: String) -> String => { if s.bytes().any(|b| b.is_ascii_uppercase()) { s.make_ascii_lowercase(); } s };
  fn join_header_vals['a](mut it: impl Iterator<Item = &'a str>) -> Option<Cow<'a, str>> => {
    let first = it.next()?;
    let Some(second) = it.next() else { return Some(Cow::Borrowed(first)) };
    let mut joined = String::with_capacity(first.len() + 2 + second.len());
    joined.push_str(first);
    for v in std::iter::once(second).chain(it) { joined.push_str(", "); joined.push_str(v); }
    Some(Cow::Owned(joined))
  };
  #[cfg(target_arch = "wasm32")]
  fn lower_key(k: &str) -> Cow<'_, str> => if k.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(k.to_ascii_lowercase()) } else { Cow::Borrowed(k) };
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
      vs.into_iter().for_each(|v| out.append(&k, v));
    }
    Ok(out)
  }
}

impl HttpHeaders {
  fwd_methods! {
    pub fn new() -> Self => Self::default();
    pub fn is_empty(&self) -> bool => self.map.is_empty();
    pub fn len(&self) -> usize => self.map.len();
    pub fn with(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self => { self.set(k, v); self };
    pub fn set_sanitized(&mut self, k: &str, v: &str) => if is_valid_http_token(k) { self.set_str(k, sanitize_header_value(v).as_ref()); };
    pub fn append_sanitized(&mut self, k: &str, v: &str) => if is_valid_http_token(k) { self.append_str(k, sanitize_header_value(v).as_ref()); };
    pub fn has(&self, k: &str) -> bool => self.contains(k);
    pub fn delete(&mut self, k: &str) => self.remove_discard(k);
    pub fn get_first(&self, k: &str) -> Option<&str> => self.get(k);
    pub fn get_all(&self, k: &str) -> Vec<&str> => self.get_all_iter(k).collect();
    pub fn get_joined(&self, k: &str) -> Option<Cow<'_, str>> => join_header_vals(self.get_all_iter(k));
  }
  pub fn extend_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    if self.is_empty() {
      return self.map = Arc::clone(&other.map);
    }
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.map.len());
    #[cfg(not(target_arch = "wasm32"))]
    other.map.iter().for_each(|(k, v)| map.append(k.clone(), v.clone()));
    #[cfg(target_arch = "wasm32")]
    other.map.iter().for_each(|(k, vs)| map.entry(k.clone()).or_default().extend(vs.iter().cloned()));
  }
  pub fn override_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    if self.is_empty() {
      return self.map = Arc::clone(&other.map);
    }
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.map.len());
    #[cfg(not(target_arch = "wasm32"))]
    {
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
    for (k, vs) in other.map.iter() {
      if k == "set-cookie" {
        map.entry(k.clone()).or_default().extend(vs.iter().cloned());
      } else {
        map.insert(k.clone(), vs.clone());
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpHeaders {
  fwd_methods! {
    fn mutate_pair(&mut self, k: &str, hv: Result<ntex::http::header::HeaderValue, impl std::fmt::Debug>, append: bool) => {
      if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes()) && let Ok(hv) = hv {
        let map = Arc::make_mut(&mut self.map);
        if append { map.append(n, hv); } else { map.insert(n, hv); }
      }
    };
    pub(crate) fn as_ntex(&self) -> &ntex::http::HeaderMap => &self.map;
    pub fn set_str(&mut self, k: &str, v: &str) => self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), false);
    pub fn append_str(&mut self, k: &str, v: &str) => self.mutate_pair(k, ntex::http::header::HeaderValue::from_bytes(v.as_bytes()), true);
    pub fn remove_discard(&mut self, k: &str) => if self.map.contains_key(k) { Arc::make_mut(&mut self.map).remove(k); };
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), false);
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.mutate_pair(k.as_ref(), ntex::http::header::HeaderValue::from_shared(v.into()), true);
    pub fn contains(&self, k: &str) -> bool => self.map.contains_key(k);
    pub fn get(&self, k: &str) -> Option<&str> => self.map.get(k).and_then(|v| v.to_str().ok());
    pub fn get_all_iter['a](&'a self, k: &str) -> impl Iterator<Item = &'a str> => self.map.get_all(k).filter_map(|v| v.to_str().ok());
    pub fn set_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) => { Arc::make_mut(&mut self.map).insert(name, value); };
    pub fn append_ntex_header(&mut self, name: ntex::http::header::HeaderName, value: ntex::http::header::HeaderValue) => Arc::make_mut(&mut self.map).append(name, value);
    pub fn set_ntex_if_absent(&mut self, name: &ntex::http::header::HeaderName, value: &ntex::http::header::HeaderValue) => if !self.map.contains_key(name) { Arc::make_mut(&mut self.map).insert(name.clone(), value.clone()); };
    pub fn contains_ntex(&self, name: &ntex::http::header::HeaderName) -> bool => self.map.contains_key(name);
    pub fn remove_ntex(&mut self, name: &ntex::http::header::HeaderName) => if self.map.contains_key(name) { Arc::make_mut(&mut self.map).remove(name); };
    pub fn get_ntex_first(&self, name: &ntex::http::header::HeaderName) -> Option<&str> => self.map.get(name).and_then(|v| v.to_str().ok());
    pub fn get_ntex_joined(&self, name: &ntex::http::header::HeaderName) -> Option<Cow<'_, str>> => join_header_vals(self.map.get_all(name).filter_map(|v| v.to_str().ok()));
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> => self.map.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)));
    pub fn from_ntex(map: &ntex::http::HeaderMap) -> Self => if map.is_empty() { Self::new() } else { Self { map: Arc::new(map.clone()) } };
    pub fn from_ntex_owned(map: ntex::http::HeaderMap) -> Self => if map.is_empty() { Self::new() } else { Self { map: Arc::new(map) } };
    pub fn into_ntex(self) -> ntex::http::HeaderMap => Arc::unwrap_or_clone(self.map);
    pub fn set_ntex_if_absent_batch(&mut self, extra: Option<(&ntex::http::header::HeaderName, &ntex::http::header::HeaderValue)>, pairs: &[(ntex::http::header::HeaderName, ntex::http::header::HeaderValue)]) => {
      let missing = usize::from(extra.is_some_and(|(k, _)| !self.map.contains_key(k))) + pairs.iter().filter(|(k, _)| !self.map.contains_key(k)).count();
      bail_if!(missing == 0);
      let map = Arc::make_mut(&mut self.map);
      map.reserve(missing);
      for (k, v) in extra.into_iter().chain(pairs.iter().map(|(k, v)| (k, v))) { if !map.contains_key(k) { map.insert(k.clone(), v.clone()); } }
    };
    pub fn remove(&mut self, k: &str) -> Option<Vec<String>> => {
      bail_if!(!self.map.contains_key(k), None);
      let prev = self.map.get_all(k).filter_map(|v| v.to_str().ok().map(str::to_owned)).collect();
      Arc::make_mut(&mut self.map).remove(k);
      Some(prev)
    };
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) => {
      let drop_keys: Vec<_> = self.map.keys().filter(|k| !keep(k.as_str())).cloned().collect();
      if !drop_keys.is_empty() { let map = Arc::make_mut(&mut self.map); drop_keys.into_iter().for_each(|k| { map.remove(k); }); }
    };
    pub fn write_to_ntex(&self, out: &mut ntex::http::HeaderMap) => {
      bail_if!(self.map.is_empty());
      if out.is_empty() { return *out = (*self.map).clone(); }
      out.reserve(self.map.len());
      self.map.iter().for_each(|(k, v)| out.append(k.clone(), v.clone()));
    };
  }
}

#[cfg(target_arch = "wasm32")]
impl HttpHeaders {
  fwd_methods! {
    fn mutate_wasm(&mut self, k: &str, v: String, append: bool) => if is_valid_http_token(k) && is_valid_http_field_value(&v) {
      let (key, map) = (k.to_ascii_lowercase(), Arc::make_mut(&mut self.map));
      if append { map.entry(key).or_default().push(v); } else { map.insert(key, vec![v]); }
    };
    pub fn set_str(&mut self, k: &str, v: &str) => if is_valid_http_token(k) && is_valid_http_field_value(v) { self.mutate_wasm(k, v.to_owned(), false); };
    pub fn append_str(&mut self, k: &str, v: &str) => if is_valid_http_token(k) && is_valid_http_field_value(v) { self.mutate_wasm(k, v.to_owned(), true); };
    pub fn remove_discard(&mut self, k: &str) => { let lk = lower_key(k); if self.map.contains_key(lk.as_ref()) { Arc::make_mut(&mut self.map).remove(lk.as_ref()); } };
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.mutate_wasm(k.as_ref(), v.into(), false);
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) => self.mutate_wasm(k.as_ref(), v.into(), true);
    pub fn remove(&mut self, k: &str) -> Option<Vec<String>> => { let lk = lower_key(k); self.map.contains_key(lk.as_ref()).then(|| Arc::make_mut(&mut self.map).remove(lk.as_ref())).flatten() };
    pub fn contains(&self, k: &str) -> bool => self.map.contains_key(lower_key(k).as_ref());
    pub fn get(&self, k: &str) -> Option<&str> => self.map.get(lower_key(k).as_ref()).and_then(|v| v.first()).map(String::as_str);
    pub fn get_all_iter['a](&'a self, k: &str) -> impl Iterator<Item = &'a str> => self.map.get(lower_key(k).as_ref()).into_iter().flat_map(|v| v.iter().map(String::as_str));
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> => self.map.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())));
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) => if !self.map.keys().all(|k| keep(k.as_str())) { Arc::make_mut(&mut self.map).retain(|k, _| keep(k.as_str())); };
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

#[cfg(not(target_arch = "wasm32"))]
fwd_methods! {
  #[inline]
  fn apply_compiled_op(map: &mut HeaderMapInner, op: &CompiledPatchOp) => match op {
    CompiledPatchOp::Set(n, hv) => { map.insert(n.clone(), hv.clone()); }
    CompiledPatchOp::Append(n, hv) => map.append(n.clone(), hv.clone()),
    CompiledPatchOp::Omit(n) => { map.remove(n); }
  };
  fn compile_single_op(k: &str, op: &HeaderPatchOp) -> (Option<CompiledPatchOp>, Option<&'static str>, bool) => {
    let touches = k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range");
    bail_if!(!is_valid_http_token(k), (None, Some("invalid HTTP header name"), touches));
    if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op && !is_valid_http_field_value(v) { return (None, Some("invalid HTTP header value"), touches); }
    let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes()) else { return (None, None, touches) };
    let compiled = match op {
      HeaderPatchOp::Set(v) => ntex::http::header::HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Set(n, hv)),
      HeaderPatchOp::Append(v) => ntex::http::header::HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Append(n, hv)),
      HeaderPatchOp::Omit => Some(CompiledPatchOp::Omit(n)),
    };
    (compiled, None, touches)
  };
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct CompiledPatch {
  ops: Vec<CompiledPatchOp>,
  validation_err: Option<(String, &'static str)>,
  touches_ae_or_range: bool,
  write_count: usize,
  prebaked: Option<Arc<HeaderMapInner>>,
  omitted_keys: Vec<ntex::http::header::HeaderName>,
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
        let (compiled, err, touches) = compile_single_op(k, op);
        touches_ae_or_range |= touches;
        if validation_err.is_none()
          && let Some(msg) = err
        {
          validation_err = Some((k.clone(), msg));
        }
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
            CompiledPatchOp::Set(n, hv) => {
              pre.insert(n.clone(), hv.clone());
              omitted.retain(|o| o != n);
            }
            CompiledPatchOp::Omit(n) => {
              pre.remove(n);
              if !omitted.iter().any(|o| o == n) {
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

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct SinglePatch {
  entry: (String, HeaderPatchOp),
  compiled: OnceLock<(Option<CompiledPatchOp>, Option<&'static str>, bool)>,
}
#[cfg(not(target_arch = "wasm32"))]
impl Clone for SinglePatch {
  fn clone(&self) -> Self {
    Self::new(self.entry.0.clone(), self.entry.1.clone())
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl SinglePatch {
  fwd_methods! {
    fn new(k: String, op: HeaderPatchOp) -> Self => Self { entry: (k, op), compiled: OnceLock::new() };
    #[inline]
    fn compiled(&self) -> &(Option<CompiledPatchOp>, Option<&'static str>, bool) => self.compiled.get_or_init(|| compile_single_op(&self.entry.0, &self.entry.1));
  }
}

#[derive(Debug, Clone, Default)]
enum PatchRepr {
  #[default]
  Empty,
  #[cfg(not(target_arch = "wasm32"))]
  One(SinglePatch),
  #[cfg(target_arch = "wasm32")]
  One((String, HeaderPatchOp)),
  Many(Arc<HeaderPatchInner>),
}
impl PatchRepr {
  fwd_methods! {
    #[cfg(not(target_arch = "wasm32"))] fn one(k: String, op: HeaderPatchOp) -> Self => Self::One(SinglePatch::new(k, op));
    #[cfg(target_arch = "wasm32")] fn one(k: String, op: HeaderPatchOp) -> Self => Self::One((k, op));
  }
  fn ensure_many_mut(&mut self, extra_len: usize) -> &mut Vec<(String, HeaderPatchOp)> {
    if matches!(self, Self::One(_))
      && let Self::One(first) = std::mem::replace(self, Self::Empty)
    {
      #[cfg(not(target_arch = "wasm32"))]
      let first = first.entry;
      let mut ops = Vec::with_capacity((1 + extra_len).max(4));
      ops.push(first);
      *self = Self::Many(Arc::new(HeaderPatchInner::new(ops)));
    }
    let Self::Many(arc) = self else { unreachable!() };
    let inner = Arc::make_mut(arc);
    #[cfg(not(target_arch = "wasm32"))]
    if inner.compiled.get().is_some() {
      inner.compiled = OnceLock::new();
    }
    &mut inner.ops
  }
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
    w.ops.iter_mut().for_each(|(k, _)| {
      if k.bytes().any(|b| b.is_ascii_uppercase()) {
        k.make_ascii_lowercase();
      }
    });
    let repr = match w.ops.len() {
      0 => PatchRepr::Empty,
      1 => {
        let (k, op) = w.ops.pop().unwrap_or_else(|| (String::new(), HeaderPatchOp::Omit));
        PatchRepr::one(k, op)
      }
      _ => PatchRepr::Many(Arc::new(HeaderPatchInner::new(w.ops))),
    };
    Ok(Self { repr })
  }
}
impl HeaderPatch {
  fwd_methods! {
    fn push_op(&mut self, k: String, op: HeaderPatchOp) => if matches!(self.repr, PatchRepr::Empty) { self.repr = PatchRepr::one(k, op); } else { self.repr.ensure_many_mut(1).push((k, op)); };
    #[inline]
    fn validate_ops(ops: &[(String, HeaderPatchOp)]) -> Result<bool, (String, &'static str)> => {
      let mut touches = false;
      for (name, op) in ops {
        ensure!(is_valid_http_token(name), (name.clone(), "invalid HTTP header name"));
        if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op { ensure!(is_valid_http_field_value(v), (name.clone(), "invalid HTTP header value")); }
        touches |= name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("range");
      }
      Ok(touches)
    };
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    fn apply_op(map: &mut HeaderMapInner, k: &str, op: &HeaderPatchOp) => match op {
      HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) => {
        if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes()) && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes()) {
          if matches!(op, HeaderPatchOp::Set(_)) { map.insert(n, hv); } else { map.append(n, hv); }
        }
      }
      HeaderPatchOp::Omit => { map.remove(k); }
    };
    pub fn extend_from(&mut self, other: &Self) => {
      bail_if!(other.is_empty());
      if self.is_empty() { return self.repr = other.repr.clone(); }
      let extra = other.entries();
      self.repr.ensure_many_mut(extra.len()).extend_from_slice(extra);
    };
  }
  #[inline]
  pub(crate) fn validate_for_overlay(&self) -> Result<bool, (String, &'static str)> {
    #[cfg(not(target_arch = "wasm32"))]
    match &self.repr {
      PatchRepr::Empty => Ok(false),
      PatchRepr::One(s) => match s.compiled.get() {
        Some((_, Some(msg), _)) => Err((s.entry.0.clone(), *msg)),
        Some((_, None, touches)) => Ok(*touches),
        None => Self::validate_ops(std::slice::from_ref(&s.entry)),
      },
      PatchRepr::Many(inner) => match inner.compiled.get() {
        Some(c) => c.validation_err.as_ref().map_or(Ok(c.touches_ae_or_range), |(k, msg)| Err((k.clone(), *msg))),
        None => Self::validate_ops(&inner.ops),
      },
    }
    #[cfg(target_arch = "wasm32")]
    Self::validate_ops(self.entries())
  }
  pub(crate) fn apply_one_shot_to(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    match &self.repr {
      PatchRepr::Empty => {}
      PatchRepr::One(s) if s.compiled.get().is_some() => self.apply_to(target),
      PatchRepr::One(s) => {
        let (k, op) = &s.entry;
        if !(matches!(op, HeaderPatchOp::Omit) && !target.map.contains_key(k.as_str())) {
          Self::apply_op(Arc::make_mut(&mut target.map), k, op);
        }
      }
      PatchRepr::Many(inner) if inner.compiled.get().is_some() || Arc::strong_count(inner) > 1 => self.apply_to(target),
      PatchRepr::Many(inner) if !inner.ops.is_empty() => {
        let map = Arc::make_mut(&mut target.map);
        map.reserve(inner.ops.len());
        inner.ops.iter().for_each(|(k, op)| Self::apply_op(map, k, op));
      }
      PatchRepr::Many(_) => {}
    }
    #[cfg(target_arch = "wasm32")]
    self.apply_to(target);
  }
  fwd_methods! {
    pub fn new() -> Self => Self::default();
    #[inline]
    pub fn is_empty(&self) -> bool => matches!(self.repr, PatchRepr::Empty);
    #[inline]
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] => match &self.repr {
      PatchRepr::Empty => &[],
      #[cfg(not(target_arch = "wasm32"))]
      PatchRepr::One(e) => std::slice::from_ref(&e.entry),
      #[cfg(target_arch = "wasm32")]
      PatchRepr::One(e) => std::slice::from_ref(e),
      PatchRepr::Many(i) => i.ops.as_slice(),
    };
    pub fn push_set(&mut self, k: impl Into<String>, v: impl Into<String>) => self.push_op(into_lower(k.into()), HeaderPatchOp::Set(v.into()));
    pub fn push_append(&mut self, k: impl Into<String>, v: impl Into<String>) => self.push_op(into_lower(k.into()), HeaderPatchOp::Append(v.into()));
    pub fn push_omit(&mut self, k: impl Into<String>) => self.push_op(into_lower(k.into()), HeaderPatchOp::Omit);
    pub fn set(mut self, k: impl Into<String>, v: impl Into<String>) -> Self => { self.push_set(k, v); self };
    pub fn append(mut self, k: impl Into<String>, v: impl Into<String>) -> Self => { self.push_append(k, v); self };
    pub fn omit(mut self, k: impl Into<String>) -> Self => { self.push_omit(k); self };
  }
  pub fn apply_to(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    match &self.repr {
      PatchRepr::Empty => {}
      PatchRepr::One(single) => {
        if let Some(op) = &single.compiled().0 {
          bail_if!(matches!(op, CompiledPatchOp::Omit(n) if !target.map.contains_key(n)));
          apply_compiled_op(Arc::make_mut(&mut target.map), op);
        }
      }
      PatchRepr::Many(inner) => {
        let compiled = inner.compiled_patch();
        bail_if!(compiled.ops.is_empty());
        if let Some(pre) = &compiled.prebaked {
          if target.map.is_empty() {
            return target.map = Arc::clone(pre);
          }
          if target.map.len() < pre.len() {
            let mut out = (**pre).clone();
            for (k, v) in target.map.iter() {
              if !pre.contains_key(k) && !compiled.omitted_keys.iter().any(|o| o == k) {
                out.append(k.clone(), v.clone());
              }
            }
            return target.map = Arc::new(out);
          }
        }
        bail_if!(compiled.write_count == 0 && !compiled.ops.iter().any(|op| matches!(op, CompiledPatchOp::Omit(n) if target.map.contains_key(n))));
        let map = Arc::make_mut(&mut target.map);
        if compiled.write_count > 0 {
          map.reserve(compiled.write_count);
        }
        compiled.ops.iter().for_each(|op| apply_compiled_op(map, op));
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
