use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};

pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, validate_http_headers};

fwd_methods! {
  #[inline]
  pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
    if is_valid_http_field_value(v) {
      Cow::Borrowed(v)
    } else {
      let bytes = v.as_bytes();
      let mut out = String::with_capacity(bytes.len());
      let mut seg_start = 0usize;
      for (i, &b) in bytes.iter().enumerate() {
        if b <= 0x08 || (0x0A..=0x1F).contains(&b) || b == 0x7F {
          if seg_start < i {
            out.push_str(&v[seg_start..i]);
          }
          seg_start = i + 1;
        }
      }
      if seg_start < bytes.len() {
        out.push_str(&v[seg_start..]);
      }
      Cow::Owned(out)
    }
  }
  fn into_lower(mut s: String) -> String { if s.bytes().any(|b| b.is_ascii_uppercase()) { s.make_ascii_lowercase(); } s }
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

#[cfg(not(target_arch = "wasm32"))]
fn compile_single_op(k: &str, op: &HeaderPatchOp) -> (Option<CompiledPatchOp>, Option<&'static str>, bool) {
  let touches = k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range");
  if !is_valid_http_token(k) {
    return (None, Some("invalid HTTP header name"), touches);
  }
  if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
    && !is_valid_http_field_value(v)
  {
    return (None, Some("invalid HTTP header value"), touches);
  }
  let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes()) else {
    return (None, None, touches);
  };
  let compiled = match op {
    HeaderPatchOp::Set(v) => ntex::http::header::HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Set(n, hv)),
    HeaderPatchOp::Append(v) => ntex::http::header::HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Append(n, hv)),
    HeaderPatchOp::Omit => Some(CompiledPatchOp::Omit(n)),
  };
  (compiled, None, touches)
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
  fn compiled_patch(&self) -> &CompiledPatch {
    self.compiled.get_or_init(|| {
      let mut out = Vec::with_capacity(self.ops.len());
      let mut validation_err = None;
      let mut touches_ae_or_range = false;
      let mut write_count = 0usize;
      let mut has_append = false;
      for (k, op) in &self.ops {
        let (compiled, err, touches) = compile_single_op(k, op);
        touches_ae_or_range |= touches;
        if validation_err.is_none()
          && let Some(msg) = err
        {
          validation_err = Some((k.clone(), msg));
        }
        if let Some(c) = compiled {
          match &c {
            CompiledPatchOp::Set(_, _) => write_count += 1,
            CompiledPatchOp::Append(_, _) => {
              write_count += 1;
              has_append = true;
            }
            CompiledPatchOp::Omit(_) => {}
          }
          out.push(c);
        }
      }
      let (prebaked, omitted_keys) = if !has_append && write_count >= 2 {
        let mut pre = HeaderMapInner::with_capacity(write_count);
        let mut omitted = Vec::new();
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
    Self { entry: self.entry.clone(), compiled: OnceLock::new() }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl SinglePatch {
  fn new(k: String, op: HeaderPatchOp) -> Self {
    Self { entry: (k, op), compiled: OnceLock::new() }
  }
  #[inline]
  fn compiled(&self) -> &(Option<CompiledPatchOp>, Option<&'static str>, bool) {
    self.compiled.get_or_init(|| compile_single_op(&self.entry.0, &self.entry.1))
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
    for (k, _) in &mut w.ops {
      if k.bytes().any(|b| b.is_ascii_uppercase()) {
        k.make_ascii_lowercase();
      }
    }
    let repr = match w.ops.len() {
      0 => PatchRepr::Empty,
      1 => {
        let (k, op) = w.ops.pop().unwrap_or_else(|| (String::new(), HeaderPatchOp::Omit));
        #[cfg(not(target_arch = "wasm32"))]
        {
          PatchRepr::One(SinglePatch::new(k, op))
        }
        #[cfg(target_arch = "wasm32")]
        {
          PatchRepr::One((k, op))
        }
      }
      _ => PatchRepr::Many(Arc::new(HeaderPatchInner::new(w.ops))),
    };
    Ok(Self { repr })
  }
}
impl HeaderPatch {
  fn push_op(&mut self, k: String, op: HeaderPatchOp) {
    match &mut self.repr {
      PatchRepr::Empty => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          self.repr = PatchRepr::One(SinglePatch::new(k, op));
        }
        #[cfg(target_arch = "wasm32")]
        {
          self.repr = PatchRepr::One((k, op));
        }
      }
      PatchRepr::One(_) => {
        if let PatchRepr::One(first) = std::mem::replace(&mut self.repr, PatchRepr::Empty) {
          #[cfg(not(target_arch = "wasm32"))]
          let first_entry = first.entry;
          #[cfg(target_arch = "wasm32")]
          let first_entry = first;
          let mut ops = Vec::with_capacity(4);
          ops.push(first_entry);
          ops.push((k, op));
          self.repr = PatchRepr::Many(Arc::new(HeaderPatchInner::new(ops)));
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
  #[inline]
  pub(crate) fn validate_for_overlay(&self) -> Result<bool, (String, &'static str)> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      match &self.repr {
        PatchRepr::Empty => Ok(false),
        PatchRepr::One(s) => {
          if let Some((_, err, touches)) = s.compiled.get() {
            return match err {
              Some(msg) => Err((s.entry.0.clone(), *msg)),
              None => Ok(*touches),
            };
          }
          let (k, op) = &s.entry;
          if !is_valid_http_token(k) {
            return Err((k.clone(), "invalid HTTP header name"));
          }
          if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
            && !is_valid_http_field_value(v)
          {
            return Err((k.clone(), "invalid HTTP header value"));
          }
          Ok(k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range"))
        }
        PatchRepr::Many(inner) => {
          if let Some(compiled) = inner.compiled.get() {
            return match &compiled.validation_err {
              Some((k, msg)) => Err((k.clone(), *msg)),
              None => Ok(compiled.touches_ae_or_range),
            };
          }
          let mut touches = false;
          for (name, op) in &inner.ops {
            if !is_valid_http_token(name) {
              return Err((name.clone(), "invalid HTTP header name"));
            }
            if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
              && !is_valid_http_field_value(v)
            {
              return Err((name.clone(), "invalid HTTP header value"));
            }
            if name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("range") {
              touches = true;
            }
          }
          Ok(touches)
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let mut touches = false;
      for (name, op) in self.entries() {
        if !is_valid_http_token(name) {
          return Err((name.clone(), "invalid HTTP header name"));
        }
        if let HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) = op
          && !is_valid_http_field_value(v)
        {
          return Err((name.clone(), "invalid HTTP header value"));
        }
        if name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("range") {
          touches = true;
        }
      }
      Ok(touches)
    }
  }
  pub(crate) fn apply_one_shot_to(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    match &self.repr {
      PatchRepr::Empty => {}
      PatchRepr::One(single) => {
        if single.compiled.get().is_some() {
          self.apply_to(target);
          return;
        }
        let (k, op) = &single.entry;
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
      PatchRepr::Many(inner) => {
        if inner.compiled.get().is_some() || Arc::strong_count(inner) > 1 {
          self.apply_to(target);
          return;
        }
        if inner.ops.is_empty() {
          return;
        }
        let map = Arc::make_mut(&mut target.map);
        map.reserve(inner.ops.len());
        for (k, op) in &inner.ops {
          match op {
            HeaderPatchOp::Set(v) => {
              if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
                && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes())
              {
                map.insert(n, hv);
              }
            }
            HeaderPatchOp::Append(v) => {
              if let Ok(n) = ntex::http::header::HeaderName::from_bytes(k.as_bytes())
                && let Ok(hv) = ntex::http::header::HeaderValue::from_bytes(v.as_bytes())
              {
                map.append(n, hv);
              }
            }
            HeaderPatchOp::Omit => {
              map.remove(k.as_str());
            }
          }
        }
      }
    }
    #[cfg(target_arch = "wasm32")]
    self.apply_to(target);
  }
  fwd_methods! {
    pub fn new() -> Self { Self::default() }
    #[inline]
    pub fn is_empty(&self) -> bool { matches!(self.repr, PatchRepr::Empty) }
    #[inline]
    pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
      match &self.repr {
        PatchRepr::Empty => &[],
        #[cfg(not(target_arch = "wasm32"))]
        PatchRepr::One(e) => std::slice::from_ref(&e.entry),
        #[cfg(target_arch = "wasm32")]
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
            #[cfg(not(target_arch = "wasm32"))]
            let first_entry = first.entry;
            #[cfg(target_arch = "wasm32")]
            let first_entry = first;
            let mut ops = Vec::with_capacity((1 + extra.len()).max(4));
            ops.push(first_entry);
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
      #[cfg(not(target_arch = "wasm32"))]
      PatchRepr::One(single) => {
        if let Some(op) = &single.compiled().0 {
          match op {
            CompiledPatchOp::Set(n, hv) => {
              Arc::make_mut(&mut target.map).insert(n.clone(), hv.clone());
            }
            CompiledPatchOp::Append(n, hv) => {
              Arc::make_mut(&mut target.map).append(n.clone(), hv.clone());
            }
            CompiledPatchOp::Omit(n) => {
              if target.map.contains_key(n) {
                Arc::make_mut(&mut target.map).remove(n);
              }
            }
          }
        }
      }
      #[cfg(target_arch = "wasm32")]
      PatchRepr::One((k, op)) => match op {
        HeaderPatchOp::Set(v) => target.set_str(k, v),
        HeaderPatchOp::Append(v) => target.append_str(k, v),
        HeaderPatchOp::Omit => target.remove_discard(k),
      },
      PatchRepr::Many(inner) => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          let compiled = inner.compiled_patch();
          if compiled.ops.is_empty() {
            return;
          }
          if let Some(pre) = &compiled.prebaked {
            if target.map.is_empty() {
              target.map = Arc::clone(pre);
              return;
            }
            if target.map.len() < pre.len() {
              let mut out = (**pre).clone();
              for (k, v) in target.map.iter() {
                if !pre.contains_key(k) && !compiled.omitted_keys.iter().any(|o| o == k) {
                  out.append(k.clone(), v.clone());
                }
              }
              target.map = Arc::new(out);
              return;
            }
          }
          if compiled.write_count == 0
            && !compiled.ops.iter().any(|op| match op {
              CompiledPatchOp::Omit(n) => target.map.contains_key(n),
              _ => false,
            })
          {
            return;
          }
          let map = Arc::make_mut(&mut target.map);
          if compiled.write_count > 0 {
            map.reserve(compiled.write_count);
          }
          for op in &compiled.ops {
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
