use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_host, is_valid_http_host_bytes, is_valid_http_token, validate_authority_and_host, validate_http_headers};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{ACCEPT_ENCODING, HeaderName, HeaderValue, SET_COOKIE};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::{borrow::Cow, collections::HashMap, fmt, sync::Arc, sync::LazyLock};
use zeroize::Zeroizing;

pub(crate) fn encode_basic_auth(user: &str, pass: &str) -> String {
  let mut raw = Zeroizing::new(Vec::with_capacity(user.len() + 1 + pass.len()));
  raw.extend_from_slice(user.as_bytes());
  raw.push(b':');
  raw.extend_from_slice(pass.as_bytes());
  let mut out = String::with_capacity(6 + raw.len().div_ceil(3) * 4);
  out.push_str("Basic ");
  BASE64_STANDARD.encode_string(&*raw, &mut out);
  out
}
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";
#[cfg(not(all(not(target_arch = "wasm32"), feature = "compression")))]
const AUTO_ACCEPT_ENCODING: &str = "identity";
#[inline]
pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
  let bytes = v.as_bytes();
  let Some(first_bad) = bytes.iter().position(|&b| cordis_integrity::HTTP_FIELD_VAL_LUT[b as usize] == 0) else { return Cow::Borrowed(v) };
  let (mut out, mut seg) = (String::with_capacity(bytes.len() - 1), first_bad + 1);
  out.push_str(&v[..first_bad]);
  for i in (first_bad + 1)..bytes.len() {
    if cordis_integrity::HTTP_FIELD_VAL_LUT[bytes[i] as usize] == 0 {
      out.push_str(&v[seg..i]);
      seg = i + 1;
    }
  }
  (out.push_str(&v[seg..]), Cow::Owned(out)).1
}
fn into_lower(mut s: String) -> String {
  s.make_ascii_lowercase();
  s
}
fn join_header_vals<'a>(mut it: impl Iterator<Item = &'a str>) -> Option<Cow<'a, str>> {
  let first = it.next()?;
  let Some(second) = it.next() else { return Some(Cow::Borrowed(first)) };
  let mut joined = String::with_capacity(first.len() + 2 + second.len());
  (joined.push_str(first), std::iter::once(second).chain(it).for_each(|v| (joined.push_str(", "), joined.push_str(v)).1), Some(Cow::Owned(joined))).2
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
pub(crate) fn ascii_lower_stack<'a>(s: &str, buf: &'a mut [u8; 32]) -> Option<&'a [u8]> {
  let b = s.as_bytes();
  if b.is_empty() || b.len() > 32 {
    return None;
  }
  buf.iter_mut().zip(b).for_each(|(d, &c)| *d = c.to_ascii_lowercase());
  Some(&buf[..b.len()])
}
#[inline]
pub(crate) fn is_event_stream_content_type(headers: &HttpHeaders) -> bool {
  headers.get("content-type").and_then(|v| v.split(';').next()).is_some_and(|mime| mime.trim_ascii().eq_ignore_ascii_case("text/event-stream"))
}
fn is_sensitive_header_name(name: &str) -> bool {
  let mut buf = [0u8; 32];
  let Some(low) = ascii_lower_stack(name, &mut buf) else { return false };
  matches!(
    low,
    b"authorization"
      | b"proxy-authorization"
      | b"cookie"
      | b"set-cookie"
      | b"x-api-key"
      | b"api-key"
      | b"x-auth-token"
      | b"x-access-token"
      | b"x-csrf-token"
      | b"x-xsrf-token"
      | b"x-session-token"
      | b"x-secret-key"
      | b"x-secret"
      | b"proxy-authenticate"
      | b"www-authenticate"
      | b"x-amz-security-token"
      | b"x-goog-api-key"
  )
}
#[derive(Clone, PartialEq, Eq)]
pub struct HttpHeaders {
  map: Arc<HeaderMapInner>,
}
impl fmt::Debug for HttpHeaders {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut map = f.debug_map();
    for (k, v) in self.iter() {
      let display_v = if is_sensitive_header_name(k) { "[REDACTED]" } else { v };
      map.entry(&k, &display_v);
    }
    map.finish()
  }
}
impl Default for HttpHeaders {
  fn default() -> Self {
    Self { map: Arc::clone(&EMPTY_HEADERS) }
  }
}
#[derive(Serialize, Deserialize)]
struct HeadersWire<T> {
  #[serde(default)]
  entries: T,
}
impl Serialize for HttpHeaders {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut entries: HashMap<&str, Vec<&str>> = HashMap::with_capacity(self.len());
    self.iter().for_each(|(k, v)| entries.entry(k).or_default().push(v));
    HeadersWire { entries }.serialize(s)
  }
}
impl<'de> Deserialize<'de> for HttpHeaders {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let mut out = Self::new();
    HeadersWire::<HashMap<String, Vec<String>>>::deserialize(d)?.entries.into_iter().for_each(|(k, vs)| vs.into_iter().for_each(|v| out.append(&k, v)));
    Ok(out)
  }
}
macro_rules! hdr_pairs {
  (mode: [$($sf:ident, $af:ident => $mf:ident ($($arg:ident: $ty:ty),*)),*]) => {
    $(pub fn $sf(&mut self, $($arg: $ty),*) { self.$mf($($arg),*, false) }
      pub fn $af(&mut self, $($arg: $ty),*) { self.$mf($($arg),*, true) })*
  };
}
impl HttpHeaders {
  default_new!();
  hdr_pairs!(mode: [set_sanitized, append_sanitized => mutate_sanitized(k: &str, v: &str), set, append => set_owned(k: impl AsRef<str>, v: impl Into<String>)]);
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  pub fn len(&self) -> usize {
    self.map.len()
  }
  pub fn get_all(&self, k: &str) -> Vec<&str> {
    self.get_all_iter(k).collect()
  }
  pub fn get_joined(&self, k: &str) -> Option<Cow<'_, str>> {
    join_header_vals(self.get_all_iter(k))
  }
  pub fn with(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    (self.set(k, v), self).1
  }
  fn mutate_sanitized(&mut self, k: &str, v: &str, append: bool) {
    is_valid_http_token(k).then(|| {
      let clean = sanitize_header_value(v);
      if append { self.append_str(k, clean.as_ref()) } else { self.set_str(k, clean.as_ref()) }
    });
  }
  pub(crate) fn apply_auto_accept_encoding(&mut self, enabled: bool) -> bool {
    let apply = enabled && !self.contains("accept-encoding") && !self.contains("range");
    if apply {
      #[cfg(not(target_arch = "wasm32"))]
      self.set_ntex_header(ACCEPT_ENCODING, HeaderValue::from_static(AUTO_ACCEPT_ENCODING));
      #[cfg(target_arch = "wasm32")]
      self.set_str("accept-encoding", AUTO_ACCEPT_ENCODING);
    }
    apply
  }
  fn set_if_absent(&mut self, k: &str, v: &str) {
    (!self.contains(k)).then(|| self.set_str(k, v));
  }
  pub fn extend_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    bail_if!(self.is_empty(), self.map = Arc::clone(&other.map));
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.len());
    #[cfg(not(target_arch = "wasm32"))]
    for (k, v) in other.map.iter() {
      map.append(k.clone(), v.clone());
    }
    #[cfg(target_arch = "wasm32")]
    for (k, vs) in other.map.iter() {
      map.entry(k.clone()).or_default().extend(vs.iter().cloned());
    }
  }
  pub fn override_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    bail_if!(self.is_empty(), self.map = Arc::clone(&other.map));
    let map = Arc::make_mut(&mut self.map);
    map.reserve(other.len());
    #[cfg(not(target_arch = "wasm32"))]
    let _ = other.map.iter().fold(
      None,
      |prev: Option<&HeaderName>, (k, v)| {
        if k == SET_COOKIE || prev == Some(k) { (map.append(k.clone(), v.clone()), prev).1 } else { (map.insert(k.clone(), v.clone()), Some(k)).1 }
      },
    );
    #[cfg(target_arch = "wasm32")]
    other.map.iter().for_each(|(k, vs)| if k == "set-cookie" { map.entry(k.clone()).or_default().extend(vs.iter().cloned()) } else { drop(map.insert(k.clone(), vs.clone())) });
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl HttpHeaders {
  hdr_pairs!(mode: [set_str, append_str => set_str_mode(k: &str, v: &str), set_ntex_header, append_ntex_header => put_ntex(name: HeaderName, value: HeaderValue)]);
  pub fn contains(&self, k: &str) -> bool {
    self.map.contains_key(k)
  }
  pub fn get(&self, k: &str) -> Option<&str> {
    self.map.get(k).and_then(|v| v.to_str().ok())
  }
  pub fn get_bytes(&self, k: &str) -> Option<&[u8]> {
    self.map.get(k).map(HeaderValue::as_bytes)
  }
  pub fn append_bytes(&mut self, k: &str, v: &[u8]) {
    if let (Ok(n), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_bytes(v)) {
      self.put_ntex(n, hv, true);
    }
  }
  pub fn remove_discard(&mut self, k: &str) {
    if self.map.contains_key(k) {
      Arc::make_mut(&mut self.map).remove(k);
    }
  }
  pub fn contains_ntex(&self, k: &HeaderName) -> bool {
    self.map.contains_key(k)
  }
  pub fn get_ntex_first(&self, k: &HeaderName) -> Option<&str> {
    self.map.get(k).and_then(|v| v.to_str().ok())
  }
  pub fn remove_ntex(&mut self, k: &HeaderName) {
    if self.map.contains_key(k) {
      Arc::make_mut(&mut self.map).remove(k);
    }
  }
  pub fn get_ntex_joined(&self, name: &HeaderName) -> Option<Cow<'_, str>> {
    join_header_vals(self.map.get_all(name).filter_map(|v| v.to_str().ok()))
  }
  pub fn get_all_iter(&self, k: &str) -> impl Iterator<Item = &str> {
    self.map.get_all(k).filter_map(|v| v.to_str().ok())
  }
  pub fn get_all_bytes_iter(&self, k: &str) -> impl Iterator<Item = &[u8]> {
    self.map.get_all(k).map(HeaderValue::as_bytes)
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.map.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
  }
  pub(crate) fn as_ntex(&self) -> &ntex::http::HeaderMap {
    &self.map
  }
  fn put_ntex(&mut self, name: HeaderName, value: HeaderValue, append: bool) {
    let map = Arc::make_mut(&mut self.map);
    if append { map.append(name, value) } else { map.insert(name, value) }
  }
  fn set_str_mode(&mut self, k: &str, v: &str, append: bool) {
    if let (Ok(n), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_bytes(v.as_bytes())) {
      self.put_ntex(n, hv, append);
    }
  }
  fn set_owned(&mut self, k: impl AsRef<str>, v: impl Into<String>, append: bool) {
    if let (Ok(n), Ok(hv)) = (HeaderName::from_bytes(k.as_ref().as_bytes()), HeaderValue::from_shared(v.into())) {
      self.put_ntex(n, hv, append);
    }
  }
  pub fn from_ntex(map: &ntex::http::HeaderMap) -> Self {
    Self::from_ntex_owned(if map.is_empty() { ntex::http::HeaderMap::new() } else { map.clone() })
  }
  pub fn from_ntex_owned(map: ntex::http::HeaderMap) -> Self {
    if map.is_empty() { Self::new() } else { Self { map: Arc::new(map) } }
  }
  pub fn into_ntex(self) -> ntex::http::HeaderMap {
    Arc::unwrap_or_clone(self.map)
  }
  pub fn set_ntex_if_absent(&mut self, name: &HeaderName, value: &HeaderValue) {
    (!self.contains_ntex(name)).then(|| Arc::make_mut(&mut self.map).insert(name.clone(), value.clone()));
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    self.map.contains_key(k).then(|| (self.get_all_iter(k).map(str::to_owned).collect::<Vec<_>>(), Arc::make_mut(&mut self.map).remove(k)).0)
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    let drop_keys: Vec<_> = self.map.keys().filter(|k| !keep(k.as_str())).cloned().collect();
    (!drop_keys.is_empty()).then(|| drop_keys.into_iter().for_each(|k| Arc::make_mut(&mut self.map).remove(k)));
  }
  fn append_all_to_ntex(&self, out: &mut ntex::http::HeaderMap) {
    out.reserve(self.len());
    for (k, v) in self.map.iter() {
      out.append(k.clone(), v.clone());
    }
  }
  pub fn write_to_ntex(&self, out: &mut ntex::http::HeaderMap) {
    bail_if!(self.is_empty());
    bail_if!(out.is_empty(), *out = (*self.map).clone());
    self.append_all_to_ntex(out);
  }
  pub fn write_owned_to_ntex(self, out: &mut ntex::http::HeaderMap) {
    bail_if!(self.is_empty());
    if out.is_empty() {
      *out = Arc::unwrap_or_clone(self.map);
      return;
    }
    self.append_all_to_ntex(out);
  }
  pub fn set_ntex_if_absent_batch(&mut self, extra: Option<(&HeaderName, &HeaderValue)>, pairs: &[(HeaderName, HeaderValue)]) {
    let missing = usize::from(extra.is_some_and(|(k, _)| !self.contains_ntex(k))) + pairs.iter().filter(|(k, _)| !self.contains_ntex(k)).count();
    bail_if!(missing == 0);
    let map = Arc::make_mut(&mut self.map);
    map.reserve(missing);
    extra.into_iter().chain(pairs.iter().map(|(k, v)| (k, v))).for_each(|(k, v)| _ = (!map.contains_key(k)).then(|| map.insert(k.clone(), v.clone())));
  }
}
#[cfg(target_arch = "wasm32")]
impl HttpHeaders {
  hdr_pairs!(mode: [set_str, append_str => set_str_mode(k: &str, v: &str)]);
  pub fn contains(&self, k: &str) -> bool {
    self.map.contains_key(lower_key(k).as_ref())
  }
  pub fn get(&self, k: &str) -> Option<&str> {
    self.map.get(lower_key(k).as_ref()).and_then(|v| v.first()).map(String::as_str)
  }
  pub fn get_bytes(&self, k: &str) -> Option<&[u8]> {
    self.get(k).map(str::as_bytes)
  }
  pub fn append_bytes(&mut self, k: &str, v: &[u8]) {
    if let Ok(s) = std::str::from_utf8(v) {
      self.append_str(k, s);
    }
  }
  pub fn get_all_iter(&self, k: &str) -> impl Iterator<Item = &str> {
    self.map.get(lower_key(k).as_ref()).map(|v| v.iter().map(String::as_str)).into_iter().flatten()
  }
  pub fn get_all_bytes_iter(&self, k: &str) -> impl Iterator<Item = &[u8]> {
    self.get_all_iter(k).map(str::as_bytes)
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.map.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
  }
  fn set_str_mode(&mut self, k: &str, v: &str, append: bool) {
    self.set_owned(k, v.to_owned(), append)
  }
  pub fn remove_discard(&mut self, k: &str) {
    drop(self.remove(k));
  }
  pub fn remove(&mut self, k: &str) -> Option<Vec<String>> {
    let lk = lower_key(k);
    self.map.contains_key(lk.as_ref()).then(|| Arc::make_mut(&mut self.map).remove(lk.as_ref())).flatten()
  }
  fn set_owned(&mut self, k: impl AsRef<str>, v: impl Into<String>, append: bool) {
    let (k, v) = (k.as_ref(), v.into());
    if is_valid_http_token(k) && is_valid_http_field_value(&v) {
      let (key, map) = (k.to_ascii_lowercase(), Arc::make_mut(&mut self.map));
      if append { map.entry(key).or_default().push(v) } else { drop(map.insert(key, vec![v])) }
    }
  }
  pub fn retain_keys(&mut self, mut keep: impl FnMut(&str) -> bool) {
    (!self.map.keys().all(|k| keep(k.as_str()))).then(|| Arc::make_mut(&mut self.map).retain(|k, _| keep(k.as_str())));
  }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPatchOp {
  Set(String),
  Append(String),
  Omit,
}
impl fmt::Debug for HeaderPatchOp {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Set(_) => f.debug_tuple("Set").field(&"[REDACTED]").finish(),
      Self::Append(_) => f.debug_tuple("Append").field(&"[REDACTED]").finish(),
      Self::Omit => f.write_str("Omit"),
    }
  }
}
pub(crate) const INVALID_BASIC_AUTH_SENTINEL: &str = "\0basic-auth-username-colon";
#[inline]
fn check_patch_op(k: &str, op: &HeaderPatchOp) -> (Option<&'static str>, bool) {
  let touches = k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range");
  bail_if!(!is_valid_http_token(k), (Some("invalid HTTP header name"), touches));
  bail_if!(matches!(op, HeaderPatchOp::Set(v) if v == INVALID_BASIC_AUTH_SENTINEL), (Some("basic auth username must not contain ':'"), touches));
  bail_if!(matches!(op, HeaderPatchOp::Set(v) | HeaderPatchOp::Append(v) if !is_valid_http_field_value(v)), (Some("invalid HTTP header value"), touches));
  (None, touches)
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
enum CompiledPatchOp {
  Set(HeaderName, HeaderValue),
  Append(HeaderName, HeaderValue),
  Omit(HeaderName),
}
#[cfg(not(target_arch = "wasm32"))]
struct CompiledPatch {
  ops: Vec<CompiledPatchOp>,
  validation_err: Option<(String, &'static str)>,
  touches_ae_or_range: bool,
  write_count: usize,
  prebaked: Option<Arc<HeaderMapInner>>,
  omitted_keys: Vec<HeaderName>,
}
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
    #[cfg(not(target_arch = "wasm32"))]
    return Self { ops, compiled: OnceLock::new() };
    #[cfg(target_arch = "wasm32")]
    Self { ops }
  }
}
#[derive(Clone, Default)]
pub struct HeaderPatch {
  inner: Option<Arc<HeaderPatchInner>>,
}
impl fmt::Debug for HeaderPatch {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    struct DebugOp<'a>(&'a HeaderPatchOp, bool);
    impl fmt::Debug for DebugOp<'_> {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.0, self.1) {
          (HeaderPatchOp::Set(_), true) => f.debug_tuple("Set").field(&"[REDACTED]").finish(),
          (HeaderPatchOp::Append(_), true) => f.debug_tuple("Append").field(&"[REDACTED]").finish(),
          (HeaderPatchOp::Set(v), false) => f.debug_tuple("Set").field(v).finish(),
          (HeaderPatchOp::Append(v), false) => f.debug_tuple("Append").field(v).finish(),
          (HeaderPatchOp::Omit, _) => f.write_str("Omit"),
        }
      }
    }
    let mut list = f.debug_list();
    for (k, op) in self.entries() {
      list.entry(&(k.as_str(), DebugOp(op, is_sensitive_header_name(k))));
    }
    list.finish()
  }
}
impl PartialEq for HeaderPatch {
  fn eq(&self, other: &Self) -> bool {
    matches!((&self.inner, &other.inner), (None, None)) || matches!((&self.inner, &other.inner), (Some(a), Some(b)) if Arc::ptr_eq(a, b)) || self.entries() == other.entries()
  }
}
impl Eq for HeaderPatch {}
#[derive(Serialize, Deserialize)]
struct PatchWire<T> {
  ops: T,
}
impl Serialize for HeaderPatch {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    PatchWire { ops: self.entries() }.serialize(s)
  }
}
impl<'de> Deserialize<'de> for HeaderPatch {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    Ok(Self::from_ops(PatchWire::<Vec<(String, HeaderPatchOp)>>::deserialize(d)?.ops.into_iter().map(|(k, op)| (into_lower(k), op)).collect()))
  }
}
macro_rules! patch_builders {
  ($($pf:ident, $bf:ident => $op:ident),*) => {
    $(pub fn $pf(&mut self, k: impl Into<String>, v: impl Into<String>) { self.ops_mut(1).push((into_lower(k.into()), HeaderPatchOp::$op(v.into()))); }
      pub fn $bf(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.$pf(k, v); self })*
  };
}
impl HeaderPatch {
  default_new!();
  patch_builders!(push_set, set => Set, push_append, append => Append);
  pub fn push_omit(&mut self, k: impl Into<String>) {
    self.ops_mut(1).push((into_lower(k.into()), HeaderPatchOp::Omit));
  }
  pub fn omit(mut self, k: impl Into<String>) -> Self {
    (self.push_omit(k), self).1
  }
  pub fn is_empty(&self) -> bool {
    self.inner.is_none()
  }
  pub fn entries(&self) -> &[(String, HeaderPatchOp)] {
    self.inner.as_deref().map_or(&[], |i| i.ops.as_slice())
  }
  pub(crate) fn from_ops(ops: Vec<(String, HeaderPatchOp)>) -> Self {
    Self { inner: (!ops.is_empty()).then(|| Arc::new(HeaderPatchInner::new(ops))) }
  }
  fn validate_ops(ops: &[(String, HeaderPatchOp)]) -> Result<bool, (String, &'static str)> {
    ops.iter().try_fold(false, |touches, (name, op)| {
      let (err, t) = check_patch_op(name, op);
      err.map_or(Ok(touches | t), |msg| Err((name.clone(), msg)))
    })
  }
  pub fn extend_from(&mut self, other: &Self) {
    bail_if!(other.is_empty());
    bail_if!(self.is_empty(), self.inner = other.inner.clone());
    let extra = other.entries();
    self.ops_mut(extra.len()).extend_from_slice(extra);
  }
  fn ops_mut(&mut self, extra_len: usize) -> &mut Vec<(String, HeaderPatchOp)> {
    let inner = Arc::make_mut(self.inner.get_or_insert_with(|| Arc::new(HeaderPatchInner::new(Vec::with_capacity(extra_len.max(4))))));
    #[cfg(not(target_arch = "wasm32"))]
    inner.compiled.get().is_some().then(|| inner.compiled = OnceLock::new());
    &mut inner.ops
  }
  #[inline]
  pub(crate) fn validate_for_overlay(&self) -> Result<bool, (String, &'static str)> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let Some(i) = self.inner.as_deref() else { return Ok(false) };
      i.compiled.get().map_or_else(|| Self::validate_ops(&i.ops), |c| c.validation_err.as_ref().map_or(Ok(c.touches_ae_or_range), |(k, m)| Err((k.clone(), *m))))
    }
    #[cfg(target_arch = "wasm32")]
    Self::validate_ops(self.entries())
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn parse_patch_op(k: &str, op: &HeaderPatchOp) -> Option<CompiledPatchOp> {
    let n = HeaderName::from_bytes(k.as_bytes()).ok()?;
    match op {
      HeaderPatchOp::Omit => Some(CompiledPatchOp::Omit(n)),
      HeaderPatchOp::Set(v) => HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Set(n, hv)),
      HeaderPatchOp::Append(v) => HeaderValue::from_bytes(v.as_bytes()).ok().map(|hv| CompiledPatchOp::Append(n, hv)),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn apply_compiled_op(map: &mut HeaderMapInner, op: CompiledPatchOp) {
    match op {
      CompiledPatchOp::Set(n, hv) => map.insert(n, hv),
      CompiledPatchOp::Append(n, hv) => map.append(n, hv),
      CompiledPatchOp::Omit(n) => map.remove(n),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn apply_compiled(compiled: &CompiledPatch, target: &mut HttpHeaders) {
    bail_if!(compiled.ops.is_empty());
    if let Some(pre) = &compiled.prebaked {
      bail_if!(target.map.is_empty(), target.map = Arc::clone(pre));
      if target.map.len() < pre.len() {
        let mut out = (**pre).clone();
        out.reserve(target.map.len());
        target.map.iter().for_each(|(k, v)| _ = (!pre.contains_key(k) && !compiled.omitted_keys.contains(k)).then(|| out.append(k.clone(), v.clone())));
        return target.map = Arc::new(out);
      }
    }
    bail_if!(compiled.write_count == 0 && !compiled.ops.iter().any(|op| matches!(op, CompiledPatchOp::Omit(n) if target.map.contains_key(n))));
    let map = Arc::make_mut(&mut target.map);
    (compiled.write_count > 1).then(|| map.reserve(compiled.write_count));
    compiled.ops.iter().for_each(|op| Self::apply_compiled_op(map, op.clone()));
  }
  fn apply_to_unique(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(inner) = &self.inner {
      if let Some(compiled) = inner.compiled.get() {
        return Self::apply_compiled(compiled, target);
      }
      let mut reserved = false;
      for (k, op) in &inner.ops {
        if check_patch_op(k, op).0.is_some() {
          continue;
        }
        let Some(cop) = Self::parse_patch_op(k, op) else { continue };
        if let CompiledPatchOp::Omit(ref n) = cop
          && !target.map.contains_key(n)
        {
          continue;
        }
        let map = Arc::make_mut(&mut target.map);
        if !reserved && !matches!(cop, CompiledPatchOp::Omit(_)) {
          map.reserve(inner.ops.len());
          reserved = true;
        }
        Self::apply_compiled_op(map, cop);
      }
    }
    #[cfg(target_arch = "wasm32")]
    self.apply_to(target);
  }
  pub fn apply_to(&self, target: &mut HttpHeaders) {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(inner) = &self.inner {
      let compiled = inner.compiled.get_or_init(|| {
        let (mut ops, mut validation_err, mut touches_ae_or_range, mut write_count, mut has_append) = (Vec::with_capacity(inner.ops.len()), None, false, 0usize, false);
        for (k, op) in &inner.ops {
          let (err, touches) = check_patch_op(k, op);
          touches_ae_or_range |= touches;
          if let Some(msg) = err {
            validation_err.get_or_insert_with(|| (k.clone(), msg));
            continue;
          }
          let Some(cop) = Self::parse_patch_op(k, op) else { continue };
          match &cop {
            CompiledPatchOp::Set(_, _) => write_count += 1,
            CompiledPatchOp::Append(_, _) => (write_count, has_append) = (write_count + 1, true),
            CompiledPatchOp::Omit(_) => {}
          }
          ops.push(cop);
        }
        let (prebaked, omitted_keys) = if !has_append && write_count >= 2 {
          let (mut pre, mut omitted) = (HeaderMapInner::with_capacity(write_count), Vec::new());
          ops.iter().for_each(|op| match op {
            CompiledPatchOp::Set(n, hv) => (pre.insert(n.clone(), hv.clone()), omitted.retain(|o| o != n)).1,
            CompiledPatchOp::Omit(n) => (pre.remove(n), (!omitted.contains(n)).then(|| omitted.push(n.clone()))).0,
            CompiledPatchOp::Append(_, _) => {}
          });
          (Some(Arc::new(pre)), omitted)
        } else {
          (None, Vec::new())
        };
        CompiledPatch { ops, validation_err, touches_ae_or_range, write_count, prebaked, omitted_keys }
      });
      Self::apply_compiled(compiled, target);
    }
    #[cfg(target_arch = "wasm32")]
    self.entries().iter().for_each(|(k, op)| match op {
      HeaderPatchOp::Set(v) => target.set_str(k, v),
      HeaderPatchOp::Append(v) => target.append_str(k, v),
      HeaderPatchOp::Omit => target.remove_discard(k),
    });
  }
}

const CROSS_ORIGIN_STRIP_HEADERS: [&str; 6] = ["authorization", "proxy-authorization", "cookie", "host", "upgrade", "connection"];
const BODY_STRIP_HEADERS: [&str; 3] = ["content-length", "content-type", "transfer-encoding"];
impl HttpHeaders {
  fn strip_cross_origin_headers(&mut self) {
    CROSS_ORIGIN_STRIP_HEADERS.into_iter().for_each(|k| self.remove_discard(k));
  }
  fn strip_body_headers(&mut self) {
    BODY_STRIP_HEADERS.into_iter().for_each(|k| self.remove_discard(k));
  }
  fn apply_default_body_headers(&mut self, default_ct: Option<&str>, content_len: Option<u64>) {
    if let Some(ct) = default_ct {
      self.set_if_absent("content-type", ct);
    }
    if let Some(len) = content_len
      && !self.contains("transfer-encoding")
    {
      self.set_if_absent("content-length", &len.to_string());
    }
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum HeaderStripKind {
  CrossOrigin = 1 << 0,
  Body = 1 << 1,
  #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
  ContentLength = 1 << 2,
}

#[derive(Clone)]
pub(crate) struct HeaderReplay {
  base: HttpHeaders,
  overlay: HeaderPatch,
  auto_ae: Option<bool>,
  default_ct: Option<String>,
  content_len: Option<u64>,
  removed_mask: u8,
}

impl From<HttpHeaders> for HeaderReplay {
  fn from(base: HttpHeaders) -> Self {
    Self { base, overlay: HeaderPatch::default(), auto_ae: None, default_ct: None, content_len: None, removed_mask: 0 }
  }
}

pub(crate) struct OverlayResult {
  pub(crate) headers: HttpHeaders,
  pub(crate) auto_dec_applied: bool,
  pub(crate) empty_overlay: bool,
  pub(crate) replay: HeaderReplay,
}

impl HeaderReplay {
  pub(crate) fn apply_overlay(
    base_raw: &HttpHeaders, base_auto_dec: &HttpHeaders, base_eff_ae: bool, base_auto_dec_applied: bool, eff_auto_dec: bool, overlay: HeaderPatch, touches_ae_or_range: bool,
  ) -> OverlayResult {
    if eff_auto_dec == base_eff_ae && (overlay.is_empty() || !touches_ae_or_range) {
      let mut headers = base_auto_dec.clone();
      let empty_overlay = overlay.is_empty();
      if !empty_overlay {
        overlay.apply_to_unique(&mut headers);
      }
      let replay = Self { overlay, ..Self::from(base_auto_dec.clone()) };
      OverlayResult { headers, auto_dec_applied: base_auto_dec_applied, empty_overlay, replay }
    } else {
      let mut headers = base_raw.clone();
      overlay.apply_to_unique(&mut headers);
      let auto_dec_applied = headers.apply_auto_accept_encoding(eff_auto_dec);
      let replay = Self { overlay, auto_ae: Some(eff_auto_dec), ..Self::from(base_raw.clone()) };
      OverlayResult { headers, auto_dec_applied, empty_overlay: false, replay }
    }
  }

  pub(crate) fn apply_body_defaults(replay: Option<&mut Self>, headers: &mut HttpHeaders, default_ct: Option<&str>, apply_ct: Option<&str>, content_len: Option<u64>) {
    if let Some(r) = replay {
      r.default_ct = default_ct.map(str::to_owned);
      r.content_len = content_len;
    }
    headers.apply_default_body_headers(apply_ct, content_len);
  }

  pub(crate) fn strip(replay: Option<&mut Self>, headers: &mut HttpHeaders, kind: HeaderStripKind) {
    match kind {
      HeaderStripKind::CrossOrigin => headers.strip_cross_origin_headers(),
      HeaderStripKind::Body => headers.strip_body_headers(),
      HeaderStripKind::ContentLength => headers.remove_discard("content-length"),
    }
    if let Some(r) = replay {
      r.removed_mask |= kind as u8;
    }
  }

  pub(crate) fn rebuild(&self) -> HttpHeaders {
    let mut h = self.base.clone();
    if !self.overlay.is_empty() {
      self.overlay.apply_to_unique(&mut h);
    }
    if let Some(eff) = self.auto_ae {
      h.apply_auto_accept_encoding(eff);
    }
    h.apply_default_body_headers(self.default_ct.as_deref(), self.content_len);
    if (self.removed_mask & (HeaderStripKind::CrossOrigin as u8)) != 0 {
      h.strip_cross_origin_headers();
    }
    if (self.removed_mask & (HeaderStripKind::Body as u8)) != 0 {
      h.strip_body_headers();
    } else if (self.removed_mask & (HeaderStripKind::ContentLength as u8)) != 0 {
      h.remove_discard("content-length");
    }
    h
  }
}
