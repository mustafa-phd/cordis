use crate::{
  error::SsrError,
  http::{is_valid_http_field_value, is_valid_http_token},
};
#[cfg(not(target_arch = "wasm32"))]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
  collections::HashMap,
  fmt,
  future::Future,
  prelude::v1::*,
  sync::{Arc, Mutex, MutexGuard},
  time::Duration,
};

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SUSPENSE_BOUNDARIES: usize = 256;
pub const DEFAULT_MAX_RESPONSE_HEADERS: usize = 64;
pub const DEFAULT_MAX_HEADER_NAME_BYTES: usize = 256;
pub const DEFAULT_MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
pub const DEFAULT_MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) struct TimeoutFuture<F> {
  fut: F,
  #[cfg(not(target_arch = "wasm32"))]
  dur: Option<Duration>,
  #[cfg(not(target_arch = "wasm32"))]
  expired_zero: bool,
  #[cfg(not(target_arch = "wasm32"))]
  sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
  #[cfg(not(target_arch = "wasm32"))]
  label: &'static str,
  #[cfg(not(target_arch = "wasm32"))]
  id: u64,
}

impl<F: Unpin> Unpin for TimeoutFuture<F> {}

impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> TimeoutFuture<F> {
  pub(crate) fn new(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let has_rt = (boundary.is_some() || rem.is_some()) && tokio::runtime::Handle::try_current().is_ok();
    #[cfg(target_arch = "wasm32")]
    let has_rt = false;
    Self::new_checked(fut, boundary, rem, label, id, has_rt)
  }

  #[inline]
  pub(crate) fn new_checked(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, has_rt: bool) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let dur = if has_rt { boundary.into_iter().chain(rem).min() } else { None };
      let expired_zero = dur == Some(Duration::ZERO) && rem == Some(Duration::ZERO);
      Self { fut, dur, expired_zero, sleep: None, label, id }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = (boundary, rem, label, id, has_rt);
      Self { fut }
    }
  }
}

impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> Future for TimeoutFuture<F> {
  type Output = Result<T, SsrError>;
  fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
    #[cfg(not(target_arch = "wasm32"))]
    if self.expired_zero {
      let dur = self.dur.unwrap_or(Duration::ZERO);
      return std::task::Poll::Ready(Err(SsrError::Timeout(format!("{} {} timeout ({}ms)", self.label, self.id, dur.as_millis()))));
    }
    if let std::task::Poll::Ready(v) = std::pin::Pin::new(&mut self.fut).poll(cx) {
      return std::task::Poll::Ready(v);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(dur) = self.dur {
      let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(dur)));
      if sleep.as_mut().poll(cx).is_ready() {
        return std::task::Poll::Ready(Err(SsrError::Timeout(format!("{} {} timeout ({}ms)", self.label, self.id, dur.as_millis()))));
      }
    }
    std::task::Poll::Pending
  }
}

pub(crate) async fn await_timeout<T, F: Future<Output = Result<T, SsrError>>>(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64) -> Result<T, SsrError> {
  let fut = std::pin::pin!(fut);
  TimeoutFuture::new(fut, boundary, rem, label, id).await
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
  #[default]
  Fallback,
  Strict,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamingMode {
  #[default]
  OutOfOrder,
  InOrder,
}

type HeaderEntry = (u64, bool, String, String);

const HEADER_SMALL_CAP: usize = 16;

#[derive(Clone)]
enum HeaderStore {
  Small(Vec<(String, usize, Vec<HeaderEntry>)>),
  Large(HashMap<String, (usize, Vec<HeaderEntry>)>),
}

impl Default for HeaderStore {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl HeaderStore {
  fn get(&self, k: &str) -> Option<(usize, usize)> {
    match self {
      Self::Small(v) => v.iter().find(|(ek, _, _)| ek.as_str() == k).map(|(_, b, entries)| (*b, entries.len())),
      Self::Large(m) => m.get(k).map(|(b, entries)| (*b, entries.len())),
    }
  }
  fn upsert(&mut self, low_key: &str, entry_bytes: usize, seq: u64, name: String, value: String, replace: bool) {
    let entry = (seq, replace, name, value);
    match self {
      Self::Small(v) => {
        if let Some((_, bts, entries)) = v.iter_mut().find(|(ek, _, _)| ek.as_str() == low_key) {
          if replace {
            entries.clear();
            *bts = entry_bytes;
          } else {
            *bts = bts.saturating_add(entry_bytes);
          }
          entries.push(entry);
          return;
        }
        if v.len() < HEADER_SMALL_CAP {
          v.push((low_key.to_owned(), entry_bytes, vec![entry]));
          return;
        }
        let mut m = HashMap::with_capacity(v.len() * 2);
        for (ek, bts, entries) in v.drain(..) {
          m.insert(ek, (bts, entries));
        }
        m.insert(low_key.to_owned(), (entry_bytes, vec![entry]));
        *self = Self::Large(m);
      }
      Self::Large(m) => {
        if let Some((bts, entries)) = m.get_mut(low_key) {
          if replace {
            entries.clear();
            *bts = entry_bytes;
          } else {
            *bts = bts.saturating_add(entry_bytes);
          }
          entries.push(entry);
        } else {
          m.insert(low_key.to_owned(), (entry_bytes, vec![entry]));
        }
      }
    }
  }
  fn extend_entries<'a>(&'a self, dst: &mut Vec<&'a HeaderEntry>) {
    match self {
      Self::Small(v) => {
        for (_, _, entries) in v {
          dst.extend(entries.iter());
        }
      }
      Self::Large(m) => {
        for (_, entries) in m.values() {
          dst.extend(entries.iter());
        }
      }
    }
  }
}

#[derive(Clone)]
struct ResponseMetaState {
  status: Option<u16>,
  headers: HeaderStore,
  next_seq: u64,
  count: usize,
  bytes: usize,
  sealed: bool,
  max_headers: usize,
  max_header_bytes: usize,
}

impl Default for ResponseMetaState {
  fn default() -> Self {
    Self {
      status: None,
      headers: HeaderStore::default(),
      next_seq: 0,
      count: 0,
      bytes: 0,
      sealed: false,
      max_headers: DEFAULT_MAX_RESPONSE_HEADERS,
      max_header_bytes: DEFAULT_MAX_RESPONSE_HEADER_BYTES,
    }
  }
}

impl ResponseMetaState {
  fn sorted_entries(&self) -> Vec<&HeaderEntry> {
    let mut flat = Vec::with_capacity(self.count);
    self.headers.extend_entries(&mut flat);
    flat.sort_unstable_by_key(|e| e.0);
    flat
  }
}

impl PartialEq for ResponseMetaState {
  fn eq(&self, other: &Self) -> bool {
    self.status == other.status
      && self.sealed == other.sealed
      && self.max_headers == other.max_headers
      && self.max_header_bytes == other.max_header_bytes
      && self.count == other.count
      && self.bytes == other.bytes
      && self.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())).eq(other.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())))
  }
}

impl Eq for ResponseMetaState {}

#[derive(Clone, Default)]
pub struct ResponseMeta(Arc<Mutex<ResponseMetaState>>);

impl fmt::Debug for ResponseMeta {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let g = lock(&self.0);
    f.debug_struct("ResponseMeta").field("status", &g.status).field("headers", &g.count).field("sealed", &g.sealed).finish()
  }
}

impl PartialEq for ResponseMeta {
  fn eq(&self, other: &Self) -> bool {
    if Arc::ptr_eq(&self.0, &other.0) {
      return true;
    }
    let (first, second) = if (Arc::as_ptr(&self.0) as usize) < (Arc::as_ptr(&other.0) as usize) { (&self.0, &other.0) } else { (&other.0, &self.0) };
    *lock(first) == *lock(second)
  }
}

impl Eq for ResponseMeta {}

impl ResponseMeta {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_limits(max_headers: usize, max_header_bytes: usize) -> Self {
    Self(Arc::new(Mutex::new(ResponseMetaState { max_headers, max_header_bytes, ..ResponseMetaState::default() })))
  }
  fn try_mutate(&self, f: impl FnOnce(&mut ResponseMetaState) -> bool) -> bool {
    let mut g = lock(&self.0);
    !g.sealed && f(&mut g)
  }
  pub fn set_status(&self, status: u16) -> bool {
    (100..=599).contains(&status)
      && self.try_mutate(|g| {
        g.status = Some(status);
        true
      })
  }
  fn try_set_header_locked(g: &mut ResponseMetaState, name: String, value: String, replace: bool) -> bool {
    if name.len() > DEFAULT_MAX_HEADER_NAME_BYTES {
      return false;
    }
    let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
    for (dst, &b) in low_buf.iter_mut().zip(name.as_bytes()) {
      *dst = b.to_ascii_lowercase();
    }
    let Ok(low_key) = std::str::from_utf8(&low_buf[..name.len()]) else { return false };
    let entry_bytes = name.len().saturating_add(value.len());
    let (drop_count, drop_bytes) = if replace { g.headers.get(low_key).map_or((0, 0), |(b, len)| (len, b)) } else { (0, 0) };
    let new_count = g.count.saturating_sub(drop_count).saturating_add(1);
    let new_bytes = g.bytes.saturating_sub(drop_bytes).saturating_add(entry_bytes);
    if new_count > g.max_headers || new_bytes > g.max_header_bytes {
      return false;
    }
    let seq = g.next_seq;
    g.next_seq = g.next_seq.wrapping_add(1);
    g.headers.upsert(low_key, entry_bytes, seq, name, value, replace);
    (g.count, g.bytes) = (new_count, new_bytes);
    true
  }
  fn push_header(&self, name: String, value: String, replace: bool) -> bool {
    name.len() <= DEFAULT_MAX_HEADER_NAME_BYTES
      && value.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
      && is_valid_http_token(&name)
      && is_valid_http_field_value(&value)
      && self.try_mutate(|g| Self::try_set_header_locked(g, name, value, replace))
  }
  pub(crate) fn append_validated_link_header(&self, value: String) -> bool {
    value.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES && self.try_mutate(|g| Self::try_set_header_locked(g, "link".into(), value, false))
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
  }
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    let location = location.into();
    (300..=399).contains(&status)
      && location.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
      && is_valid_http_field_value(&location)
      && self.try_mutate(|g| {
        if !Self::try_set_header_locked(g, "location".into(), location, true) {
          return false;
        }
        g.status = Some(status);
        true
      })
  }
  pub fn seal(&self) {
    lock(&self.0).sealed = true;
  }
  pub fn is_sealed(&self) -> bool {
    lock(&self.0).sealed
  }
  pub fn status(&self) -> Option<u16> {
    lock(&self.0).status
  }
  pub fn headers(&self) -> Vec<(String, String)> {
    lock(&self.0).sorted_entries().into_iter().map(|(_, _, k, v)| (k.clone(), v.clone())).collect()
  }
  pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
    let ops: Vec<_> = {
      let g = lock(&self.0);
      if g.count == 0 {
        return;
      }
      g.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.clone(), v.clone())).collect()
    };
    for (replace, k, v) in ops {
      if replace { set(&k, &v) } else { append(&k, &v) }
    }
  }
}

/// Controls how [`RenderOptions::for_request`] populates per-request CSP nonces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoncePolicy {
  #[default]
  PerRequest,
  Disabled,
}

/// Attempts to generate a fresh 128-bit cryptographic CSP nonce encoded as URL-safe base64 without padding.
#[cfg(not(target_arch = "wasm32"))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  let mut bytes = [0u8; 16];
  getrandom::fill(&mut bytes).map_err(|e| SsrError::Deferred(format!("OS CSPRNG failed: {e}")))?;
  Ok(URL_SAFE_NO_PAD.encode(bytes))
}

#[inline]
pub(crate) fn is_valid_csp_nonce(nonce: &str) -> bool {
  let bytes = nonce.as_bytes();
  let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
  if pad > 2 || pad == bytes.len() {
    return false;
  }
  bytes[..bytes.len() - pad].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
}

pub(crate) fn require_script_nonce(nonce: Option<&str>, policy: NoncePolicy) -> Result<Option<&str>, SsrError> {
  match (nonce, policy) {
    (Some(n), _) if is_valid_csp_nonce(n) => Ok(Some(n)),
    (Some(_), _) => Err(SsrError::Deferred("invalid CSP nonce".into())),
    (None, NoncePolicy::Disabled) => Ok(None),
    (None, NoncePolicy::PerRequest) => Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())),
  }
}

pub(crate) type ErrorFallback = Arc<dyn Fn(&SsrError) -> String + Send + Sync>;

#[derive(Clone)]
pub struct RenderOptions {
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
  pub error_mode: ErrorMode,
  pub streaming_mode: StreamingMode,
  pub boundary_timeout: Option<Duration>,
  pub render_timeout: Option<Duration>,
  pub max_output_bytes: Option<usize>,
  pub max_suspense_boundaries: Option<usize>,
  pub error_fallback: Option<ErrorFallback>,
  pub response: ResponseMeta,
  pub emit_link_headers: bool,
}

impl fmt::Debug for RenderOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RenderOptions")
      .field("nonce", &self.nonce)
      .field("nonce_policy", &self.nonce_policy)
      .field("error_mode", &self.error_mode)
      .field("streaming_mode", &self.streaming_mode)
      .field("boundary_timeout", &self.boundary_timeout)
      .field("render_timeout", &self.render_timeout)
      .field("max_output_bytes", &self.max_output_bytes)
      .field("max_suspense_boundaries", &self.max_suspense_boundaries)
      .field("error_fallback", &self.error_fallback.as_ref().map(|_| "<fn>"))
      .field("response", &self.response)
      .field("emit_link_headers", &self.emit_link_headers)
      .finish()
  }
}

impl Default for RenderOptions {
  fn default() -> Self {
    Self {
      nonce: None,
      nonce_policy: NoncePolicy::PerRequest,
      error_mode: ErrorMode::Fallback,
      streaming_mode: StreamingMode::OutOfOrder,
      boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
      render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
      max_output_bytes: Some(DEFAULT_MAX_OUTPUT_BYTES),
      max_suspense_boundaries: Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES),
      error_fallback: None,
      response: ResponseMeta::new(),
      emit_link_headers: true,
    }
  }
}

macro_rules! opt_setters {
  ($($f:ident($field:ident: $t:ty => $e:expr)),* $(,)?) => {
    $(pub fn $f(mut self, $field: $t) -> Self { self.$field = $e; self })*
  };
}

impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_setters!(
    with_nonce(nonce: impl Into<String> => Some(nonce.into())),
    with_nonce_policy(nonce_policy: NoncePolicy => nonce_policy),
    with_error_mode(error_mode: ErrorMode => error_mode),
    with_streaming_mode(streaming_mode: StreamingMode => streaming_mode),
    with_boundary_timeout(boundary_timeout: Option<Duration> => boundary_timeout),
    with_render_timeout(render_timeout: Option<Duration> => render_timeout),
    with_max_output_bytes(max_output_bytes: Option<usize> => max_output_bytes),
    with_max_suspense_boundaries(max_suspense_boundaries: Option<usize> => max_suspense_boundaries),
    with_response_meta(response: ResponseMeta => response),
    with_emit_link_headers(emit_link_headers: bool => emit_link_headers),
  );
  pub fn with_error_fallback(mut self, f: impl Fn(&SsrError) -> String + Send + Sync + 'static) -> Self {
    self.error_fallback = Some(Arc::new(f));
    self
  }
  /// Applies response status, recorded headers (sealing `ResponseMeta`), CSP nonce header, and security defaults.
  pub fn apply_response_headers(&self, mut set_status: impl FnMut(u16), mut has_header: impl FnMut(&str) -> bool, mut set_header: impl FnMut(&str, &str), mut append_header: impl FnMut(&str, &str)) {
    if let Some(status) = self.response.status() {
      set_status(status);
    }
    self.response.apply_headers(&mut set_header, &mut append_header);
    self.response.seal();
    if !has_header("content-security-policy") {
      if let Some(nonce) = self.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)) {
        set_header("content-security-policy", &format!("script-src 'nonce-{nonce}' 'strict-dynamic'"));
      } else if self.nonce_policy == NoncePolicy::PerRequest {
        set_header("content-security-policy", "script-src 'none'");
      }
    }
    for (k, v) in [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
      if !has_header(k) {
        set_header(k, v);
      }
    }
  }
  pub fn try_for_request_with<F>(&self, gen_nonce: F) -> Result<Self, SsrError>
  where
    F: FnOnce() -> Result<String, SsrError>,
  {
    let mut copy = self.clone();
    copy.response = ResponseMeta::new();
    copy.nonce = if self.nonce_policy == NoncePolicy::PerRequest {
      let nonce = gen_nonce()?;
      if !is_valid_csp_nonce(&nonce) {
        return Err(SsrError::Deferred(if nonce.is_empty() { "CSP nonce generator returned empty nonce" } else { "CSP nonce generator returned invalid nonce" }.into()));
      }
      Some(nonce)
    } else {
      None
    };
    Ok(copy)
  }
  pub fn try_for_request(&self) -> Result<Self, SsrError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.try_for_request_with(try_generate_csp_nonce)
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.try_for_request_with(|| Err(SsrError::Deferred("wasm32 has no OS CSPRNG; supply a nonce generator via try_for_request_with or set NoncePolicy::Disabled".into())))
    }
  }
  pub fn for_request(&self) -> Self {
    self.try_for_request().expect("OS CSPRNG failed to generate per-request CSP nonce")
  }
}
