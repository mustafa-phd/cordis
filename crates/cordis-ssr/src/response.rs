use crate::{
  error::SsrError,
  escape::escape_attr,
  http::{ascii_lower_stack, is_html_limited_bot, is_protocol_relative, is_valid_http_field_value, is_valid_http_token},
  stream::FALLBACK,
};
use cordis_integrity::{InlineMap, SymmetricKey, SymmetricKeyRing, blake3_hash, encode_hex_lower};
use serde::Deserialize;
use std::{
  borrow::Cow,
  fmt,
  future::Future,
  pin::Pin,
  prelude::v1::*,
  sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll, Waker},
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
  m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
#[derive(Default)]
struct WakerSlab {
  entries: Vec<Option<Waker>>,
  free: Vec<usize>,
  active: usize,
}
impl WakerSlab {
  fn register(&mut self, slot: &mut Option<usize>, waker: &Waker) {
    if let Some(e) = (*slot).and_then(|id| self.entries.get_mut(id)) {
      match e {
        Some(w) if !w.will_wake(waker) => w.clone_from(waker),
        Some(_) => {}
        None => (*e, self.active) = (Some(waker.clone()), self.active + 1),
      }
      return;
    }
    let id = self.free.pop().inspect(|&id| self.entries[id] = Some(waker.clone())).unwrap_or_else(|| {
      self.entries.push(Some(waker.clone()));
      self.entries.len() - 1
    });
    (self.active, *slot) = (self.active + 1, Some(id));
  }
  fn deregister_id(&mut self, id: usize) {
    if self.entries.get_mut(id).and_then(Option::take).is_none() {
      return;
    }
    self.active -= 1;
    if self.active > 0 {
      return self.free.push(id);
    }
    self.entries.clear();
    self.free.clear();
    if self.entries.capacity() > 64 {
      self.entries.shrink_to(64);
      self.free.shrink_to(64);
    }
  }
}
#[derive(Default)]
struct AbortState {
  aborted: AtomicBool,
  wakers: Mutex<WakerSlab>,
}
/// Controller for externally aborting an in-flight SSR render or stream.
#[derive(Clone, Default)]
pub struct AbortController(Arc<AbortState>);
/// Cancellation handle paired with an [`AbortController`] and attached to [`RenderOptions`].
#[derive(Clone)]
pub struct AbortSignal(Arc<AbortState>);
impl fmt::Debug for AbortController {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AbortController").field("aborted", &self.is_aborted()).finish()
  }
}
impl fmt::Debug for AbortSignal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AbortSignal").field("aborted", &self.is_aborted()).finish()
  }
}
impl AbortController {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn signal(&self) -> AbortSignal {
    AbortSignal(Arc::clone(&self.0))
  }
  pub fn is_aborted(&self) -> bool {
    self.0.aborted.load(Ordering::Acquire)
  }
  pub fn abort(&self) {
    if !self.0.aborted.swap(true, Ordering::AcqRel) {
      std::mem::take(&mut *lock(&self.0.wakers)).entries.into_iter().flatten().for_each(Waker::wake);
    }
  }
}
impl AbortSignal {
  #[inline]
  pub fn is_aborted(&self) -> bool {
    self.0.aborted.load(Ordering::Acquire)
  }
  pub async fn cancelled(&self) {
    let mut reg = AbortRegistration::from(self.clone());
    std::future::poll_fn(move |cx| if reg.poll_aborted(Some(cx)) { Poll::Ready(()) } else { Poll::Pending }).await
  }
}
pub(crate) struct AbortRegistration {
  signal: AbortSignal,
  slot: Option<usize>,
  last_waker: Option<(usize, usize)>,
}
impl From<AbortSignal> for AbortRegistration {
  fn from(signal: AbortSignal) -> Self {
    Self { signal, slot: None, last_waker: None }
  }
}
impl AbortRegistration {
  pub(crate) fn poll_aborted(&mut self, cx: Option<&mut Context<'_>>) -> bool {
    if self.signal.is_aborted() {
      return true;
    }
    let Some(cx) = cx else {
      return false;
    };
    let waker = cx.waker();
    let key = (waker.data().addr(), std::ptr::from_ref(waker.vtable()).addr());
    if self.slot.is_some() && self.last_waker == Some(key) {
      return self.signal.is_aborted();
    }
    let mut wakers = lock(&self.signal.0.wakers);
    if self.signal.is_aborted() {
      return true;
    }
    wakers.register(&mut self.slot, waker);
    self.last_waker = Some(key);
    false
  }
}
impl Drop for AbortRegistration {
  fn drop(&mut self) {
    if let Some(id) = self.slot.take().filter(|_| !self.signal.is_aborted()) {
      lock(&self.signal.0.wakers).deregister_id(id);
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
struct TimerState {
  duration: Option<Duration>,
  deadline: Option<tokio::time::Instant>,
  expired_immediately: bool,
  sleep: Option<Pin<Box<tokio::time::Sleep>>>,
  label: &'static str,
  id: u64,
}
pub(crate) struct TimeoutFuture<F> {
  fut: F,
  abort: Option<AbortRegistration>,
  #[cfg(not(target_arch = "wasm32"))]
  timer: TimerState,
}
impl<F: Unpin> Unpin for TimeoutFuture<F> {}
impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> TimeoutFuture<F> {
  pub(crate) fn new_checked(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, has_rt: bool, abort: Option<AbortSignal>) -> Self {
    let abort = abort.map(AbortRegistration::from);
    #[cfg(not(target_arch = "wasm32"))]
    {
      let duration = if has_rt { boundary.into_iter().chain(rem).min() } else { None };
      Self {
        fut,
        abort,
        timer: TimerState {
          duration,
          deadline: duration.and_then(|d| tokio::time::Instant::now().checked_add(d)),
          expired_immediately: duration == Some(Duration::ZERO) && rem == Some(Duration::ZERO),
          sleep: None,
          label,
          id,
        },
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = (boundary, rem, label, id, has_rt);
      Self { fut, abort }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[cold]
  fn timeout_err(&mut self) -> Poll<Result<T, SsrError>> {
    self.abort = None;
    Poll::Ready(Err(SsrError::Timeout(format!("{} {} timeout ({}ms)", self.timer.label, self.timer.id, self.timer.duration.unwrap_or(Duration::ZERO).as_millis()))))
  }
}
impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> Future for TimeoutFuture<F> {
  type Output = Result<T, SsrError>;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if self.abort.as_mut().is_some_and(|r| r.poll_aborted(None)) {
      return Poll::Ready(Err(SsrError::Aborted));
    }
    #[cfg(not(target_arch = "wasm32"))]
    if self.timer.expired_immediately {
      return self.timeout_err();
    }
    if let Poll::Ready(v) = Pin::new(&mut self.fut).poll(cx) {
      self.abort = None;
      return Poll::Ready(v);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(deadline) = self.timer.deadline
      && self.timer.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline))).as_mut().poll(cx).is_ready()
    {
      return self.timeout_err();
    }
    if self.abort.as_mut().is_some_and(|reg| reg.poll_aborted(Some(cx))) { Poll::Ready(Err(SsrError::Aborted)) } else { Poll::Pending }
  }
}
async fn await_timeout<T, F: Future<Output = Result<T, SsrError>>>(
  fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, abort: Option<AbortSignal>,
) -> Result<T, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  let has_rt = (boundary.is_some() || rem.is_some()) && tokio::runtime::Handle::try_current().is_ok();
  #[cfg(target_arch = "wasm32")]
  let has_rt = false;
  TimeoutFuture::new_checked(std::pin::pin!(fut), boundary, rem, label, id, has_rt, abort).await
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorMode {
  #[default]
  #[serde(alias = "Fallback")]
  Fallback,
  #[serde(alias = "Strict")]
  Strict,
}
/// Controls whether server error details are redacted or exposed in client-visible SSR output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorRedaction {
  #[default]
  #[serde(alias = "Redact")]
  Redact,
  #[serde(alias = "Expose")]
  Expose,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamingMode {
  #[default]
  #[serde(alias = "out-of-order", alias = "outoforder", alias = "OutOfOrder")]
  OutOfOrder,
  #[serde(alias = "in-order", alias = "inorder", alias = "InOrder")]
  InOrder,
}
impl StreamingMode {
  #[inline]
  pub fn for_user_agent(user_agent: Option<&str>) -> Self {
    if user_agent.is_some_and(is_html_limited_bot) { Self::InOrder } else { Self::OutOfOrder }
  }
}
#[derive(Clone)]
struct HeaderEntry {
  seq: u64,
  replace: bool,
  name: String,
  value: String,
}
type HeaderBucket = (usize, Vec<HeaderEntry>);
#[derive(Clone)]
struct ResponseMetaState {
  status: Option<u16>,
  headers: Option<Box<InlineMap<String, HeaderBucket>>>,
  next_seq: u64,
  count: usize,
  bytes: usize,
  sealed: bool,
  max_headers: usize,
  max_header_bytes: usize,
  late_redirect: Option<String>,
  late_not_found: bool,
}
impl Default for ResponseMetaState {
  fn default() -> Self {
    Self {
      status: None,
      headers: None,
      next_seq: 0,
      count: 0,
      bytes: 0,
      sealed: false,
      max_headers: DEFAULT_MAX_RESPONSE_HEADERS,
      max_header_bytes: DEFAULT_MAX_RESPONSE_HEADER_BYTES,
      late_redirect: None,
      late_not_found: false,
    }
  }
}
impl ResponseMetaState {
  fn sorted_entries(&self) -> Vec<&HeaderEntry> {
    let mut flat = Vec::with_capacity(self.count);
    if let Some(map) = self.headers.as_deref() {
      map.values().for_each(|(_, es)| flat.extend(es));
    }
    flat.sort_unstable_by_key(|e| e.seq);
    flat
  }
  fn try_set_header(&mut self, name: String, value: String, replace: bool) -> bool {
    let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
    let Some(low_key) = ascii_lower_stack(&name, &mut low_buf) else { return false };
    let entry_bytes = name.len().saturating_add(value.len());
    let (dc, db) = if replace { self.headers.as_deref().and_then(|m| m.get(low_key)).map_or((0, 0), |(b, es)| (es.len(), *b)) } else { (0, 0) };
    let (nc, nb) = (self.count.saturating_sub(dc).saturating_add(1), self.bytes.saturating_sub(db).saturating_add(entry_bytes));
    if nc > self.max_headers || nb > self.max_header_bytes {
      return false;
    }
    let entry = HeaderEntry { seq: self.next_seq, replace, name, value };
    self.next_seq = self.next_seq.wrapping_add(1);
    let map = self.headers.get_or_insert_with(Default::default);
    if let Some((bts, es)) = map.get_mut(low_key) {
      if replace {
        es.clear();
        *bts = entry_bytes;
      } else {
        *bts = bts.saturating_add(entry_bytes);
      }
      es.push(entry);
    } else {
      map.insert(low_key.to_owned(), (entry_bytes, vec![entry]));
    }
    (self.count, self.bytes) = (nc, nb);
    true
  }
}
impl PartialEq for ResponseMetaState {
  fn eq(&self, o: &Self) -> bool {
    (self.status, self.sealed, self.max_headers, self.max_header_bytes, self.count, self.bytes) == (o.status, o.sealed, o.max_headers, o.max_header_bytes, o.count, o.bytes)
      && self.sorted_entries().into_iter().zip(o.sorted_entries()).all(|(a, b)| (a.replace, &a.name, &a.value) == (b.replace, &b.name, &b.value))
  }
}
impl Eq for ResponseMetaState {}
#[derive(Default)]
struct ResponseMetaInner {
  state: Mutex<ResponseMetaState>,
  has_late: AtomicBool,
}
#[derive(Clone, Default)]
pub struct ResponseMeta(Arc<ResponseMetaInner>);
impl fmt::Debug for ResponseMeta {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let g = lock(&self.0.state);
    f.debug_struct("ResponseMeta").field("status", &g.status).field("headers", &g.count).field("sealed", &g.sealed).finish()
  }
}
impl PartialEq for ResponseMeta {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0) || {
      let (a, b) = if (Arc::as_ptr(&self.0) as usize) < (Arc::as_ptr(&other.0) as usize) { (&self.0.state, &other.0.state) } else { (&other.0.state, &self.0.state) };
      *lock(a) == *lock(b)
    }
  }
}
impl Eq for ResponseMeta {}
impl ResponseMeta {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_limits(max_headers: usize, max_header_bytes: usize) -> Self {
    Self(Arc::new(ResponseMetaInner { state: Mutex::new(ResponseMetaState { max_headers, max_header_bytes, ..ResponseMetaState::default() }), has_late: AtomicBool::new(false) }))
  }
  pub fn set_status(&self, status: u16) -> bool {
    if !(100..=599).contains(&status) {
      return false;
    }
    let mut g = lock(&self.0.state);
    if g.sealed {
      if status == 404 {
        g.late_not_found = true;
        self.0.has_late.store(true, Ordering::Release);
      }
      return false;
    }
    g.status = Some(status);
    true
  }
  pub fn not_found(&self) -> bool {
    self.set_status(404)
  }
  #[inline]
  pub(crate) fn take_late_signals(&self) -> (Option<String>, bool) {
    if !self.0.has_late.swap(false, Ordering::AcqRel) {
      return (None, false);
    }
    let mut g = lock(&self.0.state);
    (g.late_redirect.take().filter(|loc| is_safe_late_meta_redirect(loc)), std::mem::take(&mut g.late_not_found))
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
  }
  /// Applies stored status and headers to `sink` without sealing.
  pub fn apply_to(&self, sink: &mut (impl SsrHeaderSink + ?Sized)) {
    let g = lock(&self.0.state);
    if let Some(status) = g.status {
      sink.set_status(status);
    }
    if g.count > 0 {
      for entry in g.sorted_entries() {
        if entry.replace {
          sink.set_header(&entry.name, &entry.value);
        } else {
          sink.append_header(&entry.name, &entry.value);
        }
      }
    }
  }
  fn apply_and_seal(&self, sink: &mut (impl SsrHeaderSink + ?Sized)) {
    self.apply_to(sink);
    lock(&self.0.state).sealed = true;
  }
  pub fn seal(&self) {
    lock(&self.0.state).sealed = true;
  }
  pub fn is_sealed(&self) -> bool {
    lock(&self.0.state).sealed
  }
  pub fn status(&self) -> Option<u16> {
    lock(&self.0.state).status
  }
  pub fn headers(&self) -> Vec<(String, String)> {
    lock(&self.0.state).sorted_entries().into_iter().map(|e| (e.name.clone(), e.value.clone())).collect()
  }
  pub fn header_values(&self, name: &str) -> Vec<String> {
    let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
    let Some(low_key) = ascii_lower_stack(name, &mut low_buf) else { return Vec::new() };
    lock(&self.0.state).headers.as_deref().and_then(|m| m.get(low_key)).map_or_else(Vec::new, |(_, es)| es.iter().map(|e| e.value.clone()).collect())
  }
  fn try_mutate(&self, f: impl FnOnce(&mut ResponseMetaState) -> bool) -> bool {
    let mut g = lock(&self.0.state);
    !g.sealed && f(&mut g)
  }
  fn push_header(&self, name: String, value: String, replace: bool) -> bool {
    name.len() <= DEFAULT_MAX_HEADER_NAME_BYTES
      && value.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
      && is_valid_http_token(&name)
      && is_valid_http_field_value(&value)
      && self.try_mutate(|g| g.try_set_header(name, value, replace))
  }
  pub(crate) fn append_validated_link_header(&self, value: String) -> bool {
    value.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES && is_valid_http_field_value(&value) && self.try_mutate(|g| g.try_set_header("link".into(), value, false))
  }
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    let raw = location.into();
    let trimmed = raw.trim_start_matches(|c: char| c.is_ascii_control() || c == ' ');
    let loc = if trimmed.len() == raw.len() { raw } else { trimmed.to_owned() };
    if !((300..=399).contains(&status) && loc.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES && is_valid_http_field_value(&loc) && is_safe_redirect_location(&loc)) {
      return false;
    }
    let mut g = lock(&self.0.state);
    if g.sealed {
      if is_safe_late_meta_redirect(&loc) {
        g.late_redirect = Some(loc);
        self.0.has_late.store(true, Ordering::Release);
      }
      return false;
    }
    g.try_set_header("location".into(), loc, true) && {
      g.status = Some(status);
      true
    }
  }
}
/// Controls how [`RenderOptions::for_request`] populates per-request CSP nonces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoncePolicy {
  #[default]
  #[serde(alias = "per-request", alias = "perrequest", alias = "PerRequest")]
  PerRequest,
  #[serde(alias = "none", alias = "Disabled")]
  Disabled,
}
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  const POOL_BYTES: usize = 4096;
  const RESEED_LIMIT: usize = 1024 * 1024;
  struct NoncePool {
    key: [u8; cordis_integrity::BLAKE3_HASH_LEN],
    buf: [u8; POOL_BYTES],
    pos: usize,
    bytes_since_reseed: usize,
    pid: u32,
    seeded: bool,
  }
  #[inline(always)]
  fn current_pid() -> u32 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      std::process::id()
    }
    #[cfg(target_arch = "wasm32")]
    {
      0
    }
  }
  #[cold]
  #[inline(never)]
  fn refill_pool(pool: &mut NoncePool) -> Result<(), SsrError> {
    let pid = current_pid();
    if !pool.seeded || pool.pid != pid || pool.bytes_since_reseed >= RESEED_LIMIT {
      let mut seed = [0u8; cordis_integrity::BLAKE3_HASH_LEN];
      getrandom::fill(&mut seed).map_err(|e| SsrError::from(format!("OS CSPRNG failed: {e}")))?;
      if pool.seeded {
        for (k, &s) in pool.key.iter_mut().zip(&seed) {
          *k ^= s;
        }
      } else {
        pool.key = seed;
      }
      seed.fill(0);
      pool.pid = pid;
      pool.seeded = true;
      pool.bytes_since_reseed = 0;
    }
    cordis_integrity::blake3_xof_rekey_fill(&mut pool.key, &pid.to_le_bytes(), &mut pool.buf);
    pool.pos = 0;
    pool.bytes_since_reseed = pool.bytes_since_reseed.saturating_add(POOL_BYTES);
    Ok(())
  }
  thread_local! {
    static POOL: std::cell::RefCell<NoncePool> = const {
      std::cell::RefCell::new(NoncePool {
        key: [0u8; cordis_integrity::BLAKE3_HASH_LEN],
        buf: [0u8; POOL_BYTES],
        pos: POOL_BYTES,
        bytes_since_reseed: 0,
        pid: 0,
        seeded: false,
      })
    };
  }
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
  POOL.with(|cell| -> Result<String, SsrError> {
    let mut pool = cell.borrow_mut();
    if pool.pos + 16 > POOL_BYTES {
      refill_pool(&mut pool)?;
    }
    let pos = pool.pos;
    let src = &mut pool.buf[pos..pos + 16];
    let mut out = String::with_capacity(22);
    URL_SAFE_NO_PAD.encode_string(&*src, &mut out);
    src.fill(0);
    pool.pos = pos + 16;
    Ok(out)
  })
}
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  Err(SsrError::from("non-WASI wasm32 has no OS CSPRNG; supply a nonce generator via RenderOptions::with_nonce_generator or RenderOptions::try_for_request_with, or set NoncePolicy::Disabled"))
}
pub(crate) fn is_safe_redirect_location(loc: &str) -> bool {
  let trimmed = loc.trim_start_matches(|c: char| (c as u32) <= 0x20);
  if trimmed.is_empty() || is_protocol_relative(trimmed) || trimmed.starts_with(['\\', '\'', '"']) {
    return false;
  }
  if let Some(colon) = trimmed.as_bytes().iter().position(|&c| matches!(c, b':' | b'/' | b'?' | b'#')).filter(|&i| trimmed.as_bytes()[i] == b':') {
    let scheme = &trimmed[..colon];
    return (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) && trimmed[colon..].starts_with("://");
  }
  true
}
fn is_safe_late_meta_redirect(loc: &str) -> bool {
  is_safe_redirect_location(loc) && !loc.as_bytes().iter().any(|&b| matches!(b, b'\'' | b'"' | b';'))
}
pub(crate) fn is_valid_base64_token(s: &str, strict_len: bool) -> bool {
  let b = s.as_bytes();
  let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
  pad <= 2
    && pad < b.len()
    && (!strict_len || (b.len() % 4 != 1 && (pad == 0 || b.len().is_multiple_of(4))))
    && b[..b.len() - pad].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_'))
}
pub fn is_valid_csp_nonce(nonce: &str) -> bool {
  is_valid_base64_token(nonce, false)
}
fn is_valid_identifier_prefix(prefix: &str) -> bool {
  let b = prefix.as_bytes();
  b.len() <= 64 && b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) && !b.windows(2).any(|w| w == b"--")
}
pub(crate) fn validate_identifier_prefix(prefix: Option<&str>) -> Result<&str, SsrError> {
  match prefix {
    None | Some("") => Ok(""),
    Some(p) if is_valid_identifier_prefix(p) => Ok(p),
    Some(_) => Err(SsrError::from("invalid identifier_prefix")),
  }
}
/// Computes the deterministic 16-hex BLAKE3 correlation digest sent to clients under [`ErrorRedaction::Redact`].
pub fn compute_error_digest(err: &SsrError) -> String {
  const DOMAIN: &str = "cordis-ssr:error-digest:v1\0";
  let mut input = String::with_capacity(DOMAIN.len() + 64);
  input.push_str(DOMAIN);
  let _ = fmt::Write::write_fmt(&mut input, format_args!("{err}"));
  encode_hex_lower(&blake3_hash(input.as_bytes()).as_bytes()[..8])
}
pub(crate) fn require_script_nonce(nonce: Option<&str>, policy: NoncePolicy) -> Result<Option<&str>, SsrError> {
  match (nonce, policy) {
    (Some(n), _) if is_valid_csp_nonce(n) => Ok(Some(n)),
    (Some(_), _) => Err(SsrError::from("invalid CSP nonce")),
    (None, NoncePolicy::Disabled) => Ok(None),
    (None, NoncePolicy::PerRequest) => Err(SsrError::from("missing CSP nonce for NoncePolicy::PerRequest")),
  }
}
pub struct DebugFn<T: ?Sized>(pub Arc<T>);
impl<T: ?Sized> Clone for DebugFn<T> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}
impl<T: ?Sized> fmt::Debug for DebugFn<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt("<fn>", f)
  }
}
impl<T: ?Sized> std::ops::Deref for DebugFn<T> {
  type Target = Arc<T>;
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}
type ErrorFallback = DebugFn<dyn Fn(&SsrError) -> String + Send + Sync>;
type ErrorFallbackWithDigest = DebugFn<dyn Fn(&SsrError, Option<&str>) -> String + Send + Sync>;
type ErrorObserver = DebugFn<dyn Fn(&SsrError) + Send + Sync>;
type ErrorDigestObserver = DebugFn<dyn Fn(&SsrError) -> Option<String> + Send + Sync>;
type LifecycleObserver = DebugFn<dyn Fn() + Send + Sync>;
type NonceGenerator = DebugFn<dyn Fn() -> Result<String, SsrError> + Send + Sync>;
/// Descriptor for an external bootstrap script or ES module emitted at the end of an SSR document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapScript {
  pub src: String,
  pub integrity: Option<String>,
  pub crossorigin: Option<String>,
}
impl BootstrapScript {
  pub fn new(src: impl Into<String>) -> Self {
    Self { src: src.into(), integrity: None, crossorigin: None }
  }
  pub fn with_integrity(mut self, integrity: impl Into<String>) -> Self {
    self.integrity = Some(integrity.into());
    self
  }
  pub fn with_crossorigin(mut self, crossorigin: impl Into<String>) -> Self {
    self.crossorigin = Some(crossorigin.into());
    self
  }
}
impl From<String> for BootstrapScript {
  fn from(src: String) -> Self {
    Self::new(src)
  }
}
impl From<&str> for BootstrapScript {
  fn from(src: &str) -> Self {
    Self::new(src)
  }
}
#[derive(Clone, Debug)]
pub struct RenderOptions {
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
  pub nonce_generator: Option<NonceGenerator>,
  pub error_mode: ErrorMode,
  pub error_redaction: ErrorRedaction,
  pub streaming_mode: StreamingMode,
  pub boundary_timeout: Option<Duration>,
  pub shell_timeout: Option<Duration>,
  pub render_timeout: Option<Duration>,
  pub max_output_bytes: Option<usize>,
  pub max_suspense_boundaries: Option<usize>,
  pub progressive_chunk_size: Option<usize>,
  pub error_fallback: Option<ErrorFallback>,
  pub error_fallback_with_digest: Option<ErrorFallbackWithDigest>,
  pub on_error: Option<ErrorObserver>,
  pub on_error_digest: Option<ErrorDigestObserver>,
  pub on_shell_ready: Option<LifecycleObserver>,
  pub on_shell_error: Option<ErrorObserver>,
  pub on_all_ready: Option<LifecycleObserver>,
  pub abort_signal: Option<AbortSignal>,
  pub response: ResponseMeta,
  pub emit_link_headers: bool,
  pub bootstrap_script_content: Option<String>,
  pub bootstrap_scripts: Vec<BootstrapScript>,
  pub bootstrap_modules: Vec<BootstrapScript>,
  #[cfg(feature = "json")]
  pub import_map: Option<String>,
  pub identifier_prefix: Option<String>,
  pub server_island_keys: Option<SymmetricKeyRing>,
  pub server_island_ciphers: Option<Arc<crate::server_island::ServerIslandCipherRing>>,
  pub server_island_base_path: Option<String>,
  pub server_island_ttl: Option<Duration>,
}
impl Default for RenderOptions {
  fn default() -> Self {
    Self {
      nonce: None,
      nonce_policy: NoncePolicy::PerRequest,
      nonce_generator: None,
      error_mode: ErrorMode::Fallback,
      error_redaction: ErrorRedaction::Redact,
      streaming_mode: StreamingMode::OutOfOrder,
      boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
      shell_timeout: None,
      render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
      max_output_bytes: Some(DEFAULT_MAX_OUTPUT_BYTES),
      max_suspense_boundaries: Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES),
      progressive_chunk_size: None,
      error_fallback: None,
      error_fallback_with_digest: None,
      on_error: None,
      on_error_digest: None,
      on_shell_ready: None,
      on_shell_error: None,
      on_all_ready: None,
      abort_signal: None,
      response: ResponseMeta::new(),
      emit_link_headers: true,
      bootstrap_script_content: None,
      bootstrap_scripts: Vec::new(),
      bootstrap_modules: Vec::new(),
      #[cfg(feature = "json")]
      import_map: None,
      identifier_prefix: None,
      server_island_keys: None,
      server_island_ciphers: None,
      server_island_base_path: None,
      server_island_ttl: Some(crate::server_island::DEFAULT_SERVER_ISLAND_TTL),
    }
  }
}
macro_rules! opt_builders {
  (set $( $m:ident : $f:ident : $t:ty ),* $(,)?) => {
    $( pub fn $m(mut self, v: $t) -> Self { self.$f = v; self } )*
  };
  (some $( $m:ident : $f:ident : $t:ty ),* $(,)?) => {
    $( pub fn $m(mut self, v: $t) -> Self { self.$f = Some(v.into()); self } )*
  };
  (iter_into $( $m:ident : $f:ident : $t:ty ),* $(,)?) => {
    $( pub fn $m(mut self, v: impl IntoIterator<Item = impl Into<$t>>) -> Self { self.$f = v.into_iter().map(Into::into).collect(); self } )*
  };
  (cb $( $m:ident : $f:ident : $t:ty ),* $(,)?) => {
    $( pub fn $m(mut self, v: $t) -> Self { self.$f = Some(DebugFn(Arc::new(v))); self } )*
  };
  (notify $( $m:ident : $f:ident ( $( $a:ident : $at:ty ),* ) ),* $(,)?) => {
    $( #[inline] pub fn $m(&self $(, $a: $at )*) { if let Some(cb) = &self.$f { cb($( $a ),*); } } )*
  };
}
pub trait SsrHeaderSink {
  fn set_status(&mut self, status: u16);
  fn has_header(&self, name: &str) -> bool;
  fn set_header(&mut self, name: &str, value: &str);
  fn append_header(&mut self, name: &str, value: &str);
}
impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  #[cfg(feature = "json")]
  #[inline]
  pub(crate) fn has_import_map(&self) -> bool {
    self.import_map.as_deref().is_some_and(|s| !s.trim().is_empty())
  }
  #[inline]
  pub(crate) fn has_tail_bootstrap(&self) -> bool {
    self.bootstrap_script_content.as_deref().is_some_and(|s| !s.is_empty()) || !self.bootstrap_scripts.is_empty() || !self.bootstrap_modules.is_empty()
  }
  #[inline]
  pub fn has_bootstrap(&self) -> bool {
    #[cfg(feature = "json")]
    if self.has_import_map() {
      return true;
    }
    self.has_tail_bootstrap()
  }
  pub fn clear_bootstrap(&mut self) {
    self.bootstrap_scripts.clear();
    self.bootstrap_modules.clear();
    self.bootstrap_script_content = None;
    #[cfg(feature = "json")]
    {
      self.import_map = None;
    }
  }
  #[inline]
  pub fn validate_nonce(&self) -> Result<Option<&str>, SsrError> {
    require_script_nonce(self.nonce.as_deref(), self.nonce_policy)
  }
  opt_builders!(set
    with_nonce_policy: nonce_policy: NoncePolicy,
    with_error_mode: error_mode: ErrorMode,
    with_error_redaction: error_redaction: ErrorRedaction,
    with_streaming_mode: streaming_mode: StreamingMode,
    with_boundary_timeout: boundary_timeout: Option<Duration>,
    with_shell_timeout: shell_timeout: Option<Duration>,
    with_render_timeout: render_timeout: Option<Duration>,
    with_max_output_bytes: max_output_bytes: Option<usize>,
    with_max_suspense_boundaries: max_suspense_boundaries: Option<usize>,
    with_progressive_chunk_size: progressive_chunk_size: Option<usize>,
    with_response_meta: response: ResponseMeta,
    with_emit_link_headers: emit_link_headers: bool,
  );
  opt_builders!(some
    with_nonce: nonce: impl Into<String>,
    with_abort_signal: abort_signal: AbortSignal,
    with_bootstrap_script_content: bootstrap_script_content: impl Into<String>,
    with_identifier_prefix: identifier_prefix: impl Into<String>,
    with_server_island_base_path: server_island_base_path: impl Into<String>,
    with_server_island_ttl: server_island_ttl: Duration,
  );
  pub fn with_server_island_keys(mut self, keys: impl Into<SymmetricKeyRing>) -> Self {
    let ring = keys.into();
    self.server_island_ciphers = Some(Arc::new(crate::server_island::ServerIslandCipherRing::from_key_ring(&ring)));
    self.server_island_keys = Some(ring);
    self
  }
  pub fn with_server_island_key(mut self, key: SymmetricKey) -> Self {
    let ring = SymmetricKeyRing::new(key);
    self.server_island_ciphers = Some(Arc::new(crate::server_island::ServerIslandCipherRing::from_key_ring(&ring)));
    self.server_island_keys = Some(ring);
    self
  }
  #[inline]
  pub(crate) fn server_island_cipher_ring(&self) -> Option<Arc<crate::server_island::ServerIslandCipherRing>> {
    match (&self.server_island_keys, &self.server_island_ciphers) {
      (Some(ring), Some(ciphers)) if ciphers.matches_primary(ring.primary()) => Some(Arc::clone(ciphers)),
      (Some(ring), _) => Some(Arc::new(crate::server_island::ServerIslandCipherRing::from_key_ring(ring))),
      (None, _) => None,
    }
  }
  #[cfg(feature = "json")]
  pub fn with_import_map(mut self, v: impl Into<String>) -> Self {
    self.import_map = Some(v.into());
    self
  }
  opt_builders!(iter_into
    with_bootstrap_scripts: bootstrap_scripts: BootstrapScript,
    with_bootstrap_modules: bootstrap_modules: BootstrapScript,
  );
  opt_builders!(cb
    with_nonce_generator: nonce_generator: impl Fn() -> Result<String, SsrError> + Send + Sync + 'static,
    with_error_fallback: error_fallback: impl Fn(&SsrError) -> String + Send + Sync + 'static,
    with_error_fallback_with_digest: error_fallback_with_digest: impl Fn(&SsrError, Option<&str>) -> String + Send + Sync + 'static,
    with_on_error_digest: on_error_digest: impl Fn(&SsrError) -> Option<String> + Send + Sync + 'static,
    with_on_shell_ready: on_shell_ready: impl Fn() + Send + Sync + 'static,
    with_on_shell_error: on_shell_error: impl Fn(&SsrError) + Send + Sync + 'static,
    with_on_all_ready: on_all_ready: impl Fn() + Send + Sync + 'static,
  );
  /// Registers an error observer invoked for SSR boundary and deferred errors.
  ///
  /// Under [`ErrorRedaction::Redact`], call [`compute_error_digest`] on the error to log the exact
  /// 16-hex digest emitted to clients, or use [`Self::with_on_error_digest`] to supply a custom digest.
  pub fn with_on_error(mut self, v: impl Fn(&SsrError) + Send + Sync + 'static) -> Self {
    self.on_error = Some(DebugFn(Arc::new(v)));
    self
  }
  opt_builders!(notify
    notify_error: on_error(err: &SsrError),
    notify_shell_ready: on_shell_ready(),
    notify_shell_error: on_shell_error(err: &SsrError),
    notify_all_ready: on_all_ready(),
  );
  pub fn notify_error_with_digest(&self, err: &SsrError) -> Option<String> {
    self.notify_error(err);
    if let Some(digest) = self.on_error_digest.as_ref().and_then(|cb| cb(err)) {
      return Some(digest);
    }
    (self.error_redaction == ErrorRedaction::Redact).then(|| compute_error_digest(err))
  }
  pub fn fallback_html_for_error(&self, err: &SsrError, digest: Option<&str>) -> Cow<'static, str> {
    if let Some(f) = self.error_fallback_with_digest.as_ref() {
      return Cow::Owned(f(err, digest));
    }
    if let Some(f) = self.error_fallback.as_ref() {
      return Cow::Owned(f(err));
    }
    match digest {
      Some(d) => {
        let escaped = escape_attr(d);
        let mut out = String::with_capacity(FALLBACK.len() + 28 + escaped.len());
        out.push_str("<section role=\"alert\" data-cordis-error-digest=\"");
        out.push_str(&escaped);
        out.push_str("\"><p>This section is temporarily unavailable.</p></section>");
        Cow::Owned(out)
      }
      None => Cow::Borrowed(FALLBACK),
    }
  }
  pub async fn await_boundary<T, F: Future<Output = Result<T, SsrError>>>(&self, fut: F) -> Result<T, SsrError> {
    await_timeout(fut, self.boundary_timeout, self.render_timeout, "boundary", 0, self.abort_signal.clone()).await
  }
  pub fn with_user_agent(mut self, user_agent: Option<&str>) -> Self {
    self.streaming_mode = self.resolve_streaming_mode(user_agent);
    self
  }
  #[inline]
  pub fn resolve_streaming_mode(&self, user_agent: Option<&str>) -> StreamingMode {
    if user_agent.is_some_and(is_html_limited_bot) { StreamingMode::InOrder } else { self.streaming_mode }
  }
  pub fn try_for_request(&self) -> Result<Self, SsrError> {
    let nonce = self.try_resolve_nonce()?;
    Ok(Self { response: ResponseMeta::new(), nonce, ..self.clone() })
  }
  pub fn for_request(&self) -> Self {
    self.try_for_request().unwrap_or_else(|_| Self { response: ResponseMeta::new(), nonce: None, ..self.clone() })
  }
  pub fn apply_response_headers_to(&self, sink: &mut (impl SsrHeaderSink + ?Sized)) {
    self.response.apply_and_seal(sink);
    apply_html_security_headers_to(sink, self.nonce.as_deref(), self.nonce_policy);
  }
  #[inline]
  pub fn try_resolve_nonce(&self) -> Result<Option<String>, SsrError> {
    if let Some(g) = &self.nonce_generator {
      self.try_resolve_nonce_with(&***g)
    } else if self.nonce_policy == NoncePolicy::PerRequest {
      try_generate_csp_nonce().map(Some)
    } else {
      Ok(None)
    }
  }
  pub fn try_resolve_nonce_with<F: FnOnce() -> Result<String, SsrError>>(&self, gen_nonce: F) -> Result<Option<String>, SsrError> {
    match self.nonce_policy {
      NoncePolicy::Disabled => Ok(None),
      NoncePolicy::PerRequest => match gen_nonce()? {
        n if is_valid_csp_nonce(&n) => Ok(Some(n)),
        n => Err(SsrError::from(if n.is_empty() { "CSP nonce generator returned empty nonce" } else { "CSP nonce generator returned invalid nonce" })),
      },
    }
  }
  pub fn try_for_request_with<F: FnOnce() -> Result<String, SsrError>>(&self, gen_nonce: F) -> Result<Self, SsrError> {
    let nonce = self.try_resolve_nonce_with(gen_nonce)?;
    Ok(Self { response: ResponseMeta::new(), nonce, ..self.clone() })
  }
}

pub fn apply_html_security_headers_to(sink: &mut (impl SsrHeaderSink + ?Sized), nonce: Option<&str>, nonce_policy: NoncePolicy) {
  if !sink.has_header("content-security-policy") {
    if let Some(nonce) = nonce.filter(|n| is_valid_csp_nonce(n)) {
      const PREFIX: &str = "script-src 'nonce-";
      const MID: &str = "' 'strict-dynamic'; style-src 'nonce-";
      const SUFFIX: &str = "' 'self'; object-src 'none'; base-uri 'none'";
      let mut csp = String::with_capacity(PREFIX.len() + MID.len() + SUFFIX.len() + nonce.len() * 2);
      csp.extend([PREFIX, nonce, MID, nonce, SUFFIX]);
      sink.set_header("content-security-policy", &csp);
    } else if nonce_policy == NoncePolicy::PerRequest {
      sink.set_header("content-security-policy", "script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'");
    }
  }
  for (k, v) in [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
    if !sink.has_header(k) {
      sink.set_header(k, v);
    }
  }
}
