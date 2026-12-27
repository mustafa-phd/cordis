use crate::{
  error::SsrError,
  http::{is_html_limited_bot, is_valid_http_field_value, is_valid_http_token},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cordis_integrity::InlineMap;
use std::{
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
  m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct WakerSlab {
  entries: Vec<Option<Waker>>,
  free: Vec<usize>,
  active: usize,
}

impl WakerSlab {
  #[inline]
  fn register(&mut self, slot: &mut Option<usize>, waker: &Waker) {
    if let Some(id) = *slot
      && let Some(entry) = self.entries.get_mut(id)
    {
      match entry {
        Some(existing) => {
          if !existing.will_wake(waker) {
            existing.clone_from(waker);
          }
        }
        None => {
          *entry = Some(waker.clone());
          self.active += 1;
        }
      }
      return;
    }
    let id = if let Some(id) = self.free.pop() {
      self.entries[id] = Some(waker.clone());
      id
    } else {
      let id = self.entries.len();
      self.entries.push(Some(waker.clone()));
      id
    };
    self.active += 1;
    *slot = Some(id);
  }
  #[inline]
  fn deregister_id(&mut self, id: usize) {
    if let Some(entry) = self.entries.get_mut(id)
      && entry.take().is_some()
    {
      self.active -= 1;
      if self.active == 0 {
        self.entries.clear();
        self.free.clear();
        if self.entries.capacity() > 64 {
          self.entries.shrink_to(64);
          self.free.shrink_to(64);
        }
      } else {
        self.free.push(id);
      }
    }
  }
  fn take_all(&mut self) -> Vec<Option<Waker>> {
    self.active = 0;
    self.free.clear();
    std::mem::take(&mut self.entries)
  }
}

#[derive(Default)]
struct AbortState {
  aborted: AtomicBool,
  wakers: Mutex<WakerSlab>,
}

impl AbortState {
  #[inline]
  fn is_aborted(&self) -> bool {
    self.aborted.load(Ordering::Acquire)
  }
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
    self.0.is_aborted()
  }
  pub fn abort(&self) {
    if !self.0.aborted.swap(true, Ordering::AcqRel) {
      let wakers = lock(&self.0.wakers).take_all();
      for w in wakers.into_iter().flatten() {
        w.wake();
      }
    }
  }
}

impl AbortSignal {
  #[inline]
  pub fn is_aborted(&self) -> bool {
    self.0.is_aborted()
  }
  #[inline]
  fn register(&self, slot: &mut Option<usize>, cx: &mut Context<'_>) -> bool {
    if self.is_aborted() {
      return true;
    }
    let mut wakers = lock(&self.0.wakers);
    if self.is_aborted() {
      return true;
    }
    wakers.register(slot, cx.waker());
    false
  }
  #[inline]
  fn deregister(&self, slot: &mut Option<usize>) {
    let Some(id) = slot.take() else { return };
    if !self.is_aborted() {
      lock(&self.0.wakers).deregister_id(id);
    }
  }
  pub async fn cancelled(&self) {
    let mut reg = AbortRegistration::new(self.clone());
    std::future::poll_fn(move |cx| if reg.poll_aborted(cx) { Poll::Ready(()) } else { Poll::Pending }).await
  }
}

pub(crate) struct AbortRegistration {
  signal: AbortSignal,
  slot: Option<usize>,
}

impl AbortRegistration {
  #[inline]
  pub(crate) fn new(signal: AbortSignal) -> Self {
    Self { signal, slot: None }
  }
  #[inline]
  pub(crate) fn signal(&self) -> &AbortSignal {
    &self.signal
  }
  #[inline]
  pub(crate) fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }
  #[inline]
  pub(crate) fn poll_aborted(&mut self, cx: &mut Context<'_>) -> bool {
    self.signal.register(&mut self.slot, cx)
  }
  #[inline]
  pub(crate) fn deregister(&mut self) {
    self.signal.deregister(&mut self.slot);
  }
}

impl Drop for AbortRegistration {
  #[inline]
  fn drop(&mut self) {
    self.deregister();
  }
}

#[cfg(not(target_arch = "wasm32"))]
struct TimerState {
  dur: Option<Duration>,
  deadline: Option<tokio::time::Instant>,
  expired_zero: bool,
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
  #[inline]
  pub(crate) fn new_checked(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, has_rt: bool) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let dur = if has_rt { boundary.into_iter().chain(rem).min() } else { None };
      let deadline = dur.and_then(|d| tokio::time::Instant::now().checked_add(d));
      Self { fut, abort: None, timer: TimerState { dur, deadline, expired_zero: dur == Some(Duration::ZERO) && rem == Some(Duration::ZERO), sleep: None, label, id } }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = (boundary, rem, label, id, has_rt);
      Self { fut, abort: None }
    }
  }
  #[inline]
  pub(crate) fn with_abort(mut self, abort: Option<AbortSignal>) -> Self {
    self.abort = abort.map(AbortRegistration::new);
    self
  }
  #[inline]
  fn finish_ready(&mut self, res: Result<T, SsrError>) -> Poll<Result<T, SsrError>> {
    if let Some(reg) = &mut self.abort {
      reg.deregister();
    }
    Poll::Ready(res)
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[cold]
  fn timeout_err(&mut self, dur: Duration) -> Poll<Result<T, SsrError>> {
    self.finish_ready(Err(SsrError::Timeout(format!("{} {} timeout ({}ms)", self.timer.label, self.timer.id, dur.as_millis()))))
  }
}

impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> Future for TimeoutFuture<F> {
  type Output = Result<T, SsrError>;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if self.abort.as_ref().is_some_and(AbortRegistration::is_aborted) {
      return Poll::Ready(Err(SsrError::Aborted));
    }
    #[cfg(not(target_arch = "wasm32"))]
    if self.timer.expired_zero {
      let dur = self.timer.dur.unwrap_or(Duration::ZERO);
      return self.timeout_err(dur);
    }
    if let Poll::Ready(v) = Pin::new(&mut self.fut).poll(cx) {
      return self.finish_ready(v);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(deadline) = self.timer.deadline
      && self.timer.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline))).as_mut().poll(cx).is_ready()
    {
      let dur = self.timer.dur.unwrap_or(Duration::ZERO);
      return self.timeout_err(dur);
    }
    if self.abort.as_mut().is_some_and(|reg| reg.poll_aborted(cx)) {
      return Poll::Ready(Err(SsrError::Aborted));
    }
    Poll::Pending
  }
}

pub(crate) async fn await_timeout<T, F: Future<Output = Result<T, SsrError>>>(
  fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, abort: Option<AbortSignal>,
) -> Result<T, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  let has_rt = (boundary.is_some() || rem.is_some()) && tokio::runtime::Handle::try_current().is_ok();
  #[cfg(target_arch = "wasm32")]
  let has_rt = false;
  TimeoutFuture::new_checked(std::pin::pin!(fut), boundary, rem, label, id, has_rt).with_abort(abort).await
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

impl StreamingMode {
  /// Returns [`StreamingMode::InOrder`] for HTML-limited search crawlers and social/link-preview bots,
  /// or [`StreamingMode::OutOfOrder`] for interactive browsers.
  #[inline]
  pub fn for_user_agent(user_agent: Option<&str>) -> Self {
    if user_agent.is_some_and(is_html_limited_bot) { Self::InOrder } else { Self::OutOfOrder }
  }
}

type HeaderEntry = (u64, bool, String, String);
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
}

impl Default for ResponseMetaState {
  fn default() -> Self {
    Self { status: None, headers: None, next_seq: 0, count: 0, bytes: 0, sealed: false, max_headers: DEFAULT_MAX_RESPONSE_HEADERS, max_header_bytes: DEFAULT_MAX_RESPONSE_HEADER_BYTES }
  }
}

impl ResponseMetaState {
  fn sorted_entries(&self) -> Vec<&HeaderEntry> {
    let mut flat = Vec::with_capacity(self.count);
    if let Some(map) = self.headers.as_deref() {
      for (_, entries) in map.values() {
        flat.extend(entries.iter());
      }
    }
    flat.sort_unstable_by_key(|e| e.0);
    flat
  }
}

impl PartialEq for ResponseMetaState {
  fn eq(&self, other: &Self) -> bool {
    (self.status, self.sealed, self.max_headers, self.max_header_bytes, self.count, self.bytes) == (other.status, other.sealed, other.max_headers, other.max_header_bytes, other.count, other.bytes)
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
    let (a, b) = if (Arc::as_ptr(&self.0) as usize) < (Arc::as_ptr(&other.0) as usize) { (&self.0, &other.0) } else { (&other.0, &self.0) };
    *lock(a) == *lock(b)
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
    let (drop_count, drop_bytes) = if replace { g.headers.as_deref().and_then(|m| m.get(low_key)).map_or((0, 0), |(b, es)| (es.len(), *b)) } else { (0, 0) };
    let (new_count, new_bytes) = (g.count.saturating_sub(drop_count).saturating_add(1), g.bytes.saturating_sub(drop_bytes).saturating_add(entry_bytes));
    if new_count > g.max_headers || new_bytes > g.max_header_bytes {
      return false;
    }
    let entry = (g.next_seq, replace, name, value);
    g.next_seq = g.next_seq.wrapping_add(1);
    let map = g.headers.get_or_insert_with(Default::default);
    if let Some((bts, entries)) = map.get_mut(low_key) {
      if replace {
        entries.clear();
        *bts = entry_bytes;
      } else {
        *bts = bts.saturating_add(entry_bytes);
      }
      entries.push(entry);
    } else {
      map.insert(low_key.to_owned(), (entry_bytes, vec![entry]));
    }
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

/// Generates a fresh 128-bit per-request CSP nonce on `wasm32` targets encoded as URL-safe base64 without padding.
///
/// Uses `std::collections::hash_map::RandomState` (which draws from WASI randomness on `wasm32-wasip2`/`wasm32-wasip1`)
/// combined with a monotonic counter so sequential requests never collide. Callers needing a custom host CSPRNG
/// can override this via [`RenderOptions::with_nonce_generator`].
#[cfg(target_arch = "wasm32")]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  use std::collections::hash_map::RandomState;
  use std::hash::BuildHasher;
  use std::sync::atomic::AtomicU64;

  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
  let mut bytes = [0u8; 16];
  let hi = RandomState::new().hash_one((seq, 0u8));
  let lo = RandomState::new().hash_one((seq, 1u8));
  bytes[..8].copy_from_slice(&hi.to_le_bytes());
  bytes[8..].copy_from_slice(&lo.to_le_bytes());
  Ok(URL_SAFE_NO_PAD.encode(bytes))
}

#[inline]
pub(crate) fn is_valid_csp_nonce(nonce: &str) -> bool {
  let b = nonce.as_bytes();
  let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
  pad <= 2 && pad < b.len() && b[..b.len() - pad].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_'))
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
pub(crate) type ErrorObserver = Arc<dyn Fn(&SsrError) + Send + Sync>;
pub(crate) type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;
pub(crate) type NonceGenerator = Arc<dyn Fn() -> Result<String, SsrError> + Send + Sync>;

#[derive(Clone)]
pub struct RenderOptions {
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
  pub nonce_generator: Option<NonceGenerator>,
  pub error_mode: ErrorMode,
  pub streaming_mode: StreamingMode,
  pub boundary_timeout: Option<Duration>,
  pub shell_timeout: Option<Duration>,
  pub render_timeout: Option<Duration>,
  pub max_output_bytes: Option<usize>,
  pub max_suspense_boundaries: Option<usize>,
  pub error_fallback: Option<ErrorFallback>,
  pub on_error: Option<ErrorObserver>,
  pub on_shell_ready: Option<LifecycleObserver>,
  pub on_shell_error: Option<ErrorObserver>,
  pub on_all_ready: Option<LifecycleObserver>,
  pub abort_signal: Option<AbortSignal>,
  pub response: ResponseMeta,
  pub emit_link_headers: bool,
  pub bootstrap_scripts: Vec<String>,
  pub bootstrap_modules: Vec<String>,
}

impl fmt::Debug for RenderOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RenderOptions")
      .field("nonce", &self.nonce)
      .field("nonce_policy", &self.nonce_policy)
      .field("nonce_generator", &self.nonce_generator.as_ref().map(|_| "<fn>"))
      .field("error_mode", &self.error_mode)
      .field("streaming_mode", &self.streaming_mode)
      .field("boundary_timeout", &self.boundary_timeout)
      .field("shell_timeout", &self.shell_timeout)
      .field("render_timeout", &self.render_timeout)
      .field("max_output_bytes", &self.max_output_bytes)
      .field("max_suspense_boundaries", &self.max_suspense_boundaries)
      .field("error_fallback", &self.error_fallback.as_ref().map(|_| "<fn>"))
      .field("on_error", &self.on_error.as_ref().map(|_| "<fn>"))
      .field("on_shell_ready", &self.on_shell_ready.as_ref().map(|_| "<fn>"))
      .field("on_shell_error", &self.on_shell_error.as_ref().map(|_| "<fn>"))
      .field("on_all_ready", &self.on_all_ready.as_ref().map(|_| "<fn>"))
      .field("abort_signal", &self.abort_signal)
      .field("response", &self.response)
      .field("emit_link_headers", &self.emit_link_headers)
      .field("bootstrap_scripts", &self.bootstrap_scripts)
      .field("bootstrap_modules", &self.bootstrap_modules)
      .finish()
  }
}

impl Default for RenderOptions {
  fn default() -> Self {
    Self {
      nonce: None,
      nonce_policy: NoncePolicy::PerRequest,
      nonce_generator: None,
      error_mode: ErrorMode::Fallback,
      streaming_mode: StreamingMode::OutOfOrder,
      boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
      shell_timeout: None,
      render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
      max_output_bytes: Some(DEFAULT_MAX_OUTPUT_BYTES),
      max_suspense_boundaries: Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES),
      error_fallback: None,
      on_error: None,
      on_shell_ready: None,
      on_shell_error: None,
      on_all_ready: None,
      abort_signal: None,
      response: ResponseMeta::new(),
      emit_link_headers: true,
      bootstrap_scripts: Vec::new(),
      bootstrap_modules: Vec::new(),
    }
  }
}

macro_rules! opt_setters {
  ($($f:ident($field:ident: $t:ty => $e:expr)),* $(,)?) => {
    $(pub fn $f(mut self, $field: $t) -> Self { self.$field = $e; self })*
  };
}

macro_rules! opt_notifiers {
  ($($f:ident($field:ident $(, $arg:ident: $t:ty)*)),* $(,)?) => {
    $(#[inline] pub fn $f(&self $(, $arg: $t)*) { if let Some(cb) = &self.$field { cb($($arg),*); } })*
  };
}

impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_setters!(
    with_nonce(nonce: impl Into<String> => Some(nonce.into())),
    with_nonce_policy(nonce_policy: NoncePolicy => nonce_policy),
    with_nonce_generator(nonce_generator: impl Fn() -> Result<String, SsrError> + Send + Sync + 'static => Some(Arc::new(nonce_generator))),
    with_error_mode(error_mode: ErrorMode => error_mode),
    with_streaming_mode(streaming_mode: StreamingMode => streaming_mode),
    with_boundary_timeout(boundary_timeout: Option<Duration> => boundary_timeout),
    with_shell_timeout(shell_timeout: Option<Duration> => shell_timeout),
    with_render_timeout(render_timeout: Option<Duration> => render_timeout),
    with_max_output_bytes(max_output_bytes: Option<usize> => max_output_bytes),
    with_max_suspense_boundaries(max_suspense_boundaries: Option<usize> => max_suspense_boundaries),
    with_abort_signal(abort_signal: AbortSignal => Some(abort_signal)),
    with_response_meta(response: ResponseMeta => response),
    with_emit_link_headers(emit_link_headers: bool => emit_link_headers),
    with_bootstrap_scripts(bootstrap_scripts: impl IntoIterator<Item = impl Into<String>> => bootstrap_scripts.into_iter().map(Into::into).collect()),
    with_bootstrap_modules(bootstrap_modules: impl IntoIterator<Item = impl Into<String>> => bootstrap_modules.into_iter().map(Into::into).collect()),
    with_error_fallback(error_fallback: impl Fn(&SsrError) -> String + Send + Sync + 'static => Some(Arc::new(error_fallback))),
    with_on_error(on_error: impl Fn(&SsrError) + Send + Sync + 'static => Some(Arc::new(on_error))),
    with_on_shell_ready(on_shell_ready: impl Fn() + Send + Sync + 'static => Some(Arc::new(on_shell_ready))),
    with_on_shell_error(on_shell_error: impl Fn(&SsrError) + Send + Sync + 'static => Some(Arc::new(on_shell_error))),
    with_on_all_ready(on_all_ready: impl Fn() + Send + Sync + 'static => Some(Arc::new(on_all_ready))),
  );
  opt_notifiers!(notify_error(on_error, err: &SsrError), notify_shell_ready(on_shell_ready), notify_shell_error(on_shell_error, err: &SsrError), notify_all_ready(on_all_ready),);
  /// Awaits a single boundary future honoring `boundary_timeout`, `render_timeout`, and `abort_signal`.
  pub async fn await_boundary<T, F: Future<Output = Result<T, SsrError>>>(&self, fut: F) -> Result<T, SsrError> {
    await_timeout(fut, self.boundary_timeout, self.render_timeout, "boundary", 0, self.abort_signal.clone()).await
  }
  /// Switches `streaming_mode` to [`StreamingMode::InOrder`] when `user_agent` identifies
  /// an HTML-limited search crawler or social/link-preview bot, preserving the configured
  /// `streaming_mode` otherwise.
  pub fn with_user_agent(mut self, user_agent: Option<&str>) -> Self {
    self.streaming_mode = self.resolve_streaming_mode(user_agent);
    self
  }
  /// Resolves the effective [`StreamingMode`] for a request `User-Agent`, switching HTML-limited
  /// crawlers and link-preview bots to [`StreamingMode::InOrder`].
  #[inline]
  pub fn resolve_streaming_mode(&self, user_agent: Option<&str>) -> StreamingMode {
    if user_agent.is_some_and(is_html_limited_bot) { StreamingMode::InOrder } else { self.streaming_mode }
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
  pub fn try_for_request_with<F: FnOnce() -> Result<String, SsrError>>(&self, gen_nonce: F) -> Result<Self, SsrError> {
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
    if let Some(generator) = &self.nonce_generator {
      return self.try_for_request_with(|| generator());
    }
    self.try_for_request_with(try_generate_csp_nonce)
  }
  pub fn for_request(&self) -> Self {
    self.try_for_request().unwrap_or_else(|_| {
      let mut copy = self.clone();
      copy.response = ResponseMeta::new();
      copy.nonce = None;
      copy
    })
  }
}
