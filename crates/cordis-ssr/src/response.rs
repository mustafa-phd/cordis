use crate::{
  error::SsrError,
  http::{is_html_limited_bot, is_valid_http_field_value, is_valid_http_token},
};
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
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
}
impl From<AbortSignal> for AbortRegistration {
  fn from(signal: AbortSignal) -> Self {
    Self { signal, slot: None }
  }
}
impl AbortRegistration {
  pub(crate) fn poll_aborted(&mut self, cx: Option<&mut Context<'_>>) -> bool {
    self.signal.is_aborted()
      || cx.is_some_and(|cx| {
        let mut wakers = lock(&self.signal.0.wakers);
        self.signal.is_aborted() || {
          wakers.register(&mut self.slot, cx.waker());
          false
        }
      })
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
type TimerState = (Option<Duration>, Option<tokio::time::Instant>, bool, Option<Pin<Box<tokio::time::Sleep>>>, &'static str, u64);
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
      let dur = if has_rt { boundary.into_iter().chain(rem).min() } else { None };
      Self { fut, abort, timer: (dur, dur.and_then(|d| tokio::time::Instant::now().checked_add(d)), dur == Some(Duration::ZERO) && rem == Some(Duration::ZERO), None, label, id) }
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
    Poll::Ready(Err(SsrError::Timeout(format!("{} {} timeout ({}ms)", self.timer.4, self.timer.5, self.timer.0.unwrap_or(Duration::ZERO).as_millis()))))
  }
}
impl<T, F: Future<Output = Result<T, SsrError>> + Unpin> Future for TimeoutFuture<F> {
  type Output = Result<T, SsrError>;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if self.abort.as_mut().is_some_and(|r| r.poll_aborted(None)) {
      return Poll::Ready(Err(SsrError::Aborted));
    }
    #[cfg(not(target_arch = "wasm32"))]
    if self.timer.2 {
      return self.timeout_err();
    }
    if let Poll::Ready(v) = Pin::new(&mut self.fut).poll(cx) {
      self.abort = None;
      return Poll::Ready(v);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(deadline) = self.timer.1
      && self.timer.3.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline))).as_mut().poll(cx).is_ready()
    {
      return self.timeout_err();
    }
    if self.abort.as_mut().is_some_and(|reg| reg.poll_aborted(Some(cx))) { Poll::Ready(Err(SsrError::Aborted)) } else { Poll::Pending }
  }
}
pub(crate) async fn await_timeout<T, F: Future<Output = Result<T, SsrError>>>(
  fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &'static str, id: u64, abort: Option<AbortSignal>,
) -> Result<T, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  let has_rt = (boundary.is_some() || rem.is_some()) && tokio::runtime::Handle::try_current().is_ok();
  #[cfg(target_arch = "wasm32")]
  let has_rt = false;
  TimeoutFuture::new_checked(std::pin::pin!(fut), boundary, rem, label, id, has_rt, abort).await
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
      map.values().for_each(|(_, es)| flat.extend(es));
    }
    flat.sort_unstable_by_key(|e| e.0);
    flat
  }
}
impl PartialEq for ResponseMetaState {
  fn eq(&self, o: &Self) -> bool {
    (self.status, self.sealed, self.max_headers, self.max_header_bytes, self.count, self.bytes) == (o.status, o.sealed, o.max_headers, o.max_header_bytes, o.count, o.bytes)
      && self.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())).eq(o.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())))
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
    Arc::ptr_eq(&self.0, &other.0) || {
      let (a, b) = if (Arc::as_ptr(&self.0) as usize) < (Arc::as_ptr(&other.0) as usize) { (&self.0, &other.0) } else { (&other.0, &self.0) };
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
    Self(Arc::new(Mutex::new(ResponseMetaState { max_headers, max_header_bytes, ..ResponseMetaState::default() })))
  }
  pub fn set_status(&self, status: u16) -> bool {
    (100..=599).contains(&status)
      && self.try_mutate(|g| {
        g.status = Some(status);
        true
      })
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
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
  fn try_mutate(&self, f: impl FnOnce(&mut ResponseMetaState) -> bool) -> bool {
    let mut g = lock(&self.0);
    !g.sealed && f(&mut g)
  }
  fn try_set_header_locked(g: &mut ResponseMetaState, name: String, value: String, replace: bool) -> bool {
    if name.len() > DEFAULT_MAX_HEADER_NAME_BYTES {
      return false;
    }
    let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
    low_buf.iter_mut().zip(name.as_bytes()).for_each(|(d, &b)| *d = b.to_ascii_lowercase());
    let Ok(low_key) = std::str::from_utf8(&low_buf[..name.len()]) else { return false };
    let entry_bytes = name.len().saturating_add(value.len());
    let (dc, db) = if replace { g.headers.as_deref().and_then(|m| m.get(low_key)).map_or((0, 0), |(b, es)| (es.len(), *b)) } else { (0, 0) };
    let (nc, nb) = (g.count.saturating_sub(dc).saturating_add(1), g.bytes.saturating_sub(db).saturating_add(entry_bytes));
    if nc > g.max_headers || nb > g.max_header_bytes {
      return false;
    }
    let entry = (g.next_seq, replace, name, value);
    g.next_seq = g.next_seq.wrapping_add(1);
    let map = g.headers.get_or_insert_with(Default::default);
    if let Some((bts, es)) = map.get_mut(low_key) {
      if replace {
        es.clear();
      }
      *bts = if replace { entry_bytes } else { bts.saturating_add(entry_bytes) };
      es.push(entry);
    } else {
      map.insert(low_key.to_owned(), (entry_bytes, vec![entry]));
    }
    (g.count, g.bytes) = (nc, nb);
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
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    let loc = location.into();
    (300..=399).contains(&status)
      && loc.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
      && is_valid_http_field_value(&loc)
      && self.try_mutate(|g| {
        Self::try_set_header_locked(g, "location".into(), loc, true) && {
          g.status = Some(status);
          true
        }
      })
  }
  pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
    let ops: Vec<_> = lock(&self.0).sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.clone(), v.clone())).collect();
    ops.iter().for_each(|(r, k, v)| if *r { set(k, v) } else { append(k, v) });
  }
}
/// Controls how [`RenderOptions::for_request`] populates per-request CSP nonces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoncePolicy {
  #[default]
  PerRequest,
  Disabled,
}
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  let mut bytes = [0u8; 16];
  getrandom::fill(&mut bytes).map_err(|e| SsrError::Deferred(format!("OS CSPRNG failed: {e}")))?;
  Ok(URL_SAFE_NO_PAD.encode(bytes))
}
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  Err(SsrError::Deferred(
    "non-WASI wasm32 has no OS CSPRNG; supply a nonce generator via RenderOptions::with_nonce_generator or RenderOptions::try_for_request_with, or set NoncePolicy::Disabled".into(),
  ))
}
fn is_valid_csp_nonce(nonce: &str) -> bool {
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
type ErrorFallback = Arc<dyn Fn(&SsrError) -> String + Send + Sync>;
type ErrorObserver = Arc<dyn Fn(&SsrError) + Send + Sync>;
type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;
type NonceGenerator = Arc<dyn Fn() -> Result<String, SsrError> + Send + Sync>;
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
  pub bootstrap_script_content: Option<String>,
  pub bootstrap_scripts: Vec<String>,
  pub bootstrap_modules: Vec<String>,
}
impl fmt::Debug for RenderOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let fn_opt = |b: bool| b.then_some("<fn>");
    f.debug_struct("RenderOptions")
      .field("nonce", &self.nonce)
      .field("nonce_policy", &self.nonce_policy)
      .field("error_mode", &self.error_mode)
      .field("streaming_mode", &self.streaming_mode)
      .field("boundary_timeout", &self.boundary_timeout)
      .field("shell_timeout", &self.shell_timeout)
      .field("render_timeout", &self.render_timeout)
      .field("max_output_bytes", &self.max_output_bytes)
      .field("max_suspense_boundaries", &self.max_suspense_boundaries)
      .field("abort_signal", &self.abort_signal)
      .field("response", &self.response)
      .field("emit_link_headers", &self.emit_link_headers)
      .field("bootstrap_script_content", &self.bootstrap_script_content)
      .field("bootstrap_scripts", &self.bootstrap_scripts)
      .field("bootstrap_modules", &self.bootstrap_modules)
      .field("nonce_generator", &fn_opt(self.nonce_generator.is_some()))
      .field("error_fallback", &fn_opt(self.error_fallback.is_some()))
      .field("on_error", &fn_opt(self.on_error.is_some()))
      .field("on_shell_ready", &fn_opt(self.on_shell_ready.is_some()))
      .field("on_shell_error", &fn_opt(self.on_shell_error.is_some()))
      .field("on_all_ready", &fn_opt(self.on_all_ready.is_some()))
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
      bootstrap_script_content: None,
      bootstrap_scripts: Vec::new(),
      bootstrap_modules: Vec::new(),
    }
  }
}
impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
    self.nonce = Some(nonce.into());
    self
  }
  pub fn with_nonce_policy(mut self, nonce_policy: NoncePolicy) -> Self {
    self.nonce_policy = nonce_policy;
    self
  }
  pub fn with_nonce_generator(mut self, nonce_generator: impl Fn() -> Result<String, SsrError> + Send + Sync + 'static) -> Self {
    self.nonce_generator = Some(Arc::new(nonce_generator));
    self
  }
  pub fn with_error_mode(mut self, error_mode: ErrorMode) -> Self {
    self.error_mode = error_mode;
    self
  }
  pub fn with_streaming_mode(mut self, streaming_mode: StreamingMode) -> Self {
    self.streaming_mode = streaming_mode;
    self
  }
  pub fn with_boundary_timeout(mut self, boundary_timeout: Option<Duration>) -> Self {
    self.boundary_timeout = boundary_timeout;
    self
  }
  pub fn with_shell_timeout(mut self, shell_timeout: Option<Duration>) -> Self {
    self.shell_timeout = shell_timeout;
    self
  }
  pub fn with_render_timeout(mut self, render_timeout: Option<Duration>) -> Self {
    self.render_timeout = render_timeout;
    self
  }
  pub fn with_max_output_bytes(mut self, max_output_bytes: Option<usize>) -> Self {
    self.max_output_bytes = max_output_bytes;
    self
  }
  pub fn with_max_suspense_boundaries(mut self, max_suspense_boundaries: Option<usize>) -> Self {
    self.max_suspense_boundaries = max_suspense_boundaries;
    self
  }
  pub fn with_abort_signal(mut self, abort_signal: AbortSignal) -> Self {
    self.abort_signal = Some(abort_signal);
    self
  }
  pub fn with_response_meta(mut self, response: ResponseMeta) -> Self {
    self.response = response;
    self
  }
  pub fn with_emit_link_headers(mut self, emit_link_headers: bool) -> Self {
    self.emit_link_headers = emit_link_headers;
    self
  }
  pub fn with_bootstrap_script_content(mut self, content: impl Into<String>) -> Self {
    self.bootstrap_script_content = Some(content.into());
    self
  }
  pub fn with_bootstrap_scripts(mut self, bootstrap_scripts: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.bootstrap_scripts = bootstrap_scripts.into_iter().map(Into::into).collect();
    self
  }
  pub fn with_bootstrap_modules(mut self, bootstrap_modules: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.bootstrap_modules = bootstrap_modules.into_iter().map(Into::into).collect();
    self
  }
  pub fn with_error_fallback(mut self, error_fallback: impl Fn(&SsrError) -> String + Send + Sync + 'static) -> Self {
    self.error_fallback = Some(Arc::new(error_fallback));
    self
  }
  pub fn with_on_error(mut self, on_error: impl Fn(&SsrError) + Send + Sync + 'static) -> Self {
    self.on_error = Some(Arc::new(on_error));
    self
  }
  pub fn with_on_shell_ready(mut self, on_shell_ready: impl Fn() + Send + Sync + 'static) -> Self {
    self.on_shell_ready = Some(Arc::new(on_shell_ready));
    self
  }
  pub fn with_on_shell_error(mut self, on_shell_error: impl Fn(&SsrError) + Send + Sync + 'static) -> Self {
    self.on_shell_error = Some(Arc::new(on_shell_error));
    self
  }
  pub fn with_on_all_ready(mut self, on_all_ready: impl Fn() + Send + Sync + 'static) -> Self {
    self.on_all_ready = Some(Arc::new(on_all_ready));
    self
  }
  #[inline]
  pub fn notify_error(&self, err: &SsrError) {
    if let Some(cb) = &self.on_error {
      cb(err);
    }
  }
  #[inline]
  pub fn notify_shell_ready(&self) {
    if let Some(cb) = &self.on_shell_ready {
      cb();
    }
  }
  #[inline]
  pub fn notify_shell_error(&self, err: &SsrError) {
    if let Some(cb) = &self.on_shell_error {
      cb(err);
    }
  }
  #[inline]
  pub fn notify_all_ready(&self) {
    if let Some(cb) = &self.on_all_ready {
      cb();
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
    if let Some(g) = &self.nonce_generator { self.try_for_request_with(|| g()) } else { self.try_for_request_with(try_generate_csp_nonce) }
  }
  pub fn for_request(&self) -> Self {
    self.try_for_request().unwrap_or_else(|_| Self { response: ResponseMeta::new(), nonce: None, ..self.clone() })
  }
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
    [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")]
      .into_iter()
      .filter(|(k, _)| !has_header(k))
      .for_each(|(k, v)| set_header(k, v));
  }
  pub fn try_for_request_with<F: FnOnce() -> Result<String, SsrError>>(&self, gen_nonce: F) -> Result<Self, SsrError> {
    let nonce = match self.nonce_policy {
      NoncePolicy::Disabled => None,
      NoncePolicy::PerRequest => match gen_nonce()? {
        n if is_valid_csp_nonce(&n) => Some(n),
        n => return Err(SsrError::Deferred(if n.is_empty() { "CSP nonce generator returned empty nonce" } else { "CSP nonce generator returned invalid nonce" }.into())),
      },
    };
    Ok(Self { response: ResponseMeta::new(), nonce, ..self.clone() })
  }
}
