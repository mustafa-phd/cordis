use crate::{
  error::SsrError,
  http::{ascii_lower_stack, is_html_limited_bot, is_protocol_relative, is_valid_http_field_value, is_valid_http_token},
};
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cordis_integrity::InlineMap;
use serde::Deserialize;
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorMode {
  #[default]
  #[serde(alias = "Fallback")]
  Fallback,
  #[serde(alias = "Strict")]
  Strict,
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
    flat.sort_unstable_by_key(|e| e.0);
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
    let entry = (self.next_seq, replace, name, value);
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
      && self.sorted_entries().into_iter().zip(o.sorted_entries()).all(|(&(_, r1, ref k1, ref v1), &(_, r2, ref k2, ref v2))| (r1, k1, v1) == (r2, k2, v2))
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
    (g.late_redirect.take(), std::mem::take(&mut g.late_not_found))
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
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
    lock(&self.0.state).sorted_entries().into_iter().map(|(_, _, k, v)| (k.clone(), v.clone())).collect()
  }
  pub fn header_values(&self, name: &str) -> Vec<String> {
    let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
    let Some(low_key) = ascii_lower_stack(name, &mut low_buf) else { return Vec::new() };
    lock(&self.0.state).headers.as_deref().and_then(|m| m.get(low_key)).map_or_else(Vec::new, |(_, es)| es.iter().map(|(_, _, _, v)| v.clone()).collect())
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
      g.late_redirect = Some(loc);
      self.0.has_late.store(true, Ordering::Release);
      return false;
    }
    g.try_set_header("location".into(), loc, true) && {
      g.status = Some(status);
      true
    }
  }
  pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
    let ops: Vec<_> = lock(&self.0.state).sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.clone(), v.clone())).collect();
    ops.iter().for_each(|(r, k, v)| if *r { set(k, v) } else { append(k, v) });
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
mod csprng {
  use super::{SsrError, URL_SAFE_NO_PAD};
  use base64::Engine as _;
  use std::{cell::RefCell, format, prelude::v1::*, thread_local};
  use zeroize::Zeroize as _;

  const NONCE_BYTES: usize = 16;
  const BUF_LEN: usize = 30 * NONCE_BYTES; // 32 key bytes + 480 output bytes = 8 ChaCha20 blocks

  struct State {
    seeded: bool,
    #[cfg(not(target_arch = "wasm32"))]
    pid: u32,
    key: [u8; 32],
    buf: [u8; BUF_LEN],
    pos: usize,
  }
  impl Default for State {
    fn default() -> Self {
      Self {
        seeded: false,
        #[cfg(not(target_arch = "wasm32"))]
        pid: 0,
        key: [0; 32],
        buf: [0; BUF_LEN],
        pos: BUF_LEN,
      }
    }
  }
  impl zeroize::Zeroize for State {
    fn zeroize(&mut self) {
      self.key.zeroize();
      self.buf.zeroize();
      self.seeded = false;
      self.pos = BUF_LEN;
    }
  }
  impl zeroize::ZeroizeOnDrop for State {}
  impl Drop for State {
    fn drop(&mut self) {
      self.zeroize();
    }
  }
  #[inline(always)]
  fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
  }
  fn chacha20_block(key: &[u8; 32], ctr: u32) -> [u8; 64] {
    let mut st = [
      0x6170_7865,
      0x3320_646e,
      0x7962_2d32,
      0x6b20_6574,
      u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
      u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
      u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
      u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
      u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
      u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
      u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
      u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
      ctr,
      0,
      0,
      0,
    ];
    let mut orig = st;
    for _ in 0..10 {
      qr(&mut st, 0, 4, 8, 12);
      qr(&mut st, 1, 5, 9, 13);
      qr(&mut st, 2, 6, 10, 14);
      qr(&mut st, 3, 7, 11, 15);
      qr(&mut st, 0, 5, 10, 15);
      qr(&mut st, 1, 6, 11, 12);
      qr(&mut st, 2, 7, 8, 13);
      qr(&mut st, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for (i, (&a, &b)) in st.iter().zip(&orig).enumerate() {
      out[i * 4..i * 4 + 4].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
    }
    st.zeroize();
    orig.zeroize();
    out
  }
  impl State {
    #[cold]
    fn refill(&mut self, #[cfg(not(target_arch = "wasm32"))] current_pid: u32) -> Result<(), SsrError> {
      #[cfg(not(target_arch = "wasm32"))]
      if current_pid != self.pid {
        self.seeded = false;
        self.pos = BUF_LEN;
        self.key.zeroize();
        self.buf.zeroize();
      }
      if !self.seeded {
        getrandom::fill(&mut self.key).map_err(|e| SsrError::from(format!("OS CSPRNG failed: {e}")))?;
        self.seeded = true;
        #[cfg(not(target_arch = "wasm32"))]
        {
          self.pid = current_pid;
        }
      }
      let mut b0 = chacha20_block(&self.key, 0);
      let mut next_key = [0u8; 32];
      next_key.copy_from_slice(&b0[..32]);
      self.buf[..32].copy_from_slice(&b0[32..]);
      b0.zeroize();
      for i in 1u32..8 {
        let mut blk = chacha20_block(&self.key, i);
        let off = 32 + (i as usize - 1) * 64;
        self.buf[off..off + 64].copy_from_slice(&blk);
        blk.zeroize();
      }
      self.key = next_key;
      next_key.zeroize();
      self.pos = 0;
      Ok(())
    }
    #[inline]
    fn next_nonce_for_pid(&mut self, #[cfg(not(target_arch = "wasm32"))] current_pid: u32) -> Result<String, SsrError> {
      #[cfg(not(target_arch = "wasm32"))]
      let needs_refill = self.pos >= BUF_LEN || current_pid != self.pid;
      #[cfg(target_arch = "wasm32")]
      let needs_refill = self.pos >= BUF_LEN;
      if needs_refill {
        self.refill(
          #[cfg(not(target_arch = "wasm32"))]
          current_pid,
        )?;
      }
      let start = self.pos;
      self.pos = start + NONCE_BYTES;
      let mut out = String::with_capacity(22);
      URL_SAFE_NO_PAD.encode_string(&self.buf[start..self.pos], &mut out);
      self.buf[start..self.pos].zeroize();
      Ok(out)
    }
    #[inline]
    fn next_nonce(&mut self) -> Result<String, SsrError> {
      self.next_nonce_for_pid(
        #[cfg(not(target_arch = "wasm32"))]
        std::process::id(),
      )
    }
  }
  thread_local! {
    static RNG: RefCell<State> = RefCell::new(State::default());
  }
  pub(super) fn try_generate() -> Result<String, SsrError> {
    RNG.with(|cell| cell.borrow_mut().next_nonce())
  }

  #[cfg(test)]
  mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pid_change_discards_cached_buffer_and_reseeds() {
      // Seed a parent state and consume one nonce so pos < BUF_LEN with 29 cached nonces remaining.
      let mut parent = State::default();
      let _first = parent.next_nonce_for_pid(1001).expect("initial seed");
      assert!(parent.seeded);
      assert_eq!(parent.pid, 1001);
      assert_eq!(parent.pos, NONCE_BYTES);

      // Simulate a forked child inheriting the exact pre-fork State (key, buf, pos, pid).
      let mut child = State { seeded: parent.seeded, pid: parent.pid, key: parent.key, buf: parent.buf, pos: parent.pos };
      let cached_next = URL_SAFE_NO_PAD.encode(&parent.buf[parent.pos..parent.pos + NONCE_BYTES]);

      // Parent with unchanged PID consumes the cached slot deterministically.
      let parent_next = parent.next_nonce_for_pid(1001).expect("parent next");
      assert_eq!(parent_next, cached_next);
      assert_eq!(parent.pos, 2 * NONCE_BYTES);

      // Child with new PID must immediately discard the cached buffer, reseed from OS CSPRNG,
      // reset pos to 0 -> NONCE_BYTES, update pid, and emit a distinct nonce.
      let child_next = child.next_nonce_for_pid(1002).expect("child reseed");
      assert_eq!(child.pid, 1002);
      assert_eq!(child.pos, NONCE_BYTES);
      assert_ne!(child_next, parent_next, "forked child must not emit parent's cached nonce");
      assert_ne!(child.key, parent.key, "forked child must reseed ChaCha20 key");
    }

    #[test]
    fn drop_zeroizes_key_and_buf() {
      const fn assert_zeroize_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>() {}
      assert_zeroize_on_drop::<State>();
      assert!(std::mem::needs_drop::<State>());

      let mut state = State::default();
      let _ = state.next_nonce().expect("seed");
      assert!(state.key.iter().any(|&b| b != 0));
      assert!(state.buf[state.pos..].iter().any(|&b| b != 0));

      state.zeroize();
      assert!(state.key.iter().all(|&b| b == 0));
      assert!(state.buf.iter().all(|&b| b == 0));
      assert!(!state.seeded);
      assert_eq!(state.pos, BUF_LEN);
    }
  }
}
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  csprng::try_generate()
}
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  Err(SsrError::from("non-WASI wasm32 has no OS CSPRNG; supply a nonce generator via RenderOptions::with_nonce_generator or RenderOptions::try_for_request_with, or set NoncePolicy::Disabled"))
}
fn is_safe_redirect_location(loc: &str) -> bool {
  let trimmed = loc.trim_start_matches(|c: char| (c as u32) <= 0x20);
  if trimmed.is_empty() || is_protocol_relative(trimmed) || trimmed.starts_with('\\') {
    return false;
  }
  if let Some(colon) = trimmed.as_bytes().iter().position(|&c| matches!(c, b':' | b'/' | b'?' | b'#')).filter(|&i| trimmed.as_bytes()[i] == b':') {
    let scheme = &trimmed[..colon];
    return (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) && trimmed[colon..].starts_with("://");
  }
  true
}
pub fn is_valid_csp_nonce(nonce: &str) -> bool {
  let b = nonce.as_bytes();
  let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
  pad <= 2 && pad < b.len() && b[..b.len() - pad].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_'))
}
pub(crate) fn is_valid_identifier_prefix(prefix: &str) -> bool {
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
type ErrorObserver = DebugFn<dyn Fn(&SsrError) + Send + Sync>;
type LifecycleObserver = DebugFn<dyn Fn() + Send + Sync>;
type NonceGenerator = DebugFn<dyn Fn() -> Result<String, SsrError> + Send + Sync>;
#[derive(Clone, Debug)]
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
  pub identifier_prefix: Option<String>,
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
      identifier_prefix: None,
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
  (iter_str $( $m:ident : $f:ident ),* $(,)?) => {
    $( pub fn $m(mut self, v: impl IntoIterator<Item = impl Into<String>>) -> Self { self.$f = v.into_iter().map(Into::into).collect(); self } )*
  };
  (cb $( $m:ident : $f:ident : $t:ty ),* $(,)?) => {
    $( pub fn $m(mut self, v: $t) -> Self { self.$f = Some(DebugFn(Arc::new(v))); self } )*
  };
  (notify $( $m:ident : $f:ident ( $( $a:ident : $at:ty ),* ) ),* $(,)?) => {
    $( #[inline] pub fn $m(&self $(, $a: $at )*) { if let Some(cb) = &self.$f { cb($( $a ),*); } } )*
  };
}
impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  #[inline]
  pub fn has_bootstrap(&self) -> bool {
    self.bootstrap_script_content.as_deref().is_some_and(|s| !s.is_empty()) || !self.bootstrap_scripts.is_empty() || !self.bootstrap_modules.is_empty()
  }
  #[inline]
  pub fn validate_nonce(&self) -> Result<Option<&str>, SsrError> {
    require_script_nonce(self.nonce.as_deref(), self.nonce_policy)
  }
  opt_builders!(set
    with_nonce_policy: nonce_policy: NoncePolicy,
    with_error_mode: error_mode: ErrorMode,
    with_streaming_mode: streaming_mode: StreamingMode,
    with_boundary_timeout: boundary_timeout: Option<Duration>,
    with_shell_timeout: shell_timeout: Option<Duration>,
    with_render_timeout: render_timeout: Option<Duration>,
    with_max_output_bytes: max_output_bytes: Option<usize>,
    with_max_suspense_boundaries: max_suspense_boundaries: Option<usize>,
    with_response_meta: response: ResponseMeta,
    with_emit_link_headers: emit_link_headers: bool,
  );
  opt_builders!(some
    with_nonce: nonce: impl Into<String>,
    with_abort_signal: abort_signal: AbortSignal,
    with_bootstrap_script_content: bootstrap_script_content: impl Into<String>,
    with_identifier_prefix: identifier_prefix: impl Into<String>,
  );
  opt_builders!(iter_str
    with_bootstrap_scripts: bootstrap_scripts,
    with_bootstrap_modules: bootstrap_modules,
  );
  opt_builders!(cb
    with_nonce_generator: nonce_generator: impl Fn() -> Result<String, SsrError> + Send + Sync + 'static,
    with_error_fallback: error_fallback: impl Fn(&SsrError) -> String + Send + Sync + 'static,
    with_on_error: on_error: impl Fn(&SsrError) + Send + Sync + 'static,
    with_on_shell_ready: on_shell_ready: impl Fn() + Send + Sync + 'static,
    with_on_shell_error: on_shell_error: impl Fn(&SsrError) + Send + Sync + 'static,
    with_on_all_ready: on_all_ready: impl Fn() + Send + Sync + 'static,
  );
  opt_builders!(notify
    notify_error: on_error(err: &SsrError),
    notify_shell_ready: on_shell_ready(),
    notify_shell_error: on_shell_error(err: &SsrError),
    notify_all_ready: on_all_ready(),
  );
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
  pub fn apply_response_headers(&self, mut set_status: impl FnMut(u16), mut has_header: impl FnMut(&str) -> bool, mut set_header: impl FnMut(&str, &str), mut append_header: impl FnMut(&str, &str)) {
    if let Some(status) = self.response.status() {
      set_status(status);
    }
    self.response.apply_headers(&mut set_header, &mut append_header);
    self.response.seal();
    if !has_header("content-security-policy") {
      if let Some(nonce) = self.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)) {
        set_header("content-security-policy", &format!("script-src 'nonce-{nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'"));
      } else if self.nonce_policy == NoncePolicy::PerRequest {
        set_header("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'");
      }
    }
    [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")]
      .into_iter()
      .filter(|(k, _)| !has_header(k))
      .for_each(|(k, v)| set_header(k, v));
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
