#[cfg(not(target_arch = "wasm32"))]
use super::Upgraded;
use super::{BoxByteStream, HttpRequestMeta, HttpTiming, HttpVersion, TrailersFuture};
use crate::{error::HttpError, headers::HttpHeaders, security::TlsInfo, url::from_postcard_bytes};
use bytes::{Bytes, BytesMut};
use futures_util::stream::{self, Stream, StreamExt};
use serde::de::DeserializeOwned;
use std::{
  borrow::Cow,
  fmt,
  future::Future,
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
};
#[cfg(not(target_arch = "wasm32"))]
use std::{sync::atomic::AtomicU64, time::Duration};

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) struct StreamingTimingState {
  start: std::time::Instant,
  completed_total_ns: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
impl StreamingTimingState {
  pub(crate) fn new(start: std::time::Instant) -> Arc<Self> {
    Arc::new(Self { start, completed_total_ns: AtomicU64::new(0) })
  }

  #[inline]
  pub(crate) fn mark_completed(&self) {
    let ns = self.start.elapsed().as_nanos().clamp(1, u128::from(u64::MAX)) as u64;
    let _ = self.completed_total_ns.compare_exchange(0, ns, Ordering::AcqRel, Ordering::Acquire);
  }

  #[inline]
  pub(crate) fn completed_total(&self) -> Option<Duration> {
    let ns = self.completed_total_ns.load(Ordering::Acquire);
    (ns > 0).then(|| Duration::from_nanos(ns))
  }
}

#[cfg(feature = "json")]
fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  serde_json::from_slice(b).map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")))
}

enum BodyInner {
  Empty,
  Buffered(Bytes),
  Stream(BoxByteStream),
  ReadyStream(BoxByteStream),
}

pub(crate) enum TrailersSlot {
  None,
  #[cfg(not(target_arch = "wasm32"))]
  Ready(Option<HttpHeaders>),
  Pending(TrailersFuture),
}

struct ResponseBodyInner {
  slot: Option<BodyInner>,
  trailers: TrailersSlot,
  #[cfg(not(target_arch = "wasm32"))]
  upgrade: Option<Upgraded>,
}

struct ResponseBodyState {
  inner: Mutex<ResponseBodyInner>,
  cancelled: AtomicBool,
}

pub(crate) enum CacheCaptureResult {
  Immediate(Bytes),
  Streaming,
  Skipped,
}

fn tee_stream_for_cache<F, Fut>(inner: BoxByteStream, limit: usize, on_complete: F) -> BoxByteStream
where
  F: FnOnce(Bytes) -> Fut + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  Box::pin(stream::unfold(Some((inner, Some((BytesMut::new(), on_complete)))), move |st| async move {
    let (mut s, mut cap) = st?;
    match s.next().await {
      Some(Ok(chunk)) => {
        if let Some((buf, _)) = &mut cap {
          if buf.len().saturating_add(chunk.len()) <= limit {
            buf.extend_from_slice(&chunk);
          } else {
            cap = None;
          }
        }
        Some((Ok(chunk), Some((s, cap))))
      }
      Some(Err(e)) => Some((Err(e), None)),
      None => {
        if let Some((buf, commit)) = cap {
          commit(buf.freeze()).await;
        }
        None
      }
    }
  }))
}

#[derive(Clone)]
pub struct ResponseBody {
  state: Arc<ResponseBodyState>,
  max_body_bytes: Option<usize>,
  max_body_is_default: bool,
  declared_len: Option<u64>,
  #[cfg(not(target_arch = "wasm32"))]
  is_streaming: bool,
}

impl fmt::Debug for ResponseBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseBody").field("max_body_bytes", &self.max_body_bytes).finish()
  }
}

impl Default for ResponseBody {
  fn default() -> Self {
    Self::empty()
  }
}

macro_rules! body_field_accessors {
  ($($get:ident, $set:ident => $f:ident : $t:ty),*) => {
    $(pub fn $get(&self) -> $t { self.$f } pub fn $set(&mut self, v: $t) { self.$f = v })*
  };
}

impl ResponseBody {
  body_field_accessors!(content_length, set_declared_content_length => declared_len: Option<u64>);

  pub fn max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes
  }

  pub fn set_max_body_bytes(&mut self, v: Option<usize>) {
    self.max_body_bytes = v;
    self.max_body_is_default = false;
  }

  pub(crate) fn set_max_body_bytes_with_source(&mut self, v: Option<usize>, is_default: bool) {
    self.max_body_bytes = v;
    self.max_body_is_default = is_default && v.is_some();
  }

  pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
    Self::wrap(BodyInner::Stream(Box::pin(s)))
  }

  pub fn empty() -> Self {
    Self::wrap(BodyInner::Empty)
  }

  pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
    self.set_max_body_bytes(max);
    self
  }

  fn is_cancelled(&self) -> bool {
    self.state.cancelled.load(Ordering::Acquire)
  }

  pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
    let b = bytes.into();
    Self { declared_len: Some(b.len() as u64), ..Self::wrap(if b.is_empty() { BodyInner::Empty } else { BodyInner::Buffered(b) }) }
  }

  pub fn with_trailers(self, trailers: TrailersFuture) -> Self {
    self.set_trailers(trailers);
    self
  }

  pub fn set_trailers(&self, trailers: TrailersFuture) {
    if let Ok(mut g) = self.state.inner.lock() {
      g.trailers = TrailersSlot::Pending(trailers);
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn set_ready_trailers(&self, trailers: Option<HttpHeaders>) {
    if let Ok(mut g) = self.state.inner.lock() {
      g.trailers = TrailersSlot::Ready(trailers);
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn take_trailers_slot(&self) -> TrailersSlot {
    self.state.inner.lock().ok().map_or(TrailersSlot::None, |mut g| std::mem::replace(&mut g.trailers, TrailersSlot::None))
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn set_trailers_slot(&self, slot: TrailersSlot) {
    if let Ok(mut g) = self.state.inner.lock() {
      g.trailers = slot;
    }
  }

  pub fn take_trailers_receiver(&self) -> Option<TrailersFuture> {
    self.state.inner.lock().ok().and_then(|mut g| match std::mem::replace(&mut g.trailers, TrailersSlot::None) {
      TrailersSlot::None => None,
      #[cfg(not(target_arch = "wasm32"))]
      TrailersSlot::Ready(headers) => Some(super::ready_trailers(headers)),
      TrailersSlot::Pending(fut) => Some(fut),
    })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn set_upgrade(&self, upgraded: Upgraded) {
    if let Ok(mut g) = self.state.inner.lock() {
      g.upgrade = Some(upgraded);
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn take_upgrade(&self) -> Option<Upgraded> {
    self.state.inner.lock().ok().and_then(|mut g| g.upgrade.take())
  }

  pub fn cancel(&self) {
    self.state.cancelled.store(true, Ordering::Release);
    if let Ok(mut s) = self.state.inner.lock() {
      drop(s.slot.take());
      #[cfg(not(target_arch = "wasm32"))]
      drop(s.upgrade.take());
    }
  }

  fn check_declared_len_with(&self, max: Option<usize>) -> Result<(), HttpError> {
    let bad = max.zip(self.declared_len).filter(|&(m, d)| d > m as u64);
    bad.map_or(Ok(()), |(m, d)| {
      self.cancel();
      Err(HttpError::response_body_too_large(format!("response Content-Length ({d}) exceeds max_body_bytes ({m})")))
    })
  }

  fn check_declared_len(&self) -> Result<(), HttpError> {
    self.check_declared_len_with(self.max_body_bytes)
  }

  fn wrap(inner: BodyInner) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let is_streaming = matches!(inner, BodyInner::Stream(_) | BodyInner::ReadyStream(_));
    let state = Arc::new(ResponseBodyState {
      inner: Mutex::new(ResponseBodyInner {
        slot: Some(inner),
        trailers: TrailersSlot::None,
        #[cfg(not(target_arch = "wasm32"))]
        upgrade: None,
      }),
      cancelled: AtomicBool::new(false),
    });
    #[cfg(not(target_arch = "wasm32"))]
    return Self { state, max_body_bytes: None, max_body_is_default: false, declared_len: None, is_streaming };
    #[cfg(target_arch = "wasm32")]
    Self { state, max_body_bytes: None, max_body_is_default: false, declared_len: None }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn take_buffered(&self) -> Option<Bytes> {
    bail_if!(self.is_streaming || self.is_cancelled(), None);
    let mut g = self.state.inner.lock().ok()?;
    match g.slot.take() {
      Some(BodyInner::Buffered(b)) => Some(b),
      Some(BodyInner::Empty) => Some(Bytes::new()),
      other => {
        g.slot = other;
        None
      }
    }
  }

  /// Captures a buffered/empty body immediately, or installs an in-place tee stream that yields
  /// chunks immediately to the consumer and commits to the cache at EOF if within `limit`.
  /// Preserves all `ResponseBody` metadata (`declared_len`, `max_body_bytes`, `max_body_is_default`, `trailers`).
  pub(crate) fn capture_for_cache<F, Fut>(&self, limit: usize, make_commit: impl FnOnce() -> F) -> CacheCaptureResult
  where
    F: FnOnce(Bytes) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    if self.is_cancelled() || self.declared_len.is_some_and(|d| d > limit as u64) {
      return CacheCaptureResult::Skipped;
    }
    let Ok(mut g) = self.state.inner.lock() else {
      return CacheCaptureResult::Skipped;
    };
    match g.slot.take() {
      None => CacheCaptureResult::Skipped,
      Some(BodyInner::Empty) => {
        g.slot = Some(BodyInner::Empty);
        CacheCaptureResult::Immediate(Bytes::new())
      }
      Some(BodyInner::Buffered(b)) => {
        let res = if b.len() <= limit && self.max_body_bytes.is_none_or(|m| b.len() <= m) { CacheCaptureResult::Immediate(b.clone()) } else { CacheCaptureResult::Skipped };
        g.slot = Some(BodyInner::Buffered(b));
        res
      }
      Some(BodyInner::Stream(s)) => {
        g.slot = Some(BodyInner::Stream(tee_stream_for_cache(s, limit, make_commit())));
        CacheCaptureResult::Streaming
      }
      Some(BodyInner::ReadyStream(s)) => {
        g.slot = Some(BodyInner::ReadyStream(tee_stream_for_cache(s, limit, make_commit())));
        CacheCaptureResult::Streaming
      }
    }
  }

  pub fn into_stream(&self) -> BoxByteStream {
    self.stream_with_limit(self.max_body_bytes)
  }

  fn sse_stream(&self) -> BoxByteStream {
    self.stream_with_limit(if self.max_body_is_default { None } else { self.max_body_bytes })
  }

  fn stream_with_limit(&self, max: Option<usize>) -> BoxByteStream {
    bail_if!(self.is_cancelled(), Box::pin(stream::empty()));
    if let Err(err) = self.check_declared_len_with(max) {
      return Box::pin(stream::once(async move { Err(err) }));
    }
    let state = Arc::clone(&self.state);
    let cancel_err = |st: &ResponseBodyState, e: HttpError| {
      st.cancelled.store(true, Ordering::Release);
      Err(e)
    };
    let limit_err = || HttpError::response_body_too_large("response body exceeded max_body_bytes");
    match self.state.inner.lock().ok().and_then(|mut g| g.slot.take()) {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::ReadyStream(s)) => s,
      Some(BodyInner::Buffered(c)) => Box::pin(stream::once(async move { if max.is_some_and(|m| c.len() > m) { cancel_err(&state, limit_err()) } else { Ok(c) } })),
      Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold(Some((inner, state, 0usize)), move |st| async move {
        let (mut s, state, mut seen) = st?;
        bail_if!(state.cancelled.load(Ordering::Acquire), None);
        match s.next().await? {
          Ok(chunk) => {
            seen = seen.saturating_add(chunk.len());
            if max.is_some_and(|m| seen > m) { Some((cancel_err(&state, limit_err()), None)) } else { Some((Ok(chunk), Some((s, state, seen)))) }
          }
          Err(e) => Some((cancel_err(&state, e), None)),
        }
      })),
    }
  }

  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.check_declared_len()?;
    bail_if!(self.is_cancelled(), Ok(None));
    let mut stream = self.into_stream();
    let res = stream.next().await.transpose()?;
    if res.is_some()
      && !self.is_cancelled()
      && let Ok(mut g) = self.state.inner.lock()
    {
      g.slot = Some(BodyInner::ReadyStream(stream));
    }
    Ok(res)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn wrap_deadline(&self, dl: tokio::time::Instant, ms: u64, method: String, url: String) {
    bail_if!(!self.is_streaming);
    let Ok(mut g) = self.state.inner.lock() else { return };
    let (s, ready) = match g.slot.take() {
      Some(BodyInner::Stream(s)) => (s, false),
      Some(BodyInner::ReadyStream(s)) => (s, true),
      other => return g.slot = other,
    };
    let timed: BoxByteStream = Box::pin(stream::unfold(Some((s, Box::pin(tokio::time::sleep_until(dl)), method, url)), move |state| async move {
      let (mut s, mut sleep, m, u) = state?;
      match crate::select_either(s.next(), sleep.as_mut()).await {
        Ok(Some(item)) => Some((item, Some((s, sleep, m, u)))),
        Ok(None) => None,
        Err(_) => Some((Err(HttpError::timeout(&m, &u, ms)), None)),
      }
    }));
    g.slot = Some(if ready { BodyInner::ReadyStream(timed) } else { BodyInner::Stream(timed) });
  }

  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.check_declared_len()?;
    if let Ok(mut g) = self.state.inner.lock() {
      match g.slot.take() {
        None | Some(BodyInner::Empty) => return Ok(Bytes::new()),
        Some(BodyInner::Buffered(c)) => {
          return if self.max_body_bytes.is_some_and(|m| c.len() > m) { Err(HttpError::response_body_too_large("response body exceeded max_body_bytes")) } else { Ok(c) };
        }
        other => g.slot = other,
      }
    }
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else { return Ok(Bytes::new()) };
    let Some(second) = s.next().await.transpose()? else { return Ok(first) };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map_or(0, |d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).max(first.len().saturating_add(second.len()));
    let mut b = BytesMut::with_capacity(cap);
    b.extend_from_slice(&first);
    b.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      b.extend_from_slice(&c?);
    }
    Ok(b.freeze())
  }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
  pub status: u16,
  pub status_text: Cow<'static, str>,
  pub headers: HttpHeaders,
  pub url: String,
  pub body: ResponseBody,
  meta: Option<HttpRequestMeta>,
  version: Option<HttpVersion>,
  remote_addr: Option<SocketAddr>,
  tls_info: Option<Arc<TlsInfo>>,
  timing: Option<Arc<HttpTiming>>,
  #[cfg(not(target_arch = "wasm32"))]
  streaming_timing: Option<Arc<StreamingTimingState>>,
}

macro_rules! resp_accessors {
  (
    opt: [$($wf:ident => $f:ident : $t:ty),*];
    val: [$($vf:ident => $vfield:ident : $vt:ty = $vexpr:expr),*];
    preds: [$($pf:ident => $lo:literal .. $hi:literal),*];
    field: [$($gf:ident -> $gt:ty),*];
    body_fwd: [$($bf:ident -> $bt:ty : $bm:ident),*];
    dec: [$($(#[$dm:meta])* $df:ident => $dfn:ident),*]
  ) => {
    $(pub fn $wf(mut self, v: $t) -> Self { self.$f = Some(v); self })*
    $(pub fn $vf(mut self, v: $vt) -> Self { self.$vfield = $vexpr(v); self })*
    $(pub fn $pf(&self) -> bool { ($lo..$hi).contains(&self.status) })*
    $(pub fn $gf(&self) -> $gt { self.$gf })*
    $(pub fn $bf(&self) -> $bt { self.body.$bm() })*
    $($(#[$dm])* pub async fn $df<T: DeserializeOwned>(&self) -> Result<T, HttpError> { $dfn(&self.bytes().await?) })*
  };
}

impl HttpResponse {
  resp_accessors!(
    opt: [with_meta => meta: HttpRequestMeta, with_version => version: HttpVersion, with_remote_addr => remote_addr: SocketAddr];
    val: [with_headers => headers: HttpHeaders = std::convert::identity, with_url => url: impl Into<String> = Into::into];
    preds: [is_informational => 100..200, is_success => 200..300, is_redirection => 300..400, is_client_error => 400..500, is_server_error => 500..600];
    field: [version -> Option<HttpVersion>, remote_addr -> Option<SocketAddr>];
    body_fwd: [content_length -> Option<u64>: content_length, stream -> BoxByteStream: into_stream, cancel -> (): cancel, take_trailers_receiver -> Option<TrailersFuture>: take_trailers_receiver];
    dec: [#[cfg(feature = "json")] json => decode_json_bytes, postcard => from_postcard_bytes]
  );

  pub fn tls_info(&self) -> Option<&TlsInfo> {
    self.tls_info.as_deref()
  }

  pub fn with_tls_info(mut self, v: TlsInfo) -> Self {
    self.tls_info = Some(Arc::new(v));
    self
  }

  pub fn timing(&self) -> Option<&HttpTiming> {
    self.timing.as_deref()
  }

  /// Returns timing with `total` updated to the body-completion timestamp once a streaming body finishes.
  /// For buffered/empty responses, returns the same timing as [`Self::timing`].
  pub fn completed_timing(&self) -> Option<HttpTiming> {
    let t = *self.timing.as_deref()?;
    #[cfg(not(target_arch = "wasm32"))]
    let t = if let Some(st) = &self.streaming_timing
      && let Some(done_total) = st.completed_total()
    {
      HttpTiming { total: done_total.max(t.ttfb), ..t }
    } else {
      t
    };
    Some(t)
  }

  pub fn with_timing(mut self, v: HttpTiming) -> Self {
    self.timing = Some(Arc::new(v));
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.streaming_timing = None;
    }
    self
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn meta_is_head(&self) -> bool {
    self.meta.as_ref().is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD"))
  }

  pub fn new(s: u16, t: impl Into<Cow<'static, str>>, b: impl Into<Bytes>) -> Self {
    Self::with_body(s, t, ResponseBody::from_bytes(b))
  }

  pub fn empty(s: u16, t: impl Into<Cow<'static, str>>) -> Self {
    Self::with_body(s, t, ResponseBody::empty())
  }

  pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<Cow<'static, str>>, st: S) -> Self {
    Self::with_body(s, t, ResponseBody::from_stream(st))
  }

  pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self {
    self.body.set_max_body_bytes(m);
    self
  }

  pub fn with_trailers(self, trailers: TrailersFuture) -> Self {
    self.body.set_trailers(trailers);
    self
  }

  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.append(k, v);
    self
  }

  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    let res = self.body.chunk().await;
    #[cfg(not(target_arch = "wasm32"))]
    if matches!(res, Ok(None) | Err(_))
      && let Some(st) = &self.streaming_timing
    {
      st.mark_completed();
      if let (Some(done_total), Some(timing_arc)) = (st.completed_total(), &mut self.timing) {
        let mut t = **timing_arc;
        t.total = done_total.max(t.ttfb);
        *timing_arc = Arc::new(t);
      }
    }
    res
  }

  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    let res = self.body.bytes().await;
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(st) = &self.streaming_timing {
      st.mark_completed();
    }
    res
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn from_parts(
    status: u16, status_text: &'static str, headers: HttpHeaders, url: String, body: ResponseBody, version: Option<HttpVersion>, remote_addr: Option<SocketAddr>, tls_info: Option<Arc<TlsInfo>>,
    timing: Option<HttpTiming>, streaming_timing: Option<Arc<StreamingTimingState>>,
  ) -> Self {
    Self { status, status_text: Cow::Borrowed(status_text), headers, url, body, meta: None, version, remote_addr, tls_info, timing: timing.map(Arc::new), streaming_timing }
  }

  fn with_body(status: u16, status_text: impl Into<Cow<'static, str>>, body: ResponseBody) -> Self {
    Self {
      status,
      status_text: status_text.into(),
      headers: HttpHeaders::new(),
      url: String::new(),
      body,
      meta: None,
      version: None,
      remote_addr: None,
      tls_info: None,
      timing: None,
      #[cfg(not(target_arch = "wasm32"))]
      streaming_timing: None,
    }
  }

  fn status_err(&self, with_resp: Option<Self>) -> HttpError {
    let (m, u) = self.meta.as_ref().map_or(("GET", self.url.as_str()), |x| (x.method.as_ref(), if x.url.is_empty() { self.url.as_str() } else { x.url.as_str() }));
    HttpError::status_error(m, u, self.status, &self.status_text, with_resp)
  }

  pub fn error_for_status(self) -> Result<Self, HttpError> {
    if self.is_success() { Ok(self) } else { Err(self.clone().status_err(Some(self))) }
  }

  pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
    if self.is_success() { Ok(self) } else { Err(self.status_err(None)) }
  }

  pub async fn text(&self) -> Result<String, HttpError> {
    let bytes = self.bytes().await?;
    let ct = self.headers.get("content-type");
    Ok(super::charset::decode_response_text(bytes, ct))
  }

  #[cfg(feature = "json")]
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    decode_json_bytes::<serde::de::IgnoredAny>(&b).map(|_| b)
  }

  pub fn sse(&self) -> crate::sse::SseStream {
    crate::sse::SseStream::new(self.body.sse_stream())
  }

  pub fn sse_with_config(&self, config: crate::sse::SseConfig) -> crate::sse::SseStream {
    crate::sse::SseStream::with_config(self.body.sse_stream(), config)
  }

  /// Extracts the bidirectional upgraded transport stream from an HTTP `101 Switching Protocols` response.
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn upgrade(self) -> Result<Upgraded, HttpError> {
    ensure!(self.status == 101, HttpError::protocol_error(format!("expected HTTP 101 Switching Protocols for upgrade, got {}", self.status)));
    self.body.take_upgrade().ok_or_else(|| HttpError::protocol_error("upgraded connection is unavailable or already taken"))
  }
}
