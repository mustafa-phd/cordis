use super::{ActiveGuard, DispatchSnapshot, Res, RouteEntry, RouteNext, RouteOut, ServerState, run_on_send_hooks, run_pre_handlers};
use crate::events::*;
#[cfg(feature = "compression")]
use crate::http::compression::{apply_compression_headers, compress_bytes_inner_native, compress_stream_inner_native, select_compression};
use crate::protocol::*;
use crate::request::{MatchedParams, Request};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody, Response};
use crate::router::RouteLookup;
use crate::{Headers, NativeBytes};
use bytes::Bytes;
#[cfg(feature = "compression")]
use cordis_core::lock::into_inner;
use futures_util::{FutureExt, future::BoxFuture};
use std::collections::BTreeSet;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{
  Arc, LazyLock,
  atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;

type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(u64, Arc<RouteEntry>, Option<Arc<MatchedParams>>)>, RequestDeadline, AtomicBool)>;

fn early_response_native(status: u16, body: &'static [u8], close_hdr: bool) -> (HttpResponseData, Option<NativeBody>) {
  let mut r = HttpResponseData::new(status, Bytes::new());
  if close_hdr {
    r.headers.set_ntex_header(ntex::http::header::CONNECTION, ntex::http::header::HeaderValue::from_static("close"));
  }
  r.force_close = true;
  (r, (!body.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(body))))
}

#[inline]
fn format_req_id(id: u64, buf: &mut [u8; 20]) -> &[u8] {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  buf[0] = b'r';
  buf[1] = b'e';
  buf[2] = b'q';
  buf[3] = b'-';
  let mut v = id;
  let mut i = 19;
  while i >= 4 {
    buf[i] = HEX[(v & 0xf) as usize];
    v >>= 4;
    i -= 1;
  }
  buf
}

struct RequestOverrideGuard<'a> {
  req: &'a Request,
  prev_body_limit: usize,
  #[cfg(feature = "compression")]
  prev_decompression: u8,
}
impl Drop for RequestOverrideGuard<'_> {
  fn drop(&mut self) {
    self.req.restore_body_limit_raw(self.prev_body_limit);
    #[cfg(feature = "compression")]
    self.req.restore_request_decompression_raw(self.prev_decompression);
  }
}

impl_delegators! {
  pub(super) fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData => { let (mut r, native) = early_response_native(status, body, close_hdr); if let Some(nb) = native { r.body = nb.into_finalized(None); } r };
  pub(super) fn check_early_reject_native(state: &ServerState, hbytes: usize) -> Option<(HttpResponseData, Option<NativeBody>)> => if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing { Some(early_response_native(503, b"Service Unavailable", true)) } else if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes { Some(early_response_native(431, b"Request Header Fields Too Large", true)) } else { None };
  pub(super) fn single_content_length(headers: &Headers) -> Option<u64> => { let mut it = headers.get_all_iter("content-length"); it.next().filter(|_| it.next().is_none())?.parse::<u64>().ok() };
  fn apply_route_request_overrides['a](req: &'a Request, state: &ServerState, options: &RouteOptions) -> RequestOverrideGuard<'a> => {
    let prev_body_limit = req.swap_body_limit_raw(options.body_limit.unwrap_or(state.config.body_limit));
    #[cfg(feature = "compression")]
    let prev_decompression = req.swap_request_decompression_raw(options.request_decompression);
    RequestOverrideGuard {
      req,
      prev_body_limit,
      #[cfg(feature = "compression")]
      prev_decompression,
    }
  };
  fn req_timeout_err() -> ServerError => HttpError::new(408, Some("Request Timeout")).into();
  fn noop_next() -> RouteNext => { static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) }))); Arc::clone(&NOOP) };
  fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool => state.ctx.bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true));
}

pub(super) async fn execute_http_pipeline(state: &Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
  let snap = state.load_dispatch();
  let (mut data, native) = execute_http_pipeline_native(state, &snap, req, hbytes).await;
  if let Some(nb) = native {
    let cl = matches!(nb, NativeBody::Stream(_)).then(|| single_content_length(&data.headers)).flatten();
    data.body = nb.into_finalized(cl);
  }
  data
}

pub(super) async fn execute_http_pipeline_native(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: Request, hbytes: usize) -> (HttpResponseData, Option<NativeBody>) {
  state.active.fetch_add(1, Ordering::AcqRel);
  let _guard = ActiveGuard(state);
  if let Some(early) = check_early_reject_native(state, hbytes) {
    return early;
  }
  if state.has_app_state.load(Ordering::Acquire) {
    req.attach_app_state(Arc::clone(&snap.app_state));
  }
  #[cfg(feature = "compression")]
  req.attach_decompression(&state.request_decompression);
  let req_id_val: Option<ntex::http::header::HeaderValue> = state.request_id_header.as_ref().and_then(|h| {
    if !req.headers().is_empty()
      && let Some(existing) = req.headers().get_ntex_joined(h)
    {
      crate::http::sanitized_header_value(&existing)
    } else {
      let mut buf = [0u8; 20];
      ntex::http::header::HeaderValue::from_bytes(format_req_id(state.next_req_id.fetch_add(1, Ordering::Relaxed), &mut buf)).ok()
    }
  });
  #[cfg(feature = "compression")]
  let ae = if state.config.compression.enabled && !req.headers().is_empty() { req.headers().get_ntex_joined(&ntex::http::header::ACCEPT_ENCODING) } else { None };
  let (is_head, res, mut on_send_ran) = (req.method().as_bytes() == b"HEAD", Response::new(), false);
  let err = match AssertUnwindSafe(dispatch_http_request(state, snap, &req, &res, &mut on_send_ran)).catch_unwind().await {
    Ok(Ok(())) => None,
    Ok(Err(e)) => Some(e),
    Err(payload) => {
      let msg = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic");
      Some(ServerError::internal(format!("handler panicked: {msg}")))
    }
  };
  if let Some(e) = err {
    let err_dl = RequestDeadline::from_ms(state.config.request_timeout_ms, false).effective();
    handle_error(state, snap, &req, &res, e, err_dl).await;
    if !on_send_ran && state.has_global_hooks.load(Ordering::Acquire) {
      let _ = with_deadline(err_dl, async {
        for h in snap.global_hooks.on_send.iter() {
          let _ = AssertUnwindSafe(h(req.clone(), res.clone())).catch_unwind().await;
        }
        Ok(())
      })
      .await;
    }
  }
  let (mut data, mut native) = res.into_native();
  if !state.security_headers.is_empty() || (state.request_id_header.is_some() && req_id_val.is_some()) {
    let req_pair = state.request_id_header.as_ref().zip(req_id_val.as_ref());
    data.headers.set_ntex_if_absent_batch(req_pair, &state.security_headers);
  }
  if is_head {
    let content_length = match native.take() {
      Some(NativeBody::Bytes(b)) => Some(b.len() as u64),
      Some(NativeBody::Stream(_)) => single_content_length(&data.headers),
      None => match &data.body {
        FinalizedBody::Bytes(b) => Some(b.len() as u64),
        FinalizedBody::Stream { content_length, .. } | FinalizedBody::Head { content_length } => content_length.or_else(|| single_content_length(&data.headers)),
        FinalizedBody::Empty => single_content_length(&data.headers),
      },
    };
    data.body = FinalizedBody::Head { content_length };
  } else {
    #[cfg(feature = "compression")]
    apply_response_compression(&state.config.compression, ae.as_deref(), &mut data, &mut native).await;
    #[cfg(not(feature = "compression"))]
    if native.is_none()
      && let FinalizedBody::Stream { stream, content_length } = data.body
    {
      data.body = FinalizedBody::Stream { stream, content_length: content_length.or_else(|| single_content_length(&data.headers)) };
    }
  }
  (data, native)
}

#[cfg(feature = "compression")]
async fn try_compress_native_bytes<B: AsRef<[u8]> + Send + 'static>(
  comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, len: u64, to_input: impl FnOnce() -> B,
) -> Option<NativeBytes> {
  let e = select_compression(comp, data.status, ae, &data.headers, Some(len))?;
  let c = compress_bytes_inner_native(e, to_input()).await.ok()?;
  apply_compression_headers(&mut data.headers, e);
  Some(c)
}

#[cfg(feature = "compression")]
fn try_select_stream_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, len: Option<u64>) -> Option<CompressionEncoding> {
  let e = select_compression(comp, data.status, ae, &data.headers, len)?;
  apply_compression_headers(&mut data.headers, e);
  Some(e)
}

#[cfg(feature = "compression")]
async fn apply_response_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, native: &mut Option<NativeBody>) {
  if !comp.enabled || ae.is_none() {
    if native.is_none()
      && let FinalizedBody::Stream { content_length, .. } = &mut data.body
      && content_length.is_none()
    {
      *content_length = single_content_length(&data.headers);
    }
    return;
  }
  let hdr_cl = single_content_length(&data.headers);
  match native.take() {
    Some(NativeBody::Bytes(nb)) => {
      let out = match try_compress_native_bytes(comp, ae, data, nb.len() as u64, || nb.clone()).await {
        Some(c) => c,
        None => nb,
      };
      *native = (!out.is_empty()).then_some(NativeBody::Bytes(out));
      return;
    }
    Some(NativeBody::Stream(ns)) => {
      *native = Some(NativeBody::Stream(match try_select_stream_compression(comp, ae, data, hdr_cl) {
        Some(e) => compress_stream_inner_native(e, ns),
        None => ns,
      }));
      return;
    }
    None => {}
  }
  match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
    FinalizedBody::Bytes(b) => {
      if let Some(c) = try_compress_native_bytes(comp, ae, data, b.len() as u64, || b.clone()).await {
        *native = (!c.is_empty()).then_some(NativeBody::Bytes(c));
      } else {
        data.body = FinalizedBody::Bytes(b);
      }
    }
    FinalizedBody::Stream { stream, content_length } => {
      let len = content_length.or(hdr_cl);
      match try_select_stream_compression(comp, ae, data, len) {
        Some(e) => *native = Some(NativeBody::Stream(compress_stream_inner_native(e, into_inner(stream)))),
        None => data.body = FinalizedBody::Stream { stream, content_length: len },
      }
    }
    other => data.body = other,
  }
}

#[derive(Default)]
struct DeadlineState {
  depth: AtomicUsize,
  extra_ns: AtomicU64,
  notify: Notify,
}
#[derive(Clone, Default)]
struct RequestDeadline {
  timeout_ms: u64,
  base: Option<tokio::time::Instant>,
  state: Option<Arc<DeadlineState>>,
}
impl RequestDeadline {
  impl_delegators! {
    fn lazy(ms: u64) -> Self => Self { timeout_ms: ms, base: None, state: None };
    fn from_ms(ms: u64, pausable: bool) -> Self => if ms == 0 {
      Self::default()
    } else {
      Self { timeout_ms: ms, base: Some(tokio::time::Instant::now() + Duration::from_millis(ms)), state: pausable.then(|| Arc::new(DeadlineState::default())) }
    };
    fn to_pausable(&self) -> Self => if self.timeout_ms > 0 && self.state.is_none() {
      let base = self.base.or_else(|| Some(tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms)));
      Self { timeout_ms: self.timeout_ms, base, state: Some(Arc::new(DeadlineState::default())) }
    } else {
      self.clone()
    };
    fn effective(&self) -> Option<tokio::time::Instant> => {
      let base = self.base.or_else(|| (self.timeout_ms > 0).then(|| tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms)))?;
      let extra = self.state.as_ref().map_or(0, |s| s.extra_ns.load(Ordering::Acquire));
      Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
    };
    fn is_paused(&self) -> bool => self.state.as_ref().is_some_and(|s| s.depth.load(Ordering::Acquire) > 0);
  }
}

async fn with_lazy_sleep<T>(fut: impl Future<Output = Res<T>>, mut make_sleep: impl FnMut() -> tokio::time::Sleep) -> Res<T> {
  futures_util::pin_mut!(fut);
  let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
  std::future::poll_fn(|cx| {
    if let std::task::Poll::Ready(res) = fut.as_mut().poll(cx) {
      return std::task::Poll::Ready(res);
    }
    let sl = sleep.get_or_insert_with(|| Box::pin(make_sleep()));
    if sl.as_mut().poll(cx).is_ready() {
      return std::task::Poll::Ready(Err(req_timeout_err()));
    }
    std::task::Poll::Pending
  })
  .await
}
async fn with_lazy_deadline<T>(timeout_ms: u64, base: &mut Option<tokio::time::Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if timeout_ms == 0 {
    return fut.await;
  }
  with_lazy_sleep(fut, || {
    let dl = *base.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(timeout_ms));
    tokio::time::sleep_until(dl)
  })
  .await
}
async fn with_dl<T>(dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if dl.timeout_ms == 0 {
    return fut.await;
  }
  if dl.state.is_none() { with_lazy_deadline(dl.timeout_ms, &mut dl.base, fut).await } else { with_deadline(dl.effective(), fut).await }
}
async fn with_timeout<T>(ms: u64, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if ms == 0 { fut.await } else { with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(ms))).await }
}
async fn with_deadline<T>(deadline: Option<tokio::time::Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  match deadline {
    Some(dl) => with_lazy_sleep(fut, || tokio::time::sleep_until(dl)).await,
    None => fut.await,
  }
}
async fn with_route_timeout<T>(override_ms: Option<u64>, dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(ms) = override_ms else {
    if dl.state.is_none() {
      return match dl.base {
        Some(base) => with_deadline(Some(base), fut).await,
        None => with_timeout(dl.timeout_ms, fut).await,
      };
    }
    return if dl.is_paused() { fut.await } else { with_pausable_deadline(dl, fut).await };
  };
  struct PauseGuard<'a>(Option<(&'a DeadlineState, Option<tokio::time::Instant>)>);
  impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
      if let Some((st, started)) = self.0
        && st.depth.fetch_sub(1, Ordering::AcqRel) == 1
      {
        if let Some(start) = started {
          st.extra_ns.fetch_add(start.elapsed().as_nanos().min(u64::MAX as u128) as u64, Ordering::AcqRel);
        }
        st.notify.notify_waiters();
      }
    }
  }
  let _guard = PauseGuard(dl.state.as_deref().map(|st| {
    let first = st.depth.fetch_add(1, Ordering::AcqRel) == 0;
    let started = first.then(tokio::time::Instant::now);
    if first {
      st.notify.notify_waiters();
    }
    (st, started)
  }));
  with_timeout(ms, fut).await
}
async fn with_pausable_deadline<T>(dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(st) = dl.state.as_deref() else { return with_deadline(dl.effective(), fut).await };
  let timer = async {
    loop {
      let notified = st.notify.notified();
      futures_util::pin_mut!(notified);
      notified.as_mut().enable();
      if st.depth.load(Ordering::Acquire) > 0 {
        notified.await;
        continue;
      }
      let Some(target) = dl.effective() else { return std::future::pending().await };
      let Some(rem) = target.checked_duration_since(tokio::time::Instant::now()) else { return };
      if tokio::time::timeout(rem, notified).await.is_err() && st.depth.load(Ordering::Acquire) == 0 && dl.effective().is_some_and(|t| tokio::time::Instant::now() >= t) {
        return;
      }
    }
  };
  futures_util::pin_mut!(fut, timer);
  match futures_util::future::select(fut, timer).await {
    futures_util::future::Either::Left((res, _)) => res,
    futures_util::future::Either::Right(_) => Err(req_timeout_err()),
  }
}
async fn run_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<bool> {
  if !state.has_fallbacks.load(Ordering::Acquire) {
    return Ok(false);
  }
  let table = &snap.fallbacks;
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  for id in table.index.match_longest_first(req.path()) {
    let Some(entry) = table.fallbacks.get(&id) else { continue };
    if has_route_check && route_bailed(state, req.clone(), &entry.0) {
      continue;
    }
    let _override_guard = apply_route_request_overrides(req, state, &entry.0.options);
    res.status(404);
    if let Some(data) = with_route_timeout(entry.0.options.timeout_ms, dl, (entry.1)(req.clone(), res.clone(), noop_next())).await? {
      res.apply_data(data);
      return Ok(true);
    }
    if res.is_finalized() {
      return Ok(true);
    }
  }
  Ok(false)
}

async fn invoke_route_entry(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
  if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() {
    return with_route_timeout(entry.0.options.timeout_ms, dl, (entry.1)(req, res.clone(), next)).await;
  }
  with_route_timeout(entry.0.options.timeout_ms, dl, async {
    let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
    let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.0) });
    let cb = move || Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>;
    state.ctx.cascade_async::<ServerRouteRequestEvent, _>(p, cb).await.map_err(ServerError::from)?
  })
  .await
}

type OtherMethodEntry<'a> = (u64, &'a Arc<RouteEntry>, Option<Arc<MatchedParams>>);

fn resolve_other_methods(state: &ServerState, req: &Request, res: &Response, is_options: bool, has_route_check: bool, other_methods: Vec<OtherMethodEntry<'_>>) -> Res<bool> {
  let mut allowed = BTreeSet::new();
  for (_, entry, params) in other_methods {
    if has_route_check && route_bailed(state, params.map_or_else(|| req.clone(), |p| req.with_step(Some(p), None)), &entry.0) {
      continue;
    }
    let RouteKind::Http { method: ref rm } = entry.0.kind;
    let up = rm.to_ascii_uppercase();
    if up == "GET" {
      allowed.insert("HEAD".to_owned());
    }
    allowed.insert(up);
  }
  if allowed.is_empty() {
    return Ok(false);
  }
  allowed.insert("OPTIONS".to_owned());
  let allow_hdr = allowed.into_iter().collect::<Vec<_>>().join(", ");
  if is_options {
    res.finish_empty(200, |h| h.set_str("allow", &allow_hdr));
    return Ok(true);
  }
  Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into())
}

async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
  let is_options = req.method().eq_ignore_ascii_case("OPTIONS");
  if is_options && req.path() == "*" {
    let allow = snap.routes.server_allow_header();
    res.finish_empty(200, |h| h.set_str("allow", &allow));
    return Ok(None);
  }
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  let lookup = snap.routes.lookup(req.method(), req.path(), has_route_check);
  let mut all_bailed = false;
  let out = match lookup {
    RouteLookup::Single(entry, params) => {
      let req = match params {
        None => req.clone(),
        Some(p) => req.with_params(p),
      };
      if has_route_check && route_bailed(state, req.clone(), &entry.0) {
        all_bailed = true;
        None
      } else {
        let _override_guard = apply_route_request_overrides(&req, state, &entry.0.options);
        req.set_matched_route(&entry.0);
        invoke_route_entry(state, entry, req.clone(), res, noop_next(), dl).await?
      }
    }
    RouteLookup::Matched(matched) => {
      let owned = matched.into_iter().map(|(id, e, p)| (id, Arc::clone(e), p)).collect();
      let ctx = Arc::new((Arc::clone(state), req.clone(), res.clone(), owned, dl.to_pausable(), AtomicBool::new(false)));
      let out = run_chain(Arc::clone(&ctx), 0).await?;
      all_bailed = has_route_check && !ctx.5.load(Ordering::Acquire);
      out
    }
    RouteLookup::MethodNotAllowed(allow_hdr) => {
      if is_options {
        res.finish_empty(200, |h| h.set_str("allow", &allow_hdr));
        return Ok(None);
      }
      return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into());
    }
    RouteLookup::OtherMethods(other_methods) => {
      if resolve_other_methods(state, req, res, is_options, has_route_check, other_methods)? {
        return Ok(None);
      }
      None
    }
    RouteLookup::NotFound => None,
  };
  if let Some(data) = out {
    return Ok(Some(data));
  }
  if all_bailed && !res.is_finalized() {
    let other = snap.routes.other_methods_for_path(req.method(), req.path());
    if !other.is_empty() && resolve_other_methods(state, req, res, is_options, true, other)? {
      return Ok(None);
    }
  }
  if !res.is_finalized() && !run_fallbacks(state, snap, req, res, dl).await? {
    return Err(HttpError::new(404, Some("Not Found")).into());
  }
  Ok(None)
}

async fn dispatch_http_request(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, on_send_ran: &mut bool) -> Res {
  let has_global = state.has_global_hooks.load(Ordering::Acquire);
  let has_req_event = state.ctx.has_hooks_of::<ServerRequestEvent>();
  let pausable = has_global && state.has_route_timeout_override.load(Ordering::Acquire);
  let mut dl = if pausable { RequestDeadline::from_ms(state.config.request_timeout_ms, true) } else { RequestDeadline::lazy(state.config.request_timeout_ms) };
  if has_req_event {
    let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
    with_dl(&mut dl, async { state.ctx.cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? }).await?;
    if res.is_finalized() {
      if has_global && !snap.global_hooks.on_send.is_empty() {
        *on_send_ran = true;
        with_dl(&mut dl, run_on_send_hooks(&snap.global_hooks.on_send, req, res)).await?;
      }
      return Ok(());
    }
  }
  if !has_global {
    if let Some(data) = dispatch_route_and_fallbacks(state, snap, req, res, &dl).await? {
      res.apply_data(data);
    }
    return Ok(());
  }
  let hooks = &snap.global_hooks;
  if !hooks.pre_handlers.is_empty() {
    with_dl(&mut dl, run_pre_handlers(&hooks.pre_handlers, req, res)).await?;
  }
  if !res.is_finalized() {
    let out = if hooks.middlewares.is_empty() {
      dispatch_route_and_fallbacks(state, snap, req, res, &dl).await?
    } else {
      let chain = super::run_mw_step(Arc::new(GlobalMwCtx { state: Arc::clone(state), snap: Arc::clone(snap), req: req.clone(), res: res.clone(), dl: dl.clone() }), 0);
      if dl.state.is_none() { with_lazy_deadline(dl.timeout_ms, &mut dl.base, chain).await? } else { with_pausable_deadline(&dl, chain).await? }
    };
    if let Some(data) = out {
      res.apply_data(data);
    }
  }
  if !hooks.on_send.is_empty() {
    *on_send_ran = true;
    with_dl(&mut dl, run_on_send_hooks(&hooks.on_send, req, res)).await?;
  }
  Ok(())
}

struct GlobalMwCtx {
  state: Arc<ServerState>,
  snap: Arc<DispatchSnapshot>,
  req: Request,
  res: Response,
  dl: RequestDeadline,
}
impl super::MwChainCtx for GlobalMwCtx {
  #[inline]
  fn middlewares(&self) -> &[super::HttpMiddleware] {
    &self.snap.global_hooks.middlewares
  }
  #[inline]
  fn req(&self) -> &Request {
    &self.req
  }
  #[inline]
  fn res(&self) -> &Response {
    &self.res
  }
  #[inline]
  fn finish(self: Arc<Self>) -> RouteOut {
    Box::pin(async move { dispatch_route_and_fallbacks(&self.state, &self.snap, &self.req, &self.res, &self.dl).await })
  }
}

fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
  Box::pin(async move {
    let Some((_, entry, params)) = ctx.3.get(idx) else { return Ok(None) };
    let (state, res, dl) = (&ctx.0, &ctx.2, &ctx.4);
    if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() {
      let check_req = params.as_ref().map_or_else(|| ctx.1.clone(), |p| ctx.1.with_step(Some(Arc::clone(p)), None));
      if route_bailed(state, check_req, &entry.0) {
        return run_chain(ctx, idx + 1).await;
      }
    }
    let _override_guard = apply_route_request_overrides(&ctx.1, state, &entry.0.options);
    let next: RouteNext = if idx + 1 >= ctx.3.len() {
      noop_next()
    } else {
      let n = Arc::clone(&ctx);
      Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
    };
    ctx.5.store(true, Ordering::Release);
    let step_req = ctx.1.with_step(params.clone(), Some(Arc::clone(&entry.0)));
    let result = invoke_route_entry(state, entry, step_req, res, next, dl).await;
    if result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized() {
      ctx.1.set_matched_route(&entry.0);
    }
    result
  })
}

#[derive(serde::Serialize)]
struct ProblemDetailsBody<'a> {
  #[serde(rename = "type")]
  kind: &'static str,
  title: &'static str,
  status: u16,
  detail: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  code: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct LegacyErrorBody<'a> {
  status: u16,
  message: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  code: Option<&'a str>,
}

fn write_error_json(format: ErrorFormat, status: u16, msg: &str, code: Option<&str>) -> (NativeBytes, ntex::http::header::HeaderValue) {
  const CT_PROBLEM: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static("application/problem+json");
  const CT_JSON: ntex::http::header::HeaderValue = ntex::http::header::HeaderValue::from_static("application/json");
  let (bytes, ct) = match format {
    ErrorFormat::ProblemDetails => (serde_json::to_vec(&ProblemDetailsBody { kind: "about:blank", title: default_status_message(status), status, detail: msg, code }).unwrap_or_default(), CT_PROBLEM),
    ErrorFormat::Legacy => (serde_json::to_vec(&LegacyErrorBody { status, message: msg, code }).unwrap_or_default(), CT_JSON),
  };
  (NativeBytes::from(bytes), ct)
}

async fn handle_error(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, mut err: ServerError, deadline: Option<tokio::time::Instant>) {
  res.reset_for_error();
  if state.has_error_hooks.load(Ordering::Acquire) {
    for h in snap.global_hooks.on_error.iter() {
      match with_deadline(deadline, async { Ok(AssertUnwindSafe(h(err.clone(), req.clone(), res.clone())).catch_unwind().await) }).await {
        Ok(Ok(Err(next_err))) if !res.is_finalized() => err = next_err,
        Ok(_) => {}
        Err(_) => break,
      }
      if res.is_finalized() {
        return;
      }
    }
  }
  if state.ctx.has_hooks_of::<ServerErrorEvent>() {
    let p = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
    let _ = with_deadline(deadline, async {
      let _ = AssertUnwindSafe(state.ctx.cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) }))).catch_unwind().await;
      Ok(())
    })
    .await;
    if res.is_finalized() {
      return;
    }
  }
  let (status, msg, code, extra) = match err {
    ServerError::Http(e) => (e.status, e.message, e.code, e.headers),
    ServerError::Internal(_) | ServerError::Core(_) => {
      (500, if state.config.expose_internal_errors { err.to_string() } else { default_status_message(500).into() }, Some("INTERNAL_ERROR".into()), vec![])
    }
  };
  let (body, ct) = write_error_json(state.config.error_format, status, &msg, code.as_deref());
  res.finish_native_with(
    |d| {
      d.set_status(status);
      for (k, v) in extra {
        d.headers.append_sanitized(&k, &v);
      }
      d.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, ct);
    },
    (!body.is_empty()).then_some(NativeBody::Bytes(body)),
  );
}
