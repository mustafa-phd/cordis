use super::router::RouteLookup;
use super::{ActiveGuard, DispatchSnapshot, Res, RouteEntry, RouteNext, RouteOut, ServerState, run_on_send_hooks, run_pre_handlers};
#[cfg(feature = "compression")]
use crate::http::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, apply_compression_headers, select_compression};
use crate::request::{MatchedParams, Request};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody, Response, ResponseInfo};
use crate::{Headers, NativeBytes, events::*, protocol::*};
use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Either};
use ntex::http::header::{self, HeaderValue};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::{borrow::Cow, collections::BTreeSet, future::Future, panic::AssertUnwindSafe, pin::Pin, task::Poll, time::Duration};
use tokio::{sync::Notify, time::Instant};

type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(u64, Arc<RouteEntry>, Option<Arc<MatchedParams>>)>, RequestDeadline, AtomicBool)>;
type RouteCandidate<'a> = (u64, &'a Arc<RouteEntry>, Option<Arc<MatchedParams>>);

pub(super) fn early_response_native(status: u16, body: &'static [u8], close_hdr: bool) -> (HttpResponseData, Option<NativeBody>) {
  let mut r = HttpResponseData::new(status, Bytes::new());
  close_hdr.then(|| r.headers.set_ntex_header(header::CONNECTION, HeaderValue::from_static("close")));
  r.force_close = true;
  (r, (!body.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(body))))
}
pub(super) fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData {
  let (mut r, native) = early_response_native(status, body, close_hdr);
  r.body = native.map_or(r.body, |nb| nb.into_finalized(None));
  r
}
fn format_req_id(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  buf[..4].copy_from_slice(b"req-");
  for i in (4..20).rev() {
    (buf[i], v) = (cordis_integrity::HEX_LOWER[(v & 0xf) as usize], v >> 4);
  }
  buf
}
pub(super) fn check_early_reject_native(state: &ServerState, hbytes: usize) -> Option<(HttpResponseData, Option<NativeBody>)> {
  if state.flags.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
    Some(early_response_native(503, b"Service Unavailable", true))
  } else if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
    Some(early_response_native(431, b"Request Header Fields Too Large", true))
  } else {
    None
  }
}
pub(super) fn single_content_length(headers: &Headers) -> Option<u64> {
  let mut it = headers.get_all_iter("content-length");
  it.next().filter(|_| it.next().is_none())?.parse::<u64>().ok()
}
fn noop_next() -> RouteNext {
  static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) })));
  Arc::clone(&NOOP)
}
fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool {
  state.ctx.bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true))
}
#[inline(always)]
fn apply_route_request_overrides<'a>(req: &'a Request, state: &ServerState, options: &RouteOptions) -> crate::request::RequestOverrideGuard<'a> {
  req.override_guard(
    options.body_limit.unwrap_or(state.config.body_limit),
    #[cfg(feature = "compression")]
    options.request_decompression,
  )
}
fn finish_error_response(res: &Response, format: ErrorFormat, status: u16, msg: &str, code: Option<&str>, set_extra: impl FnOnce(&mut Headers)) {
  let (body, ct) = write_error_body(format, status, msg, code);
  res.finish_native_with(
    |d| {
      d.set_status(status);
      set_extra(&mut d.headers);
      d.headers.set_ntex_header(header::CONTENT_TYPE, ct);
    },
    (!body.is_empty()).then_some(NativeBody::Bytes(body)),
  );
}
fn respond_allow(state: &ServerState, res: &Response, is_options: bool, allow_hdr: Cow<'static, str>) -> Res<bool> {
  let set_allow = |h: &mut Headers| match allow_hdr {
    Cow::Borrowed(s) => h.set_ntex_header(header::ALLOW, HeaderValue::from_static(s)),
    Cow::Owned(ref s) => h.set_str("allow", s),
  };
  if is_options {
    res.finish_with(
      |d| {
        d.set_status(200);
        set_allow(&mut d.headers);
      },
      FinalizedBody::Empty,
    );
    Ok(true)
  } else if !state.flags.has_global_hooks.load(Ordering::Acquire)
    && !state.flags.has_error_hooks.load(Ordering::Acquire)
    && !state.ctx.has_hooks_of::<ServerErrorEvent>()
    && !state.ctx.has_hooks_of::<ServerRequestEvent>()
  {
    finish_error_response(res, state.config.error_format, 405, "Method Not Allowed", None, set_allow);
    Ok(true)
  } else {
    Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr.into_owned()).into())
  }
}
fn panic_message(p: &(dyn std::any::Any + Send)) -> &str {
  p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic")
}
#[inline]
fn deadline_expired(deadline: Option<Instant>) -> bool {
  deadline.is_some_and(|d| Instant::now() >= d)
}
#[inline]
async fn with_deadline<T>(deadline: Option<Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if let Some(dl) = deadline { with_lazy_sleep(fut, || tokio::time::sleep_until(dl)).await } else { fut.await }
}
#[inline]
async fn with_dl<T>(dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if dl.timeout_ms == 0 {
    fut.await
  } else if dl.state.is_none() {
    with_lazy_sleep(fut, || tokio::time::sleep_until(*dl.base.get_or_insert_with(|| Instant::now() + Duration::from_millis(dl.timeout_ms)))).await
  } else {
    with_pausable_deadline(dl, fut).await
  }
}
pub(super) async fn execute_http_pipeline(state: &Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
  let (mut data, native) = execute_http_pipeline_native(state, &state.load_dispatch(), req, hbytes).await;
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
  let has_on_response = state.flags.has_on_response.load(Ordering::Acquire);
  let started_at = has_on_response.then(Instant::now);
  let has_headers = !req.headers().is_empty();
  req.attach_context(
    state.flags.has_app_state.load(Ordering::Acquire).then_some(&snap.app_state),
    snap.routes.named_index(),
    #[cfg(feature = "compression")]
    has_headers.then_some(state.request_decompression.as_ref()).flatten(),
  );
  let req_id_val = state.request_id_header.as_ref().and_then(|h| {
    has_headers
      .then(|| req.headers().get_ntex_joined(h).and_then(|ex| crate::http::sanitized_header_value(&ex)))
      .flatten()
      .or_else(|| HeaderValue::from_bytes(format_req_id(state.ids.req.fetch_add(1, Ordering::Relaxed) + 1, &mut [0u8; 20])).ok())
  });
  #[cfg(feature = "compression")]
  let ae = (state.config.compression.enabled && has_headers).then(|| req.headers().get_ntex_joined(&header::ACCEPT_ENCODING)).flatten();
  let (is_head, res, mut on_send_ran) = (req.method().as_bytes() == b"HEAD", Response::new(), false);
  let has_global = state.flags.has_global_hooks.load(Ordering::Acquire);
  let mut dl = if has_global && state.flags.has_route_timeout_override.load(Ordering::Acquire) {
    RequestDeadline::from_ms(state.config.request_timeout_ms, true)
  } else {
    RequestDeadline { timeout_ms: state.config.request_timeout_ms, base: None, state: None }
  };
  let err = match AssertUnwindSafe(dispatch_http_request(state, snap, &req, &res, &mut on_send_ran, has_global, &mut dl)).catch_unwind().await {
    Ok(Ok(())) => None,
    Ok(Err(e)) => Some(e),
    Err(p) => Some(ServerError::internal(format!("handler panicked: {}", panic_message(&*p)))),
  };
  if let Some(e) = err {
    let err_dl = dl.effective();
    handle_error(state, snap, &req, &res, e, err_dl).await;
    if !on_send_ran && has_global && !deadline_expired(err_dl) {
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
  (!state.security_headers.is_empty() || (state.request_id_header.is_some() && req_id_val.is_some()))
    .then(|| data.headers.set_ntex_if_absent_batch(state.request_id_header.as_ref().zip(req_id_val.as_ref()), &state.security_headers));
  if is_head {
    let content_length = match (native.take(), &data.body) {
      (Some(NativeBody::Bytes(b)), _) => Some(b.len() as u64),
      (None, FinalizedBody::Bytes(b)) => Some(b.len() as u64),
      (None, FinalizedBody::Stream { content_length, .. } | FinalizedBody::Head { content_length }) => content_length.or_else(|| single_content_length(&data.headers)),
      _ => single_content_length(&data.headers),
    };
    (data.body, data.trailers) = (FinalizedBody::Head { content_length }, None);
  } else {
    #[cfg(feature = "compression")]
    apply_response_compression(&state.config.compression, ae.as_deref(), &mut data, &mut native).await;
    if let (None, FinalizedBody::Stream { content_length, .. }) = (&native, &mut data.body) {
      *content_length = content_length.or_else(|| single_content_length(&data.headers));
    }
  }
  if has_on_response && !snap.global_hooks.on_response.is_empty() {
    let latency = started_at.map_or(Duration::ZERO, |t| t.elapsed());
    let request_id = state.request_id_header.as_ref().and_then(|h| data.headers.get_ntex_first(h)).or_else(|| req_id_val.as_ref().and_then(|v| v.to_str().ok())).map(Arc::<str>::from);
    let info = ResponseInfo::new(data.status, latency, request_id, req.matched_route().map(Arc::<str>::from), Arc::<str>::from(req.path()), Arc::new(data.headers.clone()));
    for h in snap.global_hooks.on_response.iter() {
      let _ = AssertUnwindSafe(h(req.clone(), info.clone())).catch_unwind().await;
    }
  }
  (data, native)
}
#[cfg(feature = "compression")]
async fn apply_response_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, native: &mut Option<NativeBody>) {
  bail_if!(!comp.enabled || ae.is_none());
  type S<B> = Pin<Box<dyn futures_util::Stream<Item = Res<B>> + Send>>;
  fn try_comp_s<B: AsRef<[u8]> + Send + 'static>(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, cl: Option<u64>, s: S<B>) -> Result<crate::BoxNativeByteStream, S<B>> {
    let Some(e) = select_compression(comp, data.status, ae, &data.headers, cl) else { return Err(s) };
    apply_compression_headers(&mut data.headers, e);
    Ok(cordis_http::codec::compress_stream_native(e, s, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |err| ServerError::internal(err.to_string())))
  }
  let body_bytes = match native.take() {
    Some(NativeBody::Bytes(nb)) => nb,
    Some(NativeBody::Stream(ns)) => {
      let cl = single_content_length(&data.headers);
      *native = Some(NativeBody::Stream(try_comp_s(comp, ae, data, cl, ns).unwrap_or_else(|ns| ns)));
      return;
    }
    None => match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
      FinalizedBody::Bytes(b) => cordis_http::bytes_to_native(b),
      FinalizedBody::Stream { stream, content_length } => {
        let len = content_length.or_else(|| single_content_length(&data.headers));
        match try_comp_s(comp, ae, data, len, stream) {
          Ok(cs) => *native = Some(NativeBody::Stream(cs)),
          Err(s) => data.body = FinalizedBody::Stream { stream: s, content_length: len },
        }
        return;
      }
      other => return data.body = other,
    },
  };
  let out = match select_compression(comp, data.status, ae, &data.headers, Some(body_bytes.len() as u64)) {
    Some(e) => cordis_http::codec::compress_bytes_offload_native(e, body_bytes.clone(), BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD).await.map_or(body_bytes, |c| {
      apply_compression_headers(&mut data.headers, e);
      c
    }),
    None => body_bytes,
  };
  *native = (!out.is_empty()).then_some(NativeBody::Bytes(out));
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
  base: Option<Instant>,
  state: Option<Arc<DeadlineState>>,
}
impl RequestDeadline {
  fn from_ms(ms: u64, pausable: bool) -> Self {
    if ms == 0 { Self::default() } else { Self { timeout_ms: ms, base: Some(Instant::now() + Duration::from_millis(ms)), state: pausable.then(Default::default) } }
  }
  fn to_pausable(&self) -> Self {
    if self.timeout_ms > 0 && self.state.is_none() {
      Self { timeout_ms: self.timeout_ms, base: self.base.or_else(|| Some(Instant::now() + Duration::from_millis(self.timeout_ms))), state: Some(Default::default()) }
    } else {
      self.clone()
    }
  }
  fn effective(&self) -> Option<Instant> {
    let base = self.base.or_else(|| (self.timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(self.timeout_ms)))?;
    let extra = self.state.as_ref().map_or(0, |s| s.extra_ns.load(Ordering::Acquire));
    Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
  }
}
#[inline]
async fn with_lazy_sleep<T>(fut: impl Future<Output = Res<T>>, mut make_sleep: impl FnMut() -> tokio::time::Sleep) -> Res<T> {
  futures_util::pin_mut!(fut);
  let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
  std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    Poll::Ready(res) => Poll::Ready(res),
    Poll::Pending if sleep.get_or_insert_with(|| Box::pin(make_sleep())).as_mut().poll(cx).is_ready() => Poll::Ready(Err(HttpError::new(408, Some("Request Timeout")).into())),
    Poll::Pending => Poll::Pending,
  })
  .await
}
async fn with_route_timeout<T>(override_ms: Option<u64>, dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(ms) = override_ms else {
    return match (&dl.state, dl.base) {
      (None, Some(base)) => with_deadline(Some(base), fut).await,
      (None, None) if dl.timeout_ms > 0 => with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(dl.timeout_ms))).await,
      (None, None) => fut.await,
      (Some(st), _) if st.depth.load(Ordering::Acquire) > 0 => fut.await,
      _ => with_pausable_deadline(dl, fut).await,
    };
  };
  struct PauseGuard<'a>(Option<(&'a DeadlineState, Option<Instant>)>);
  impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
      if let Some((st, started)) = self.0
        && st.depth.fetch_sub(1, Ordering::AcqRel) == 1
      {
        started.map(|s| st.extra_ns.fetch_add(s.elapsed().as_nanos().min(u64::MAX as u128) as u64, Ordering::AcqRel));
        st.notify.notify_waiters();
      }
    }
  }
  let _guard = PauseGuard(dl.state.as_deref().map(|st| {
    let first = st.depth.fetch_add(1, Ordering::AcqRel) == 0;
    first.then(|| st.notify.notify_waiters());
    (st, first.then(Instant::now))
  }));
  if ms == 0 { fut.await } else { with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(ms))).await }
}
async fn with_pausable_deadline<T>(dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(st) = dl.state.as_deref() else { return with_deadline(dl.effective(), fut).await };
  let timer = async {
    loop {
      let mut notified = std::pin::pin!(st.notify.notified());
      notified.as_mut().enable();
      if st.depth.load(Ordering::Acquire) > 0 {
        notified.await;
      } else {
        let Some(target) = dl.effective() else { return std::future::pending().await };
        let Some(rem) = target.checked_duration_since(Instant::now()) else { return };
        bail_if!(tokio::time::timeout(rem, notified).await.is_err() && st.depth.load(Ordering::Acquire) == 0 && dl.effective().is_some_and(|t| Instant::now() >= t));
      }
    }
  };
  futures_util::pin_mut!(fut, timer);
  match futures_util::future::select(fut, timer).await {
    Either::Left((res, _)) => res,
    Either::Right(_) => Err(HttpError::new(408, Some("Request Timeout")).into()),
  }
}
async fn with_route_timeout_mut<T>(override_ms: Option<u64>, dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if override_ms.is_none() && dl.state.is_none() { with_dl(dl, fut).await } else { with_route_timeout(override_ms, dl, fut).await }
}
async fn run_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &mut RequestDeadline) -> Res<bool> {
  bail_if!(!state.flags.has_fallbacks.load(Ordering::Acquire), Ok(false));
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  for entry in snap.fallbacks.index.match_longest_first(req.path()).into_iter().filter_map(|id| snap.fallbacks.items.get(&id)) {
    let fb_req = req.with_scoped_state(entry.2.clone());
    if has_route_check && route_bailed(state, fb_req.clone(), &entry.0) {
      continue;
    }
    let _g = apply_route_request_overrides(req, state, &entry.0.options);
    res.status(404);
    if let Some(data) = with_route_timeout_mut(entry.0.options.timeout_ms, dl, (entry.1)(fb_req, res.clone(), noop_next())).await? {
      res.apply_data(data);
    }
    bail_if!(res.is_finalized(), Ok(true));
  }
  Ok(false)
}
#[inline]
async fn invoke_route_cascade(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext) -> Res<Option<HttpResponseData>> {
  let (h, rc, rsc) = (Arc::clone(&entry.1), req.clone(), res.clone());
  let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.0) });
  state
    .ctx
    .cascade_async::<ServerRouteRequestEvent, _>(p, move || {
      Box::pin(async move {
        Ok(h(rc, rsc.clone(), next).await.map(|opt| {
          if let Some(d) = opt {
            rsc.apply_data(d);
          }
        }))
      }) as BoxFuture<'static, _>
    })
    .await
    .map_err(ServerError::from)??;
  Ok(None)
}
#[inline]
async fn call_route_entry(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext) -> Res<Option<HttpResponseData>> {
  if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() { (entry.1)(req, res.clone(), next).await } else { invoke_route_cascade(state, entry, req, res, next).await }
}
fn resolve_other_methods(state: &ServerState, req: &Request, res: &Response, is_options: bool, has_route_check: bool, other_methods: Vec<RouteCandidate<'_>>) -> Res<bool> {
  let mut allowed = BTreeSet::new();
  for (_, entry, params) in other_methods {
    if has_route_check && route_bailed(state, if params.is_some() || entry.2.is_some() { req.with_step(params, None, entry.2.clone()) } else { req.clone() }, &entry.0) {
      continue;
    }
    let RouteKind::Http { method: ref rm } = entry.0.kind;
    let up = rm.to_ascii_uppercase();
    (up == "GET").then(|| allowed.insert("HEAD".to_owned()));
    allowed.insert(up);
  }
  bail_if!(allowed.is_empty(), Ok(false));
  allowed.insert("OPTIONS".to_owned());
  respond_allow(state, res, is_options, Cow::Owned(allowed.into_iter().collect::<Vec<_>>().join(", ")))
}
async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &mut RequestDeadline) -> Res<Option<HttpResponseData>> {
  let is_options = req.method().as_bytes() == b"OPTIONS";
  bail_if!(is_options && req.path() == "*", {
    res.finish_with(
      |d| {
        d.set_status(200);
        d.headers.set_str("allow", &snap.routes.server_allow_header());
      },
      FinalizedBody::Empty,
    );
    Ok(None)
  });
  let (has_route_check, mut all_bailed) = (state.ctx.has_hooks_of::<ServerRouteCheckEvent>(), false);
  let out = match snap.routes.lookup(req.method(), req.path(), has_route_check) {
    RouteLookup::Single(entry, params) => {
      if has_route_check {
        let params_arc = params.map(Arc::new);
        let check_req = if params_arc.is_some() || entry.2.is_some() { req.with_step(params_arc.clone(), None, entry.2.clone()) } else { req.clone() };
        if route_bailed(state, check_req.clone(), &entry.0) {
          all_bailed = true;
          None
        } else {
          let _g = apply_route_request_overrides(req, state, &entry.0.options);
          req.set_matched(&entry.0, params_arc);
          with_route_timeout_mut(entry.0.options.timeout_ms, dl, call_route_entry(state, entry, check_req, res, noop_next())).await?
        }
      } else {
        let _g = apply_route_request_overrides(req, state, &entry.0.options);
        req.set_matched(&entry.0, params.map(Arc::new));
        let req_for_route = if entry.2.is_some() { req.with_scoped_state(entry.2.clone()) } else { req.clone() };
        with_route_timeout_mut(entry.0.options.timeout_ms, dl, call_route_entry(state, entry, req_for_route, res, noop_next())).await?
      }
    }
    RouteLookup::Matched(matched) => {
      let pausable = dl.to_pausable();
      *dl = pausable.clone();
      let ctx = Arc::new((Arc::clone(state), req.clone(), res.clone(), matched.into_iter().map(|(id, e, p)| (id, Arc::clone(e), p)).collect(), pausable, AtomicBool::new(false)));
      let out = run_chain(Arc::clone(&ctx), 0).await?;
      all_bailed = has_route_check && !ctx.5.load(Ordering::Acquire);
      out
    }
    RouteLookup::MethodNotAllowed(allow_hdr) => return respond_allow(state, res, is_options, allow_hdr).map(|_| None),
    RouteLookup::OtherMethods(other) => {
      bail_if!(resolve_other_methods(state, req, res, is_options, has_route_check, other)?, Ok(None));
      None
    }
    RouteLookup::NotFound => None,
  };
  bail_if!(out.is_some(), Ok(out));
  if all_bailed && !res.is_finalized() {
    let other = snap.routes.other_methods_for_path(req.method(), req.path());
    bail_if!(!other.is_empty() && resolve_other_methods(state, req, res, is_options, true, other)?, Ok(None));
  }
  ensure!(res.is_finalized() || run_fallbacks(state, snap, req, res, dl).await?, HttpError::new(404, Some("Not Found")).into());
  Ok(None)
}
async fn dispatch_http_request(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, on_send_ran: &mut bool, has_global: bool, dl: &mut RequestDeadline) -> Res {
  if state.ctx.has_hooks_of::<ServerRequestEvent>() {
    let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
    with_dl(dl, async { state.ctx.cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? }).await?;
  }
  if !has_global {
    if !res.is_finalized()
      && let Some(data) = dispatch_route_and_fallbacks(state, snap, req, res, dl).await?
    {
      res.apply_data(data);
    }
    return Ok(());
  }
  let hooks = &snap.global_hooks;
  if !res.is_finalized() && !hooks.pre_handlers.is_empty() {
    with_dl(dl, run_pre_handlers(&hooks.pre_handlers, req, res)).await?;
  }
  if !res.is_finalized() {
    let out = if hooks.middlewares.is_empty() {
      dispatch_route_and_fallbacks(state, snap, req, res, dl).await?
    } else {
      let chain = super::run_mw_chain(
        req.clone(),
        res.clone(),
        (Arc::clone(state), Arc::clone(snap), dl.clone()),
        |e| &e.1.global_hooks.middlewares,
        |c| {
          Box::pin(async move {
            let mut sub_dl = c.extra.2.clone();
            dispatch_route_and_fallbacks(&c.extra.0, &c.extra.1, &c.req, &c.res, &mut sub_dl).await
          })
        },
      );
      with_dl(dl, chain).await?
    };
    if let Some(data) = out {
      res.apply_data(data);
    }
  }
  if !hooks.on_send.is_empty() {
    *on_send_ran = true;
    with_dl(dl, run_on_send_hooks(&hooks.on_send, req, res)).await?;
  }
  Ok(())
}
fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
  Box::pin(async move {
    let Some((_, entry, params)) = ctx.3.get(idx) else { return Ok(None) };
    let (state, res, dl) = (&ctx.0, &ctx.2, &ctx.4);
    if state.ctx.has_hooks_of::<ServerRouteCheckEvent>()
      && route_bailed(state, if params.is_some() || entry.2.is_some() { ctx.1.with_step(params.clone(), None, entry.2.clone()) } else { ctx.1.clone() }, &entry.0)
    {
      return run_chain(ctx, idx + 1).await;
    }
    let _g = apply_route_request_overrides(&ctx.1, state, &entry.0.options);
    let next: RouteNext = if idx + 1 >= ctx.3.len() {
      noop_next()
    } else {
      let n = Arc::clone(&ctx);
      Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
    };
    ctx.5.store(true, Ordering::Release);
    struct ChainPersistGuard<'a> {
      req: &'a Request,
      route: &'a Arc<RouteDescriptor>,
      params: Option<&'a Arc<MatchedParams>>,
      armed: bool,
    }
    impl Drop for ChainPersistGuard<'_> {
      fn drop(&mut self) {
        if self.armed {
          self.req.set_matched(self.route, self.params.cloned());
        }
      }
    }
    let mut persist = ChainPersistGuard { req: &ctx.1, route: &entry.0, params: params.as_ref(), armed: true };
    let result = with_route_timeout(entry.0.options.timeout_ms, dl, call_route_entry(state, entry, ctx.1.with_step(params.clone(), Some(Arc::clone(&entry.0)), entry.2.clone()), res, next)).await;
    if !(result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized()) {
      persist.armed = false;
    }
    drop(persist);
    result
  })
}
fn write_error_body(format: ErrorFormat, status: u16, message: &str, code: Option<&str>) -> (NativeBytes, HeaderValue) {
  #[derive(serde::Serialize)]
  struct LegacyError<'a> {
    status: u16,
    message: &'a str,
    #[cfg_attr(feature = "json", serde(skip_serializing_if = "Option::is_none"))]
    code: Option<&'a str>,
  }
  #[derive(serde::Serialize)]
  struct ProblemDetailsError<'a> {
    #[cfg_attr(feature = "json", serde(rename = "type"))]
    kind: &'static str,
    title: &'static str,
    status: u16,
    detail: &'a str,
    #[cfg_attr(feature = "json", serde(skip_serializing_if = "Option::is_none"))]
    code: Option<&'a str>,
  }
  fn encode<T: serde::Serialize>(body: &T, #[cfg_attr(not(feature = "json"), allow(unused_variables))] json_ct: &'static str) -> (NativeBytes, HeaderValue) {
    #[cfg(feature = "json")]
    return (NativeBytes::from(serde_json::to_vec(body).unwrap_or_default()), HeaderValue::from_static(json_ct));
    #[cfg(not(feature = "json"))]
    (NativeBytes::from(cordis_integrity::codec::encode_postcard(body).unwrap_or_default()), HeaderValue::from_static(POSTCARD_CONTENT_TYPE))
  }
  #[cfg(feature = "json")]
  if format == ErrorFormat::Legacy
    && code.is_none()
    && let Some(body) = match (status, message) {
      (404, "Not Found") => Some(&br#"{"status":404,"message":"Not Found"}"#[..]),
      (405, "Method Not Allowed") => Some(&br#"{"status":405,"message":"Method Not Allowed"}"#[..]),
      _ => None,
    }
  {
    return (NativeBytes::from_static(body), HeaderValue::from_static("application/json"));
  }
  match format {
    ErrorFormat::Legacy => encode(&LegacyError { status, message, code }, "application/json"),
    ErrorFormat::ProblemDetails => encode(&ProblemDetailsError { kind: "about:blank", title: default_status_message(status), status, detail: message, code }, "application/problem+json"),
  }
}
async fn handle_error(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, mut err: ServerError, deadline: Option<Instant>) {
  res.reset_for_error();
  let mut timed_out = deadline_expired(deadline);
  if !timed_out && state.flags.has_error_hooks.load(Ordering::Acquire) {
    let scoped = if !snap.error_hooks.items.is_empty() { snap.error_hooks.index.match_longest_first(req.path()) } else { Vec::new() };
    for h in scoped.iter().filter_map(|id| snap.error_hooks.items.get(id)).chain(snap.global_hooks.on_error.iter()) {
      if deadline_expired(deadline) {
        timed_out = true;
        break;
      }
      match with_deadline(deadline, async { Ok(AssertUnwindSafe(h(err.clone(), req.clone(), res.clone())).catch_unwind().await) }).await {
        Ok(Ok(Ok(()))) if res.is_finalized() => return,
        Ok(Ok(Ok(()))) => res.reset_for_error(),
        Ok(Ok(Err(next_err))) => {
          res.reset_for_error();
          err = next_err;
        }
        Ok(Err(payload)) => {
          res.reset_for_error();
          err = ServerError::internal(format!("error hook panicked: {}", panic_message(&*payload)));
        }
        Err(_) => {
          res.reset_for_error();
          timed_out = true;
          break;
        }
      }
    }
  }
  if !timed_out && !deadline_expired(deadline) && state.ctx.has_hooks_of::<ServerErrorEvent>() {
    let p = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
    let ev = with_deadline(deadline, async { Ok(AssertUnwindSafe(state.ctx.cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) }))).catch_unwind().await) }).await;
    match ev {
      Ok(Ok(Ok(_))) if res.is_finalized() => return,
      _ => res.reset_for_error(),
    }
  }
  let (status, msg, code, extra) = match err {
    ServerError::Http(e) => (e.status, e.message, e.code, e.headers),
    ServerError::Internal(_) | ServerError::Core(_) => {
      (500, if state.config.expose_internal_errors { err.to_string() } else { default_status_message(500).into() }, Some("INTERNAL_ERROR".into()), vec![])
    }
  };
  finish_error_response(res, state.config.error_format, status, &msg, code.as_deref(), |h| extra.iter().for_each(|(k, v)| h.append_sanitized(k, v)));
}
