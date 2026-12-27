use super::{ActiveGuard, DispatchSnapshot, OnErrorHook, Res, RouteEntry, RouteNext, RouteOut, ServerState, run_on_send_hooks, run_pre_handlers};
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
use ntex::http::header::{self, HeaderValue};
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

struct RequestOverrideGuard<'a> {
  req: &'a Request,
  prev_body_limit: Option<usize>,
  #[cfg(feature = "compression")]
  prev_decompression: Option<u8>,
}
impl Drop for RequestOverrideGuard<'_> {
  fn drop(&mut self) {
    if let Some(prev) = self.prev_body_limit {
      self.req.restore_body_limit_raw(prev);
    }
    #[cfg(feature = "compression")]
    if let Some(prev) = self.prev_decompression {
      self.req.restore_request_decompression_raw(prev);
    }
  }
}

pub(super) fn early_response_native(status: u16, body: &'static [u8], close_hdr: bool) -> (HttpResponseData, Option<NativeBody>) {
  let mut r = HttpResponseData::new(status, Bytes::new());
  if close_hdr {
    r.headers.set_ntex_header(header::CONNECTION, HeaderValue::from_static("close"));
  }
  r.force_close = true;
  (r, (!body.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(body))))
}

#[inline]
fn format_req_id(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  buf[..4].copy_from_slice(b"req-");
  for i in (4..20).rev() {
    buf[i] = HEX[(v & 0xf) as usize];
    v >>= 4;
  }
  buf
}

pub(super) fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData {
  let (mut r, native) = early_response_native(status, body, close_hdr);
  if let Some(nb) = native {
    r.body = nb.into_finalized(None);
  }
  r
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

#[inline]
fn apply_route_request_overrides<'a>(req: &'a Request, state: &ServerState, options: &RouteOptions) -> RequestOverrideGuard<'a> {
  RequestOverrideGuard {
    req,
    prev_body_limit: req.swap_body_limit_raw(options.body_limit.unwrap_or(state.config.body_limit)),
    #[cfg(feature = "compression")]
    prev_decompression: req.swap_request_decompression_raw(options.request_decompression),
  }
}

fn req_timeout_err() -> ServerError {
  HttpError::new(408, Some("Request Timeout")).into()
}

#[inline]
fn noop_next() -> RouteNext {
  static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) })));
  Arc::clone(&NOOP)
}

fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool {
  state.ctx.bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true))
}

fn respond_allow(res: &Response, is_options: bool, allow_hdr: String) -> Res<bool> {
  if is_options {
    res.finish_empty(200, |h| h.set_str("allow", &allow_hdr));
    Ok(true)
  } else {
    Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into())
  }
}

#[inline]
async fn with_deadline<T>(deadline: Option<tokio::time::Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  match deadline {
    Some(dl) => with_lazy_sleep(fut, || tokio::time::sleep_until(dl)).await,
    None => fut.await,
  }
}

#[inline]
async fn with_timeout<T>(ms: u64, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if ms == 0 { fut.await } else { with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(ms))).await }
}

#[inline]
async fn with_dl<T>(dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if dl.timeout_ms == 0 {
    fut.await
  } else if dl.state.is_none() {
    with_lazy_sleep(fut, || tokio::time::sleep_until(*dl.base.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(dl.timeout_ms)))).await
  } else {
    with_deadline(dl.effective(), fut).await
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
  if state.flags.has_app_state.load(Ordering::Acquire) {
    req.attach_app_state(Arc::clone(&snap.app_state));
  }
  if let Some(named) = snap.routes.named_index() {
    req.attach_named_routes(Arc::clone(named));
  }
  let has_headers = !req.headers().is_empty();
  #[cfg(feature = "compression")]
  if has_headers && let Some(ref decomp) = state.request_decompression {
    req.attach_decompression(decomp);
  }
  let req_id_val = state.request_id_header.as_ref().and_then(|h| {
    if has_headers && let Some(existing) = req.headers().get_ntex_joined(h) {
      crate::http::sanitized_header_value(&existing)
    } else {
      HeaderValue::from_bytes(format_req_id(state.ids.req.fetch_add(1, Ordering::Relaxed), &mut [0u8; 20])).ok()
    }
  });
  #[cfg(feature = "compression")]
  let ae = (state.config.compression.enabled && has_headers).then(|| req.headers().get_ntex_joined(&header::ACCEPT_ENCODING)).flatten();
  let is_head = req.method().as_bytes() == b"HEAD";
  let res = Response::new();
  let mut on_send_ran = false;
  let err = match AssertUnwindSafe(dispatch_http_request(state, snap, &req, &res, &mut on_send_ran)).catch_unwind().await {
    Ok(Ok(())) => None,
    Ok(Err(e)) => Some(e),
    Err(p) => Some(ServerError::internal(format!("handler panicked: {}", p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic")))),
  };
  if let Some(e) = err {
    let err_dl = RequestDeadline::from_ms(state.config.request_timeout_ms, false).effective();
    handle_error(state, snap, &req, &res, e, err_dl).await;
    if !on_send_ran && state.flags.has_global_hooks.load(Ordering::Acquire) {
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
    data.headers.set_ntex_if_absent_batch(state.request_id_header.as_ref().zip(req_id_val.as_ref()), &state.security_headers);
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
    data.trailers = None;
  } else {
    #[cfg(feature = "compression")]
    apply_response_compression(&state.config.compression, ae.as_deref(), &mut data, &mut native).await;
    #[cfg(not(feature = "compression"))]
    if native.is_none()
      && let FinalizedBody::Stream { content_length, .. } = &mut data.body
      && content_length.is_none()
    {
      *content_length = single_content_length(&data.headers);
    }
  }
  (data, native)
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
  let body_bytes = match native.take() {
    Some(NativeBody::Bytes(nb)) => Some(nb),
    Some(NativeBody::Stream(ns)) => {
      *native = Some(NativeBody::Stream(match select_compression(comp, data.status, ae, &data.headers, single_content_length(&data.headers)) {
        Some(e) => {
          apply_compression_headers(&mut data.headers, e);
          compress_stream_inner_native(e, ns)
        }
        None => ns,
      }));
      return;
    }
    None => match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
      FinalizedBody::Bytes(b) => Some(cordis_http::bytes_to_native(b)),
      FinalizedBody::Stream { stream, content_length } => {
        let len = content_length.or_else(|| single_content_length(&data.headers));
        match select_compression(comp, data.status, ae, &data.headers, len) {
          Some(e) => {
            apply_compression_headers(&mut data.headers, e);
            *native = Some(NativeBody::Stream(compress_stream_inner_native(e, into_inner(stream))));
          }
          None => data.body = FinalizedBody::Stream { stream, content_length: len },
        }
        return;
      }
      other => {
        data.body = other;
        return;
      }
    },
  };
  if let Some(nb) = body_bytes {
    let out = match select_compression(comp, data.status, ae, &data.headers, Some(nb.len() as u64)) {
      Some(e) => match compress_bytes_inner_native(e, nb.clone()).await {
        Ok(c) => {
          apply_compression_headers(&mut data.headers, e);
          c
        }
        Err(_) => nb,
      },
      None => nb,
    };
    *native = (!out.is_empty()).then_some(NativeBody::Bytes(out));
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
  fn lazy(ms: u64) -> Self {
    Self { timeout_ms: ms, base: None, state: None }
  }

  fn from_ms(ms: u64, pausable: bool) -> Self {
    if ms == 0 { Self::default() } else { Self { timeout_ms: ms, base: Some(tokio::time::Instant::now() + Duration::from_millis(ms)), state: pausable.then(|| Arc::new(DeadlineState::default())) } }
  }

  fn to_pausable(&self) -> Self {
    if self.timeout_ms > 0 && self.state.is_none() {
      Self { timeout_ms: self.timeout_ms, base: self.base.or_else(|| Some(tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms))), state: Some(Arc::new(DeadlineState::default())) }
    } else {
      self.clone()
    }
  }

  fn effective(&self) -> Option<tokio::time::Instant> {
    let base = self.base.or_else(|| (self.timeout_ms > 0).then(|| tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms)))?;
    let extra = self.state.as_ref().map_or(0, |s| s.extra_ns.load(Ordering::Acquire));
    Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
  }

  fn is_paused(&self) -> bool {
    self.state.as_ref().is_some_and(|s| s.depth.load(Ordering::Acquire) > 0)
  }
}

type RouteCandidate<'a> = (u64, &'a Arc<RouteEntry>, Option<Arc<MatchedParams>>);

#[inline]
async fn with_lazy_sleep<T>(fut: impl Future<Output = Res<T>>, mut make_sleep: impl FnMut() -> tokio::time::Sleep) -> Res<T> {
  futures_util::pin_mut!(fut);
  let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
  std::future::poll_fn(|cx| {
    if let std::task::Poll::Ready(res) = fut.as_mut().poll(cx) {
      return std::task::Poll::Ready(res);
    }
    if sleep.get_or_insert_with(|| Box::pin(make_sleep())).as_mut().poll(cx).is_ready() {
      return std::task::Poll::Ready(Err(req_timeout_err()));
    }
    std::task::Poll::Pending
  })
  .await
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
    if first {
      st.notify.notify_waiters();
    }
    (st, first.then(tokio::time::Instant::now))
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
  if !state.flags.has_fallbacks.load(Ordering::Acquire) {
    return Ok(false);
  }
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  for id in snap.fallbacks.index.match_longest_first(req.path()) {
    let Some(entry) = snap.fallbacks.fallbacks.get(&id) else { continue };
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

#[inline]
async fn invoke_route_entry(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
  if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() {
    return with_route_timeout(entry.0.options.timeout_ms, dl, (entry.1)(req, res.clone(), next)).await;
  }
  with_route_timeout(entry.0.options.timeout_ms, dl, async {
    let h = Arc::clone(&entry.1);
    let rc = req.clone();
    let rsc = res.clone();
    let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.0) });
    state.ctx.cascade_async::<ServerRouteRequestEvent, _>(p, move || Box::pin(async move { Ok(h(rc, rsc, next).await) }) as BoxFuture<'static, _>).await.map_err(ServerError::from)?
  })
  .await
}

fn resolve_other_methods(state: &ServerState, req: &Request, res: &Response, is_options: bool, has_route_check: bool, other_methods: Vec<RouteCandidate<'_>>) -> Res<bool> {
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
  respond_allow(res, is_options, allowed.into_iter().collect::<Vec<_>>().join(", "))
}

async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
  let is_options = req.method().as_bytes() == b"OPTIONS";
  if is_options && req.path() == "*" {
    res.finish_empty(200, |h| h.set_str("allow", &snap.routes.server_allow_header()));
    return Ok(None);
  }
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  let mut all_bailed = false;
  let out = match snap.routes.lookup(req.method(), req.path(), has_route_check) {
    RouteLookup::Single(entry, params) => {
      let req_for_route = params.map_or_else(|| req.clone(), |p| req.with_params(p));
      if has_route_check && route_bailed(state, req_for_route.clone(), &entry.0) {
        all_bailed = true;
        None
      } else {
        let _g = apply_route_request_overrides(req, state, &entry.0.options);
        req.set_matched_route(&entry.0);
        invoke_route_entry(state, entry, req_for_route, res, noop_next(), dl).await?
      }
    }
    RouteLookup::Matched(matched) => {
      let ctx = Arc::new((Arc::clone(state), req.clone(), res.clone(), matched.into_iter().map(|(id, e, p)| (id, Arc::clone(e), p)).collect(), dl.to_pausable(), AtomicBool::new(false)));
      let out = run_chain(Arc::clone(&ctx), 0).await?;
      all_bailed = has_route_check && !ctx.5.load(Ordering::Acquire);
      out
    }
    RouteLookup::MethodNotAllowed(allow_hdr) => {
      respond_allow(res, is_options, allow_hdr)?;
      return Ok(None);
    }
    RouteLookup::OtherMethods(other) => {
      if resolve_other_methods(state, req, res, is_options, has_route_check, other)? {
        return Ok(None);
      }
      None
    }
    RouteLookup::NotFound => None,
  };
  if out.is_some() {
    return Ok(out);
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
  let has_global = state.flags.has_global_hooks.load(Ordering::Acquire);
  let mut dl = if has_global && state.flags.has_route_timeout_override.load(Ordering::Acquire) {
    RequestDeadline::from_ms(state.config.request_timeout_ms, true)
  } else {
    RequestDeadline::lazy(state.config.request_timeout_ms)
  };
  if state.ctx.has_hooks_of::<ServerRequestEvent>() {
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
      if dl.state.is_none() { with_dl(&mut dl, chain).await? } else { with_pausable_deadline(&dl, chain).await? }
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
    let state = &ctx.0;
    let res = &ctx.2;
    let dl = &ctx.4;
    if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() && route_bailed(state, params.as_ref().map_or_else(|| ctx.1.clone(), |p| ctx.1.with_step(Some(Arc::clone(p)), None)), &entry.0) {
      return run_chain(ctx, idx + 1).await;
    }
    let _override_guard = apply_route_request_overrides(&ctx.1, state, &entry.0.options);
    let next: RouteNext = if idx + 1 >= ctx.3.len() {
      noop_next()
    } else {
      let n = Arc::clone(&ctx);
      Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
    };
    ctx.5.store(true, Ordering::Release);
    let result = invoke_route_entry(state, entry, ctx.1.with_step(params.clone(), Some(Arc::clone(&entry.0))), res, next, dl).await;
    if result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized() {
      ctx.1.set_matched_route(&entry.0);
    }
    result
  })
}

#[cfg(feature = "json")]
fn write_error_json(format: ErrorFormat, status: u16, message: &str, code: Option<&str>) -> (NativeBytes, HeaderValue) {
  #[derive(serde::Serialize)]
  struct LegacyError<'a> {
    status: u16,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
  }
  #[derive(serde::Serialize)]
  struct ProblemDetailsError<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'static str,
    status: u16,
    detail: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
  }
  match format {
    ErrorFormat::Legacy => (NativeBytes::from(serde_json::to_vec(&LegacyError { status, message, code }).unwrap_or_default()), HeaderValue::from_static("application/json")),
    ErrorFormat::ProblemDetails => (
      NativeBytes::from(serde_json::to_vec(&ProblemDetailsError { kind: "about:blank", title: default_status_message(status), status, detail: message, code }).unwrap_or_default()),
      HeaderValue::from_static("application/problem+json"),
    ),
  }
}

#[cfg(not(feature = "json"))]
fn write_error_postcard(format: ErrorFormat, status: u16, message: &str, code: Option<&str>) -> (NativeBytes, HeaderValue) {
  #[derive(serde::Serialize)]
  struct LegacyError<'a> {
    status: u16,
    message: &'a str,
    code: Option<&'a str>,
  }
  #[derive(serde::Serialize)]
  struct ProblemDetailsError<'a> {
    kind: &'static str,
    title: &'static str,
    status: u16,
    detail: &'a str,
    code: Option<&'a str>,
  }
  let bytes = match format {
    ErrorFormat::Legacy => cordis_integrity::codec::encode_postcard(&LegacyError { status, message, code }).unwrap_or_default(),
    ErrorFormat::ProblemDetails => {
      cordis_integrity::codec::encode_postcard(&ProblemDetailsError { kind: "about:blank", title: default_status_message(status), status, detail: message, code }).unwrap_or_default()
    }
  };
  (NativeBytes::from(bytes), HeaderValue::from_static(POSTCARD_CONTENT_TYPE))
}

async fn run_error_hook(h: &OnErrorHook, req: &Request, res: &Response, err: &mut ServerError, deadline: Option<tokio::time::Instant>) -> bool {
  match with_deadline(deadline, async { Ok(AssertUnwindSafe(h(err.clone(), req.clone(), res.clone())).catch_unwind().await) }).await {
    Ok(Ok(Err(next_err))) if !res.is_finalized() => *err = next_err,
    Ok(_) => {}
    Err(_) => return false,
  }
  !res.is_finalized()
}

async fn handle_error(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, mut err: ServerError, deadline: Option<tokio::time::Instant>) {
  res.reset_for_error();
  if state.flags.has_error_hooks.load(Ordering::Acquire) {
    let mut keep_going = true;
    if !snap.error_hooks.hooks.is_empty() {
      for id in snap.error_hooks.index.match_longest_first(req.path()) {
        let Some(h) = snap.error_hooks.hooks.get(&id) else { continue };
        if !run_error_hook(h, req, res, &mut err, deadline).await {
          keep_going = false;
          break;
        }
      }
      if res.is_finalized() {
        return;
      }
    }
    if keep_going {
      for h in snap.global_hooks.on_error.iter() {
        if !run_error_hook(h, req, res, &mut err, deadline).await {
          break;
        }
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
  #[cfg(feature = "json")]
  let (body, ct) = write_error_json(state.config.error_format, status, &msg, code.as_deref());
  #[cfg(not(feature = "json"))]
  let (body, ct) = write_error_postcard(state.config.error_format, status, &msg, code.as_deref());
  res.finish_native_with(
    |d| {
      d.set_status(status);
      for (k, v) in extra {
        d.headers.append_sanitized(&k, &v);
      }
      d.headers.set_ntex_header(header::CONTENT_TYPE, ct);
    },
    (!body.is_empty()).then_some(NativeBody::Bytes(body)),
  );
}
