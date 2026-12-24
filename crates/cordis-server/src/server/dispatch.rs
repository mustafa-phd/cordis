use super::{ActiveGuard, DispatchSnapshot, Res, RouteEntry, RouteNext, RouteOut, ServerState, run_mw_chain, run_on_send_hooks, run_pre_handlers};
use crate::events::*;
#[cfg(feature = "compression")]
use crate::http::compression::{apply_compression_headers, compress_bytes_native_inner, compress_stream_native_inner, select_compression};
use crate::protocol::*;
use crate::request::{MatchedParams, Request};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody, Response};
use crate::router::RouteLookup;
use crate::{Headers, NativeBytes, fmt_stack};
use bytes::Bytes;
#[cfg(feature = "compression")]
use cordis_core::lock::into_inner;
use cordis_core::lock::lock;
use cordis_http::NativeBytesWriter;
use futures_util::{FutureExt, future::BoxFuture};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, LazyLock, Mutex, atomic::Ordering};
use std::time::Duration;
use tokio::sync::watch;

type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(u64, Arc<RouteEntry>, Option<Arc<MatchedParams>>)>, RequestDeadline)>;

fn early_response_native(status: u16, body: &'static [u8], close_hdr: bool) -> (HttpResponseData, Option<NativeBody>) {
  let mut r = HttpResponseData::new(status, Bytes::new());
  if close_hdr {
    r.headers.set_str("connection", "close");
  }
  r.force_close = true;
  (r, (!body.is_empty()).then(|| NativeBody::Bytes(NativeBytes::from_static(body))))
}
pub(super) fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData {
  let (mut r, native) = early_response_native(status, body, close_hdr);
  if let Some(nb) = native {
    r.body = nb.into_finalized(None);
  }
  r
}
pub(super) fn check_early_reject_native(state: &ServerState, hbytes: usize) -> Option<(HttpResponseData, Option<NativeBody>)> {
  if state.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
    return Some(early_response_native(503, b"Service Unavailable", true));
  }
  if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
    return Some(early_response_native(431, b"Request Header Fields Too Large", true));
  }
  None
}

fn single_content_length(headers: &Headers) -> Option<u64> {
  let mut it = headers.get_all_iter("content-length");
  it.next().filter(|_| it.next().is_none())?.parse::<u64>().ok()
}

pub(super) async fn execute_http_pipeline(state: Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
  let snap = state.load_dispatch();
  let (mut data, native) = execute_http_pipeline_native(&state, &snap, req, hbytes).await;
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
  let req_id_val: Option<ntex::http::header::HeaderValue> = state.request_id_header.as_ref().and_then(|h| {
    if let Some(existing) = req.headers().get_ntex_joined(h) {
      ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(&existing).as_bytes()).ok()
    } else {
      let mut buf = [0u8; 20];
      ntex::http::header::HeaderValue::from_bytes(fmt_stack(format_args!("req-{:016x}", state.next_req_id.fetch_add(1, Ordering::Relaxed)), &mut buf)).ok()
    }
  });
  #[cfg(feature = "compression")]
  let ae = if state.config.compression.enabled { req.headers().get_joined("accept-encoding") } else { None };
  let (is_head, res, mut on_send_ran) = (req.method().eq_ignore_ascii_case("HEAD"), Response::new(), false);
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
  let (mut data, mut native) = res.finalize_native();
  if let (Some(h), Some(id)) = (state.request_id_header.as_ref(), req_id_val.as_ref()) {
    data.headers.set_ntex_if_absent(h, id);
  }
  for (k, v) in &state.security_headers {
    data.headers.set_ntex_if_absent(k, v);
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
async fn apply_response_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, native: &mut Option<NativeBody>) {
  let hdr_cl = single_content_length(&data.headers);
  match native.take() {
    Some(NativeBody::Bytes(nb)) => *native = Some(NativeBody::Bytes(try_compress_bytes_native(comp, data.status, &mut data.headers, ae, nb.clone()).await.unwrap_or(nb))),
    Some(NativeBody::Stream(ns)) => {
      *native = Some(NativeBody::Stream(if let Some(e) = select_compression(comp, data.status, ae, &data.headers, hdr_cl) {
        apply_compression_headers(&mut data.headers, e);
        compress_stream_native_inner(e, ns)
      } else {
        ns
      }));
    }
    None => match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
      FinalizedBody::Bytes(b) => {
        if let Some(c) = try_compress_bytes_native(comp, data.status, &mut data.headers, ae, Bytes::clone(&b)).await {
          *native = Some(NativeBody::Bytes(c));
        } else {
          data.body = FinalizedBody::Bytes(b);
        }
      }
      FinalizedBody::Stream { stream, content_length } => {
        let len = content_length.or(hdr_cl);
        if let Some(e) = select_compression(comp, data.status, ae, &data.headers, len) {
          apply_compression_headers(&mut data.headers, e);
          *native = Some(NativeBody::Stream(compress_stream_native_inner(e, into_inner(stream))));
        } else {
          data.body = FinalizedBody::Stream { stream, content_length: len };
        }
      }
      other => data.body = other,
    },
  }
}
#[cfg(feature = "compression")]
async fn try_compress_bytes_native<B: AsRef<[u8]> + Send + 'static>(comp: &CompressionConfig, status: u16, headers: &mut Headers, ae: Option<&str>, bytes: B) -> Option<NativeBytes> {
  let e = select_compression(comp, status, ae, headers, Some(bytes.as_ref().len() as u64))?;
  let c = compress_bytes_native_inner(e, bytes).await.ok()?;
  apply_compression_headers(headers, e);
  Some(c)
}

#[derive(Default)]
struct PauseClock {
  depth: usize,
  started: Option<tokio::time::Instant>,
  extra_ns: u64,
}
struct DeadlineState {
  clock: Mutex<PauseClock>,
  pause: watch::Sender<bool>,
}
#[derive(Clone, Default)]
struct RequestDeadline {
  base: Option<tokio::time::Instant>,
  state: Option<Arc<DeadlineState>>,
}
impl RequestDeadline {
  fn from_ms(ms: u64, pausable: bool) -> Self {
    if ms == 0 { Self::default() } else { Self { base: Some(tokio::time::Instant::now() + Duration::from_millis(ms)), state: pausable.then(Self::new_state) } }
  }
  fn new_state() -> Arc<DeadlineState> {
    let (pause, _) = watch::channel(false);
    Arc::new(DeadlineState { clock: Mutex::new(PauseClock::default()), pause })
  }
  fn to_pausable(&self) -> Self {
    if self.base.is_some() && self.state.is_none() { Self { base: self.base, state: Some(Self::new_state()) } } else { self.clone() }
  }
  fn effective(&self) -> Option<tokio::time::Instant> {
    let base = self.base?;
    let extra = self.state.as_ref().map_or(0, |s| lock(&s.clock).extra_ns);
    Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
  }
  fn is_paused(&self) -> bool {
    self.state.as_ref().is_some_and(|s| lock(&s.clock).depth > 0)
  }
  fn subscribe_pause(&self) -> Option<watch::Receiver<bool>> {
    self.state.as_ref().map(|s| s.pause.subscribe())
  }
}

fn req_timeout_err() -> ServerError {
  HttpError::new(408, Some("Request Timeout")).into()
}
async fn with_timeout<T>(ms: u64, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if ms == 0 { fut.await } else { tokio::time::timeout(Duration::from_millis(ms), fut).await.unwrap_or_else(|_| Err(req_timeout_err())) }
}
async fn with_deadline<T>(deadline: Option<tokio::time::Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  match deadline {
    None => fut.await,
    Some(dl) if tokio::time::Instant::now() >= dl => Err(req_timeout_err()),
    Some(dl) => tokio::time::timeout_at(dl, fut).await.unwrap_or_else(|_| Err(req_timeout_err())),
  }
}
async fn with_route_timeout<T>(override_ms: Option<u64>, dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(ms) = override_ms else {
    if dl.is_paused() {
      return fut.await;
    }
    if let Some(mut rx) = dl.subscribe_pause() {
      return with_pausable_deadline(dl, &mut rx, fut).await;
    }
    return with_deadline(dl.effective(), fut).await;
  };
  struct PauseGuard<'a>(Option<&'a DeadlineState>);
  impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
      if let Some(st) = self.0 {
        let mut c = lock(&st.clock);
        c.depth = c.depth.saturating_sub(1);
        if c.depth == 0 {
          if let Some(start) = c.started.take() {
            c.extra_ns = c.extra_ns.saturating_add(start.elapsed().as_nanos().min(u64::MAX as u128) as u64);
          }
          drop(c);
          let _ = st.pause.send(false);
        }
      }
    }
  }
  let guard = if let Some(st) = dl.state.as_deref() {
    let mut c = lock(&st.clock);
    c.depth += 1;
    let first = c.depth == 1;
    if first {
      c.started = Some(tokio::time::Instant::now());
    }
    drop(c);
    if first {
      let _ = st.pause.send(true);
    }
    PauseGuard(Some(st))
  } else {
    PauseGuard(None)
  };
  let out = with_timeout(ms, fut).await;
  drop(guard);
  out
}
async fn with_pausable_deadline<T>(dl: &RequestDeadline, pause_rx: &mut watch::Receiver<bool>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  use futures_util::future::{Either, select};
  let timer = async move {
    loop {
      if *pause_rx.borrow_and_update() {
        while *pause_rx.borrow_and_update() {
          if pause_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
          }
        }
        continue;
      }
      let Some(target) = dl.effective() else {
        std::future::pending::<()>().await;
        return;
      };
      if tokio::time::Instant::now() >= target {
        return;
      }
      let outcome = {
        let (sleep, changed) = (tokio::time::sleep_until(target), pause_rx.changed());
        futures_util::pin_mut!(sleep, changed);
        match select(sleep, changed).await {
          Either::Left(_) => Some(true),
          Either::Right((Err(_), _)) => None,
          Either::Right((Ok(()), _)) => Some(false),
        }
      };
      match outcome {
        Some(true) => {
          if !*pause_rx.borrow() && dl.effective().is_some_and(|t| tokio::time::Instant::now() >= t) {
            return;
          }
        }
        None => {
          if let Some(t) = dl.effective() {
            tokio::time::sleep_until(t).await;
          }
          return;
        }
        Some(false) => {}
      }
    }
  };
  futures_util::pin_mut!(fut, timer);
  match select(fut, timer).await {
    Either::Left((res, _)) => res,
    Either::Right(_) => Err(req_timeout_err()),
  }
}
fn noop_next() -> RouteNext {
  static NOOP: LazyLock<RouteNext> = LazyLock::new(|| Arc::new(|| Box::pin(async { Ok(None) })));
  Arc::clone(&NOOP)
}
fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool {
  state.ctx.events().bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true))
}
fn lowercase_method(m: &str) -> Cow<'static, str> {
  ["get", "post", "put", "delete", "head", "options", "patch", "connect", "trace"].into_iter().find(|&k| k.eq_ignore_ascii_case(m)).map_or_else(|| Cow::Owned(m.to_ascii_lowercase()), Cow::Borrowed)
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
    req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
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
    state.ctx.events().cascade_async::<ServerRouteRequestEvent, _>(p, cb).await.map_err(ServerError::from)?
  })
  .await
}

async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, dl: &RequestDeadline) -> Res<Option<HttpResponseData>> {
  let method = lowercase_method(req.method());
  let has_route_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  let lookup = snap.routes.lookup(&method, req.path(), has_route_check);
  let out = match lookup {
    RouteLookup::Single(entry, params) => {
      let req = params.map_or_else(|| req.clone(), |p| req.with_params_arc(p));
      req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
      if has_route_check && route_bailed(state, req.clone(), &entry.0) { None } else { invoke_route_entry(state, &entry, req, res, noop_next(), dl).await? }
    }
    RouteLookup::Matched(matched) => run_chain(Arc::new((Arc::clone(state), req.clone(), res.clone(), matched, dl.to_pausable())), 0).await?,
    RouteLookup::MethodNotAllowed(allow_hdr) => return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allow_hdr).into()),
    RouteLookup::OtherMethods(other_methods) => {
      let mut allowed = BTreeSet::new();
      for (_, entry, params) in other_methods {
        if has_route_check && route_bailed(state, params.map_or_else(|| req.clone(), |p| req.with_params_arc(p)), &entry.0) {
          continue;
        }
        let RouteKind::Http { method: ref rm } = entry.0.kind;
        let up = rm.to_ascii_uppercase();
        if up == "GET" {
          allowed.insert("HEAD".to_owned());
        }
        allowed.insert(up);
      }
      if !allowed.is_empty() {
        return Err(HttpError::new(405, Some("Method Not Allowed")).with_header("allow", allowed.into_iter().collect::<Vec<_>>().join(", ")).into());
      }
      None
    }
    RouteLookup::NotFound => None,
  };
  if let Some(data) = out {
    return Ok(Some(data));
  }
  if !res.is_finalized() && !run_fallbacks(state, snap, req, res, dl).await? {
    return Err(HttpError::new(404, Some("Not Found")).into());
  }
  Ok(None)
}

async fn dispatch_http_request(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, on_send_ran: &mut bool) -> Res {
  let has_global = state.has_global_hooks.load(Ordering::Acquire);
  let dl = RequestDeadline::from_ms(state.config.request_timeout_ms, has_global);
  if state.ctx.has_hooks_of::<ServerRequestEvent>() {
    let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
    with_deadline(dl.effective(), async { state.ctx.events().cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await.map_err(ServerError::from)? }).await?;
    if res.is_finalized() {
      if has_global {
        *on_send_ran = true;
        with_deadline(dl.effective(), run_on_send_hooks(&snap.global_hooks.on_send, req, res)).await?;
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
  with_deadline(dl.effective(), run_pre_handlers(&hooks.pre_handlers, req, res)).await?;
  if !res.is_finalized() {
    let out = if hooks.middlewares.is_empty() {
      dispatch_route_and_fallbacks(state, snap, req, res, &dl).await?
    } else {
      let (st, sn, mw_dl) = (Arc::clone(state), Arc::clone(snap), dl.clone());
      let chain = run_mw_chain(Arc::clone(&hooks.middlewares), req.clone(), res.clone(), move |r, rs| {
        let (st, sn, mw_dl) = (Arc::clone(&st), Arc::clone(&sn), mw_dl.clone());
        Box::pin(async move { dispatch_route_and_fallbacks(&st, &sn, &r, &rs, &mw_dl).await }) as RouteOut
      });
      match dl.subscribe_pause() {
        Some(mut rx) => with_pausable_deadline(&dl, &mut rx, chain).await?,
        None => chain.await?,
      }
    };
    if let Some(data) = out {
      res.apply_data(data);
    }
  }
  *on_send_ran = true;
  with_deadline(dl.effective(), run_on_send_hooks(&hooks.on_send, req, res)).await?;
  Ok(())
}

fn run_chain(ctx: ChainCtx, idx: usize) -> RouteOut {
  Box::pin(async move {
    let Some((_, entry, params)) = ctx.3.get(idx) else { return Ok(None) };
    let (state, res, dl) = (&ctx.0, &ctx.2, &ctx.4);
    let req = params.as_ref().map_or_else(|| ctx.1.clone(), |p| ctx.1.with_params_arc(Arc::clone(p)));
    req.set_body_limit(entry.0.options.body_limit.unwrap_or(state.config.body_limit));
    if state.ctx.has_hooks_of::<ServerRouteCheckEvent>() && route_bailed(state, req.clone(), &entry.0) {
      return run_chain(ctx, idx + 1).await;
    }
    let next: RouteNext = if idx + 1 >= ctx.3.len() {
      noop_next()
    } else {
      let n = Arc::clone(&ctx);
      Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
    };
    invoke_route_entry(state, entry, req, res, next, dl).await
  })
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
      let _ = AssertUnwindSafe(state.ctx.events().cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) }))).catch_unwind().await;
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
  let mut w = NativeBytesWriter::default();
  let (ct, mut val) = match state.config.error_format {
    ErrorFormat::ProblemDetails => ("application/problem+json", serde_json::json!({ "type": "about:blank", "title": default_status_message(status), "status": status, "detail": msg })),
    ErrorFormat::Legacy => ("application/json", serde_json::json!({ "status": status, "message": msg })),
  };
  if let Some(c) = code {
    val["code"] = c.into();
  }
  let _ = serde_json::to_writer(&mut w, &val);
  let body = w.0.freeze();
  res.finish_native_with(
    |d| {
      d.set_status(status);
      for (k, v) in extra {
        d.headers.append_sanitized(&k, &v);
      }
      d.headers.set_str("content-type", ct);
    },
    (!body.is_empty()).then_some(NativeBody::Bytes(body)),
  );
}
