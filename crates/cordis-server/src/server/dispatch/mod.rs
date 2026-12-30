mod error;
mod timeout;

use self::error::{finish_error_response, handle_error, panic_message};
use self::timeout::{RequestDeadline, deadline_expired, with_deadline, with_dl, with_route_timeout, with_route_timeout_mut};
use super::router::RouteLookup;
use super::{ActiveGuard, DispatchSnapshot, Res, RouteEntry, RouteNext, RouteOut, ServerState, run_on_send_hooks, run_pre_handlers};
#[cfg(feature = "compression")]
use crate::http::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, apply_compression_headers, select_compression};
use crate::request::{MatchedParams, Request, RouteStep};
use crate::response::{FinalizedBody, HttpResponseData, Response, ResponseInfo, ResponseRef};
use crate::{Headers, events::*, protocol::*};
use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use ntex::http::header::{self, HeaderValue};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::{borrow::Cow, collections::BTreeSet, panic::AssertUnwindSafe, time::Duration};
use tokio::time::Instant;

type ChainCtx = Arc<(Arc<ServerState>, Request, Response, Vec<(u64, Arc<RouteEntry>, Option<MatchedParams>)>, RequestDeadline, AtomicBool)>;
type RouteCandidate<'a> = (u64, &'a Arc<RouteEntry>, Option<MatchedParams>);

pub(super) fn early_response(status: u16, body: &'static [u8], close_hdr: bool) -> HttpResponseData {
  let mut r = HttpResponseData::new(status, Bytes::new());
  if close_hdr {
    r.headers.set_ntex_header(header::CONNECTION, HeaderValue::from_static("close"));
  }
  r.force_close = true;
  r.body = FinalizedBody::from_static(body);
  r
}

fn format_req_id(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  buf[..4].copy_from_slice(b"req-");
  for i in (4..20).rev() {
    (buf[i], v) = (cordis_integrity::HEX_LOWER[(v & 0xf) as usize], v >> 4);
  }
  buf
}

pub(super) fn check_early_reject(state: &ServerState, hbytes: usize) -> Option<HttpResponseData> {
  if state.flags.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
    Some(early_response(503, b"Service Unavailable", true))
  } else if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
    Some(early_response(431, b"Request Header Fields Too Large", true))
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

pub(super) async fn execute_http_pipeline(state: &Arc<ServerState>, req: Request, hbytes: usize) -> HttpResponseData {
  execute_http_pipeline_with_snap(state, &state.load_dispatch(), req, hbytes).await
}

pub(super) async fn execute_http_pipeline_with_snap(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: Request, hbytes: usize) -> HttpResponseData {
  state.active.fetch_add(1, Ordering::AcqRel);
  let _guard = ActiveGuard(state);
  if let Some(early) = check_early_reject(state, hbytes) {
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
  let mut data = res.into_data();
  if !state.security_headers.is_empty() || (state.request_id_header.is_some() && req_id_val.is_some()) {
    data.headers.set_ntex_if_absent_batch(state.request_id_header.as_ref().zip(req_id_val.as_ref()), &state.security_headers);
  }
  if is_head {
    let content_length = match &data.body {
      FinalizedBody::Bytes(b) => Some(b.len() as u64),
      FinalizedBody::Stream { content_length, .. } | FinalizedBody::NativeStream { content_length, .. } | FinalizedBody::Head { content_length } => {
        content_length.or_else(|| single_content_length(&data.headers))
      }
      FinalizedBody::Empty => single_content_length(&data.headers),
    };
    (data.body, data.trailers) = (FinalizedBody::Head { content_length }, None);
  } else {
    #[cfg(feature = "compression")]
    apply_response_compression(&state.config.compression, ae.as_deref(), &mut data).await;
    match &mut data.body {
      FinalizedBody::Stream { content_length, .. } | FinalizedBody::NativeStream { content_length, .. } => {
        *content_length = content_length.or_else(|| single_content_length(&data.headers));
      }
      _ => {}
    }
  }
  if has_on_response && (!snap.global_hooks.on_response_sync.is_empty() || !snap.global_hooks.on_response.is_empty()) {
    let latency = started_at.map_or(Duration::ZERO, |t| t.elapsed());
    let req_id_str = state.request_id_header.as_ref().and_then(|h| data.headers.get_ntex_first(h)).or_else(|| req_id_val.as_ref().and_then(|v| v.to_str().ok()));
    if !snap.global_hooks.on_response_sync.is_empty() {
      let info_ref = ResponseRef::new(data.status, latency, req_id_str, req.matched_route(), req.path(), &data.headers);
      for h in snap.global_hooks.on_response_sync.iter() {
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| h(&req, &info_ref)));
      }
    }
    if !snap.global_hooks.on_response.is_empty() {
      let info = ResponseInfo::new(data.status, latency, req_id_str.map(Arc::<str>::from), req.matched_route().map(Arc::<str>::from), Arc::<str>::from(req.path()), Arc::new(data.headers.clone()));
      for h in snap.global_hooks.on_response.iter() {
        let _ = AssertUnwindSafe(h(req.clone(), info.clone())).catch_unwind().await;
      }
    }
  }
  data
}

#[cfg(feature = "compression")]
async fn apply_response_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData) {
  bail_if!(!comp.enabled || ae.is_none());
  let body_bytes = match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
    FinalizedBody::Bytes(nb) => nb,
    FinalizedBody::Stream { stream, content_length } => {
      let len = content_length.or_else(|| single_content_length(&data.headers));
      data.body = if let Some(e) = select_compression(comp, data.status, ae, &data.headers, len) {
        apply_compression_headers(&mut data.headers, e);
        let cs = cordis_http::codec::compress_stream_native(e, stream, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |err| ServerError::internal(err.to_string()));
        FinalizedBody::NativeStream { stream: cs, content_length: None }
      } else {
        FinalizedBody::Stream { stream, content_length: len }
      };
      return;
    }
    FinalizedBody::NativeStream { stream, content_length } => {
      let len = content_length.or_else(|| single_content_length(&data.headers));
      data.body = if let Some(e) = select_compression(comp, data.status, ae, &data.headers, len) {
        apply_compression_headers(&mut data.headers, e);
        let cs = cordis_http::codec::compress_stream_native(e, stream, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |err| ServerError::internal(err.to_string()));
        FinalizedBody::NativeStream { stream: cs, content_length: None }
      } else {
        FinalizedBody::NativeStream { stream, content_length: len }
      };
      return;
    }
    other => return data.body = other,
  };
  let out = match select_compression(comp, data.status, ae, &data.headers, Some(body_bytes.len() as u64)) {
    Some(e) => cordis_http::codec::compress_bytes_offload_native(e, body_bytes.clone(), BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD).await.map_or(body_bytes, |c| {
      apply_compression_headers(&mut data.headers, e);
      c
    }),
    None => body_bytes,
  };
  data.body = FinalizedBody::from_native_bytes(out);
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
  let (h, rc, rsc) = (Arc::clone(&entry.handler), req.clone(), res.clone());
  let p = Arc::new(ServerRouteRequestPayload { req, res: res.clone(), route: Arc::clone(&entry.desc) });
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
  if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() { (entry.handler)(req, res.clone(), next).await } else { invoke_route_cascade(state, entry, req, res, next).await }
}

fn resolve_other_methods(state: &ServerState, req: &Request, res: &Response, is_options: bool, has_route_check: bool, other_methods: Vec<RouteCandidate<'_>>) -> Res<bool> {
  let mut allowed = BTreeSet::new();
  for (_, entry, params) in other_methods {
    if has_route_check && route_bailed(state, if params.is_some() || entry.scoped_state.is_some() { req.with_step(params, None, entry.scoped_state.clone()) } else { req.clone() }, &entry.desc) {
      continue;
    }
    let RouteKind::Http { method: ref rm } = entry.desc.kind;
    let up = rm.to_ascii_uppercase();
    if up == "GET" {
      allowed.insert("HEAD".to_owned());
    }
    allowed.insert(up);
  }
  bail_if!(allowed.is_empty(), Ok(false));
  allowed.insert("OPTIONS".to_owned());
  respond_allow(state, res, is_options, Cow::Owned(allowed.into_iter().collect::<Vec<_>>().join(", ")))
}

struct ChainPersistGuard<'a> {
  req: &'a Request,
  step: &'a Arc<RouteStep>,
  armed: bool,
}

impl Drop for ChainPersistGuard<'_> {
  fn drop(&mut self) {
    if self.armed {
      self.req.set_matched_step(self.step);
    }
  }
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
      if has_route_check
        && route_bailed(state, if params.is_some() || entry.scoped_state.is_some() { req.with_step(params.clone(), None, entry.scoped_state.clone()) } else { req.clone() }, &entry.desc)
      {
        all_bailed = true;
        None
      } else {
        let _g = apply_route_request_overrides(req, state, &entry.desc.options);
        let dyn_step = params.map(|p| RouteStep::new(Some(p), Some(Arc::clone(&entry.desc)), entry.scoped_state.clone()));
        let step = dyn_step.as_ref().unwrap_or(&entry.static_step);
        let mut persist = ChainPersistGuard { req, step, armed: true };
        let req_for_route = req.with_prebuilt_step(step);
        let result = with_route_timeout_mut(entry.desc.options.timeout_ms, dl, call_route_entry(state, entry, req_for_route, res, noop_next())).await;
        if !(result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized()) {
          persist.armed = false;
        }
        drop(persist);
        result?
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
      && route_bailed(state, if params.is_some() || entry.scoped_state.is_some() { ctx.1.with_step(params.clone(), None, entry.scoped_state.clone()) } else { ctx.1.clone() }, &entry.desc)
    {
      return run_chain(ctx, idx + 1).await;
    }
    let _g = apply_route_request_overrides(&ctx.1, state, &entry.desc.options);
    let next: RouteNext = if idx + 1 >= ctx.3.len() {
      noop_next()
    } else {
      let n = Arc::clone(&ctx);
      Arc::new(move || run_chain(Arc::clone(&n), idx + 1))
    };
    ctx.5.store(true, Ordering::Release);
    let dyn_step = params.as_ref().map(|p| RouteStep::new(Some(p.clone()), Some(Arc::clone(&entry.desc)), entry.scoped_state.clone()));
    let step = dyn_step.as_ref().unwrap_or(&entry.static_step);
    let mut persist = ChainPersistGuard { req: &ctx.1, step, armed: true };
    let result = with_route_timeout(entry.desc.options.timeout_ms, dl, call_route_entry(state, entry, ctx.1.with_prebuilt_step(step), res, next)).await;
    if !(result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized()) {
      persist.armed = false;
    }
    drop(persist);
    result
  })
}
