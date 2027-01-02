mod error;
mod timeout;

use self::error::{finish_error_response, handle_error, panic_message};
use self::timeout::{RequestDeadline, deadline_expired, with_deadline, with_dl, with_route_timeout, with_route_timeout_mut};
use super::router::RouteLookup;
use super::{ActiveGuard, DispatchSnapshot, OwnedActiveGuard, Res, RouteEntry, RouteNext, RouteNextState, RouteOut, ServerState, run_on_send_hooks, run_pre_handlers};
#[cfg(feature = "compression")]
use crate::http::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, apply_compression_headers, select_compression};
use crate::runtime::request::{MatchedParams, Request, RouteStep};
use crate::runtime::response::{FinalizedBody, HttpResponseData, Response, ResponseInfo, ResponseRef};
use crate::{Headers, events::*, protocol::*};
use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use ntex::http::header::{self, HeaderValue};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{borrow::Cow, collections::BTreeSet, panic::AssertUnwindSafe, time::Duration};
use tokio::time::Instant;

pub(super) struct GlobalMwChain {
  req: Request,
  res: Response,
  state: Arc<ServerState>,
  snap: Arc<DispatchSnapshot>,
  dl: RequestDeadline,
}

pub(super) struct RouteChainCtx {
  state: Arc<ServerState>,
  req: Request,
  res: Response,
  routes: Vec<(u64, Arc<RouteEntry>, Option<MatchedParams>)>,
  dl: RequestDeadline,
  any_entered: AtomicBool,
}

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

#[cold]
pub(super) fn overload_503_response() -> HttpResponseData {
  let mut r = HttpResponseData::new(503, Bytes::new());
  r.headers.set_ntex_header(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
  r.body = FinalizedBody::from_static(b"Service Unavailable");
  r
}

fn format_req_id(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  buf[..4].copy_from_slice(b"req-");
  for i in (4..20).rev() {
    (buf[i], v) = (cordis_integrity::HEX_LOWER[(v & 0xf) as usize], v >> 4);
  }
  buf
}

pub(super) fn check_early_reject(state: &ServerState, hbytes: usize, close_hdr: bool) -> Option<HttpResponseData> {
  if state.flags.closing.load(Ordering::Acquire) && state.config.return_503_on_closing {
    Some(early_response(503, b"Service Unavailable", close_hdr))
  } else if state.config.max_header_bytes > 0 && hbytes > state.config.max_header_bytes {
    Some(early_response(431, b"Request Header Fields Too Large", close_hdr))
  } else {
    None
  }
}

pub(super) fn single_content_length(headers: &Headers) -> Option<u64> {
  let mut it = headers.get_all_iter("content-length");
  it.next().filter(|_| it.next().is_none())?.parse::<u64>().ok()
}

#[inline]
fn has_route_host_acl(state: &ServerState) -> bool {
  #[cfg(feature = "acl")]
  {
    state.flags.has_route_host_acl.load(Ordering::Acquire)
  }
  #[cfg(not(feature = "acl"))]
  {
    let _ = state;
    false
  }
}

#[cfg(feature = "cors")]
#[inline]
fn has_route_cors(state: &ServerState) -> bool {
  state.flags.has_route_cors.load(Ordering::Acquire)
}

#[cfg(feature = "cors")]
async fn try_route_cors_preflight(state: &ServerState, req: &Request, res: &Response, has_event_check: bool, candidates: &[RouteCandidate<'_>]) -> Res<bool> {
  let Some(req_method) = req.headers().get_ntex_first(&header::ACCESS_CONTROL_REQUEST_METHOD).map(str::trim).filter(|m| !m.is_empty()) else {
    return Ok(false);
  };
  let Some((entry, params, mw)) = candidates.iter().find_map(|(_, entry, params)| {
    let mw = entry.preflight_cors.as_ref()?;
    let RouteKind::Http { method: ref em } = entry.desc.kind;
    let matches_method = em.eq_ignore_ascii_case(req_method) || (req_method.eq_ignore_ascii_case("HEAD") && em.eq_ignore_ascii_case("GET")) || em.eq_ignore_ascii_case("ALL") || em == "*";
    (matches_method && !route_denied(state, req, entry, params.as_ref(), has_event_check)).then_some((entry, params.as_ref(), mw))
  }) else {
    return Ok(false);
  };
  let req_for_route = if params.is_some() || entry.scoped_state.is_some() { req.with_step(params.cloned(), Some(Arc::clone(&entry.desc)), entry.scoped_state.clone()) } else { req.clone() };
  if let Some(data) = mw(req_for_route, res.clone(), RouteNext::noop()).await? {
    res.apply_data(data);
  }
  Ok(res.is_finalized())
}

#[cfg(feature = "acl")]
pub(crate) struct EntryHostCheck {
  state: Arc<ServerState>,
  snap: Arc<DispatchSnapshot>,
  req: Request,
  is_options_star: bool,
  has_route_host_acl: bool,
}

#[cfg(feature = "acl")]
impl EntryHostCheck {
  #[inline]
  pub(crate) fn req(&self) -> &Request {
    &self.req
  }

  #[inline]
  pub(crate) fn is_options_star(&self) -> bool {
    self.is_options_star
  }

  #[inline]
  pub(crate) fn has_route_host_acl(&self) -> bool {
    self.has_route_host_acl
  }

  #[inline]
  pub(crate) fn route_override_allows_host(&self, pred: impl Fn(&cordis_http::HostPatternSet) -> bool) -> bool {
    route_override_allows_host(&self.state, &self.snap, &self.req, pred)
  }
}

struct GuardedStream<S> {
  stream: S,
  guard: Option<OwnedActiveGuard>,
}

impl<B, S: futures_util::Stream<Item = Res<B>> + Unpin> futures_util::Stream for GuardedStream<S> {
  type Item = Res<B>;

  fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let res = std::pin::Pin::new(&mut this.stream).poll_next(cx);
    if matches!(res, std::task::Poll::Ready(None | Some(Err(_)))) {
      this.guard = None;
    }
    res
  }
}

#[inline]
fn has_trailing_slash(path: &str) -> bool {
  let b = path.as_bytes();
  b.len() > 1 && b[b.len() - 1] == b'/'
}

#[inline]
fn is_safe_origin_redirect_path(path: &str) -> bool {
  let b = path.as_bytes();
  b.first() == Some(&b'/') && !matches!(b.get(1), Some(b'/' | b'\\')) && !b.iter().any(u8::is_ascii_control)
}

#[cfg(feature = "acl")]
fn route_override_allows_host(state: &ServerState, snap: &DispatchSnapshot, req: &Request, pred: impl Fn(&cordis_http::HostPatternSet) -> bool) -> bool {
  let check_entry = |entry: &RouteEntry| entry.desc.compiled_allowed_hosts().is_some_and(&pred);
  let skip_routes = state.config.trailing_slash == TrailingSlashPolicy::Strict && has_trailing_slash(req.path());
  let other_allows = || snap.routes.other_methods_for_path(req.method(), req.path()).iter().any(|(_, e, _)| check_entry(e));
  let allowed = !skip_routes
    && match snap.routes.lookup(req.method(), req.path(), true) {
      RouteLookup::Single(entry, _) => check_entry(entry) || other_allows(),
      RouteLookup::Matched(list) => list.iter().any(|(_, e, _)| check_entry(e)) || other_allows(),
      RouteLookup::OtherMethods(list) => list.iter().any(|(_, e, _)| check_entry(e)),
      RouteLookup::MethodNotAllowed(_) | RouteLookup::NotFound => false,
    };
  allowed
    || (state.flags.has_fallbacks.load(Ordering::Acquire)
      && snap.fallbacks.index.match_longest_first(req.path()).filter_map(|id| snap.fallbacks.items.get(&id)).any(|fb| fb.0.compiled_allowed_hosts().is_some_and(&pred)))
}

#[inline]
fn route_host_denied(req: &Request, route: &RouteDescriptor) -> bool {
  #[cfg(feature = "acl")]
  if let Some(allow) = route.compiled_allowed_hosts() {
    return !matches!(req.headers().get_ntex_joined(&header::HOST), Some(Cow::Borrowed(h)) if cordis_http::HostPatternSet::allows_host(allow, None, h));
  }
  #[cfg(not(feature = "acl"))]
  let _ = (req, route);
  false
}

fn route_bailed(state: &ServerState, req: Request, route: &Arc<RouteDescriptor>) -> bool {
  state.ctx.bail::<ServerRouteCheckEvent, bool>(&ServerRouteCheckPayload { req, route: Arc::clone(route) }).ok() == Some(Some(true))
}

#[inline]
fn route_denied(state: &ServerState, req: &Request, entry: &RouteEntry, params: Option<&MatchedParams>, has_event_check: bool) -> bool {
  route_host_denied(req, &entry.desc)
    || (has_event_check
      && route_bailed(state, if params.is_some() || entry.scoped_state.is_some() { req.with_step(params.cloned(), None, entry.scoped_state.clone()) } else { req.clone() }, &entry.desc))
}

#[inline(always)]
fn apply_route_request_overrides<'a>(req: &'a Request, state: &ServerState, options: &RouteOptions) -> crate::runtime::request::RequestOverrideGuard<'a> {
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
        d.set_status(204);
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
  let Some(guard) = state.try_acquire_active() else {
    return overload_503_response();
  };
  execute_http_pipeline_guarded(state, &state.load_dispatch(), req, hbytes, guard, None).await
}

pub(super) async fn execute_http_pipeline_guarded(
  state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: Request, hbytes: usize, guard: ActiveGuard<'_>, early_hints: Option<super::EarlyHintsSink>,
) -> HttpResponseData {
  if let Some(early) = check_early_reject(state, hbytes, true) {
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
    state.config.tls.is_some(),
    #[cfg(feature = "forwarded")]
    state.trust_proxy.as_ref(),
  );
  let req_id_val = state.request_id_header.as_ref().and_then(|h| {
    has_headers
      .then(|| req.headers().get_ntex_joined(h).and_then(|ex| crate::http::sanitized_header_value(&ex)))
      .flatten()
      .or_else(|| HeaderValue::from_bytes(format_req_id(state.req_id.fetch_add(1, Ordering::Relaxed) + 1, &mut [0u8; 20])).ok())
  });
  #[cfg(feature = "compression")]
  let ae = (state.config.compression.enabled && has_headers).then(|| req.headers().get_ntex_joined(&header::ACCEPT_ENCODING)).flatten();
  let (res, mut on_send_ran) = (Response::new_with_early_hints(early_hints), false);
  let has_global = state.flags.has_global_hooks.load(Ordering::Acquire);
  let has_req_hooks = state.ctx.has_hooks_of::<ServerRequestEvent>();
  let mut dl = if (has_global || has_req_hooks) && state.flags.has_route_timeout_override.load(Ordering::Acquire) {
    RequestDeadline::from_ms(state.config.request_timeout_ms, true)
  } else {
    RequestDeadline { timeout_ms: state.config.request_timeout_ms, base: None, state: None }
  };
  let err = match AssertUnwindSafe(dispatch_http_request(state, snap, &req, &res, &mut on_send_ran, (has_global, has_req_hooks), &mut dl)).catch_unwind().await {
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
  #[cfg(feature = "compression")]
  apply_response_compression(&state.config.compression, ae.as_deref(), &mut data).await;
  if req.method().as_bytes() == b"HEAD" {
    let content_length = match &data.body {
      FinalizedBody::Bytes(b) => Some(b.len() as u64),
      FinalizedBody::Stream { content_length, .. } | FinalizedBody::NativeStream { content_length, .. } | FinalizedBody::Head { content_length } => {
        content_length.or_else(|| single_content_length(&data.headers))
      }
      FinalizedBody::Empty => single_content_length(&data.headers),
    };
    (data.body, data.trailers) = (FinalizedBody::Head { content_length }, None);
  } else if data.trailers.is_none() {
    type BoxStream<B> = std::pin::Pin<Box<dyn futures_util::Stream<Item = Res<B>> + Send>>;
    fn wrap_exact_len<B: AsRef<[u8]> + Send + 'static>(stream: BoxStream<B>, content_length: Option<u64>, headers: &Headers) -> (BoxStream<B>, Option<u64>) {
      let len = content_length.or_else(|| single_content_length(headers));
      let stream = match len {
        Some(n) => Box::pin(crate::runtime::response::ExactLengthStream::new(stream, n)),
        None => stream,
      };
      (stream, len)
    }
    data.body = match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
      FinalizedBody::Stream { stream, content_length } => {
        let (stream, content_length) = wrap_exact_len(stream, content_length, &data.headers);
        FinalizedBody::Stream { stream, content_length }
      }
      FinalizedBody::NativeStream { stream, content_length } => {
        let (stream, content_length) = wrap_exact_len(stream, content_length, &data.headers);
        FinalizedBody::NativeStream { stream, content_length }
      }
      other => other,
    };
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
  data.body = match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
    FinalizedBody::Stream { stream, content_length } => FinalizedBody::Stream { stream: Box::pin(GuardedStream { stream, guard: Some(guard.into_owned(state)) }), content_length },
    FinalizedBody::NativeStream { stream, content_length } => FinalizedBody::NativeStream { stream: Box::pin(GuardedStream { stream, guard: Some(guard.into_owned(state)) }), content_length },
    other => other,
  };
  data
}

#[cfg(feature = "compression")]
async fn apply_response_compression(comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData) {
  bail_if!(!comp.enabled || ae.is_none());
  fn compress_stream_body<B: AsRef<[u8]> + Send + 'static, S: futures_util::Stream<Item = Res<B>> + Send + Unpin + 'static>(
    comp: &CompressionConfig, ae: Option<&str>, data: &mut HttpResponseData, stream: S, content_length: Option<u64>, wrap_raw: impl FnOnce(S, Option<u64>) -> FinalizedBody,
  ) {
    let len = content_length.or_else(|| single_content_length(&data.headers));
    data.body = if let Some(e) = select_compression(comp, data.status, ae, &data.headers, len) {
      apply_compression_headers(&mut data.headers, e);
      let cs = cordis_http::codec::compress_stream_native(e, stream, BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, |err| ServerError::internal(err.to_string()));
      FinalizedBody::NativeStream { stream: cs, content_length: None }
    } else {
      wrap_raw(stream, len)
    };
  }
  let body_bytes = match std::mem::replace(&mut data.body, FinalizedBody::Empty) {
    FinalizedBody::Bytes(nb) => nb,
    FinalizedBody::Stream { stream, content_length } => return compress_stream_body(comp, ae, data, stream, content_length, |stream, content_length| FinalizedBody::Stream { stream, content_length }),
    FinalizedBody::NativeStream { stream, content_length } => {
      return compress_stream_body(comp, ae, data, stream, content_length, |stream, content_length| FinalizedBody::NativeStream { stream, content_length });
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
  let has_event_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  for entry in snap.fallbacks.index.match_longest_first(req.path()).filter_map(|id| snap.fallbacks.items.get(&id)) {
    if route_host_denied(req, &entry.0) {
      continue;
    }
    let fb_req = req.with_scoped_state(entry.2.clone());
    if has_event_check && route_bailed(state, fb_req.clone(), &entry.0) {
      continue;
    }
    let _g = apply_route_request_overrides(req, state, &entry.0.options);
    res.status(404);
    if let Some(data) = with_route_timeout_mut(entry.0.options.timeout_ms, dl, (entry.1)(fb_req, res.clone(), RouteNext::noop())).await? {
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

#[cold]
#[inline(never)]
fn invoke_route_cascade_boxed(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext) -> RouteOut {
  let (state, entry, res) = (Arc::clone(state), Arc::clone(entry), res.clone());
  Box::pin(async move { invoke_route_cascade(&state, &entry, req, &res, next).await })
}

#[inline]
fn call_route_entry_fut(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext) -> RouteOut {
  if !state.ctx.has_hooks_of::<ServerRouteRequestEvent>() { (entry.handler)(req, res.clone(), next) } else { invoke_route_cascade_boxed(state, entry, req, res, next) }
}

#[cold]
#[inline(never)]
fn with_route_timeout_mut_boxed<'a>(override_ms: Option<u64>, dl: &'a mut RequestDeadline, fut: RouteOut) -> BoxFuture<'a, Res<Option<HttpResponseData>>> {
  Box::pin(async move { with_route_timeout_mut(override_ms, dl, fut).await })
}

#[inline]
fn run_route_with_timeout_mut<'a>(
  state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext, dl: &'a mut RequestDeadline,
) -> BoxFuture<'a, Res<Option<HttpResponseData>>> {
  let fut = call_route_entry_fut(state, entry, req, res, next);
  if entry.desc.options.timeout_ms.is_none() && dl.timeout_ms == 0 && dl.state.is_none() { fut } else { with_route_timeout_mut_boxed(entry.desc.options.timeout_ms, dl, fut) }
}

#[cold]
#[inline(never)]
fn with_route_timeout_boxed(override_ms: Option<u64>, dl: RequestDeadline, fut: RouteOut) -> RouteOut {
  Box::pin(async move { with_route_timeout(override_ms, &dl, fut).await })
}

#[inline]
fn run_route_with_timeout(state: &Arc<ServerState>, entry: &Arc<RouteEntry>, req: Request, res: &Response, next: RouteNext, dl: &RequestDeadline) -> RouteOut {
  let fut = call_route_entry_fut(state, entry, req, res, next);
  if entry.desc.options.timeout_ms.is_none() && dl.timeout_ms == 0 && dl.state.is_none() { fut } else { with_route_timeout_boxed(entry.desc.options.timeout_ms, dl.clone(), fut) }
}

fn resolve_other_methods(state: &ServerState, req: &Request, res: &Response, is_options: bool, has_event_check: bool, other_methods: Vec<RouteCandidate<'_>>) -> Res<bool> {
  let mut allowed = BTreeSet::new();
  for (_, entry, params) in other_methods {
    if route_denied(state, req, entry, params.as_ref(), has_event_check) {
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

impl<'a> ChainPersistGuard<'a> {
  #[inline]
  fn new(req: &'a Request, step: &'a Arc<RouteStep>) -> Self {
    Self { req, step, armed: true }
  }
  #[inline]
  fn finish(mut self, result: &Res<Option<HttpResponseData>>, res: &Response) {
    if !(result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized()) {
      self.armed = false;
    }
  }
}

impl Drop for ChainPersistGuard<'_> {
  fn drop(&mut self) {
    if self.armed {
      self.req.set_matched_step(self.step);
    }
  }
}

#[cold]
#[inline(never)]
fn dispatch_matched_cold(
  state: &Arc<ServerState>, req: &Request, res: &Response, matched: Vec<RouteCandidate<'_>>, dl: &mut RequestDeadline, has_route_check: bool,
) -> BoxFuture<'static, Res<(Option<HttpResponseData>, bool)>> {
  let needs_pausable = matched.iter().any(|(_, e, _)| e.desc.options.timeout_ms.is_some());
  let chain_dl = if needs_pausable {
    let pausable = dl.to_pausable();
    *dl = pausable.clone();
    pausable
  } else {
    dl.clone()
  };
  let ctx = Arc::new(RouteChainCtx {
    state: Arc::clone(state),
    req: req.clone(),
    res: res.clone(),
    routes: matched.into_iter().map(|(id, e, p)| (id, Arc::clone(e), p)).collect(),
    dl: chain_dl,
    any_entered: AtomicBool::new(false),
  });
  Box::pin(async move {
    let out = step_route_chain(Arc::clone(&ctx), 0).await?;
    let all_bailed = has_route_check && !ctx.any_entered.load(Ordering::Acquire);
    Ok((out, all_bailed))
  })
}

#[cold]
#[inline(never)]
fn finish_unmatched_cold(
  state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, dl: &RequestDeadline, is_options: bool, all_bailed: bool,
) -> BoxFuture<'static, Res<Option<HttpResponseData>>> {
  let (state, snap, req, res, mut sub_dl) = (Arc::clone(state), Arc::clone(snap), req.clone(), res.clone(), dl.clone());
  Box::pin(async move {
    if all_bailed && !res.is_finalized() {
      let other = snap.routes.other_methods_for_path(req.method(), req.path());
      let has_event_check = state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
      #[cfg(feature = "cors")]
      if is_options && has_route_cors(&state) && !other.is_empty() {
        bail_if!(try_route_cors_preflight(&state, &req, &res, has_event_check, &other).await?, Ok(None));
      }
      bail_if!(!other.is_empty() && resolve_other_methods(&state, &req, &res, is_options, has_event_check, other)?, Ok(None));
    }
    ensure!(res.is_finalized() || run_fallbacks(&state, &snap, &req, &res, &mut sub_dl).await?, HttpError::new(404, Some("Not Found")).into());
    Ok(None)
  })
}

#[cold]
#[inline(never)]
async fn invoke_single_with_step(
  state: &Arc<ServerState>, entry: &Arc<RouteEntry>, params: Option<MatchedParams>, req: &Request, res: &Response, dl: &mut RequestDeadline,
) -> Res<Option<HttpResponseData>> {
  let dyn_step = params.map(|p| RouteStep::new(Some(p), Some(Arc::clone(&entry.desc)), entry.scoped_state.clone()));
  let step = dyn_step.as_ref().unwrap_or(&entry.static_step);
  let persist = ChainPersistGuard::new(req, step);
  let req_for_route = req.with_prebuilt_step(step);
  let result = run_route_with_timeout_mut(state, entry, req_for_route, res, RouteNext::noop(), dl).await;
  persist.finish(&result, res);
  result
}

async fn dispatch_route_and_fallbacks(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, dl: &mut RequestDeadline) -> Res<Option<HttpResponseData>> {
  let is_options = req.method().as_bytes() == b"OPTIONS";
  bail_if!(is_options && req.path() == "*", {
    res.finish_with(
      |d| {
        d.set_status(204);
        d.headers.set_str("allow", &snap.routes.server_allow_header());
      },
      FinalizedBody::Empty,
    );
    Ok(None)
  });
  let (has_event_check, mut all_bailed) = (state.ctx.has_hooks_of::<ServerRouteCheckEvent>(), false);
  let has_route_check = has_event_check || has_route_host_acl(state);
  let trailing_slash = state.config.trailing_slash;
  if trailing_slash != TrailingSlashPolicy::Ignore && has_trailing_slash(req.path()) {
    if trailing_slash == TrailingSlashPolicy::Redirect && is_safe_origin_redirect_path(req.path()) {
      let trimmed = req.path().trim_end_matches('/');
      let canonical = if trimmed.is_empty() { "/" } else { trimmed };
      let can_redirect = is_safe_origin_redirect_path(canonical)
        && match snap.routes.lookup(req.method(), canonical, has_route_check) {
          RouteLookup::Single(entry, params) => !route_denied(state, req, entry, params.as_ref(), has_event_check),
          RouteLookup::Matched(matched) => matched.iter().any(|(_, entry, params)| !route_denied(state, req, entry, params.as_ref(), has_event_check)),
          RouteLookup::MethodNotAllowed(_) | RouteLookup::OtherMethods(_) | RouteLookup::NotFound => false,
        };
      if can_redirect {
        let loc: Cow<'_, str> = match req.raw_query().filter(|q| !q.is_empty()) {
          Some(q) => Cow::Owned(format!("{canonical}?{q}")),
          None => Cow::Borrowed(canonical),
        };
        res.finish_with(
          |d| {
            d.set_status(308);
            d.headers.set_str("location", loc.as_ref());
          },
          FinalizedBody::Empty,
        );
        return Ok(None);
      }
    }
    return finish_unmatched_cold(state, snap, req, res, dl, is_options, false).await;
  }
  let out = match snap.routes.lookup(req.method(), req.path(), has_route_check) {
    RouteLookup::Single(entry, mut params) => {
      if route_denied(state, req, entry, params.as_ref(), has_event_check) {
        all_bailed = true;
        None
      } else {
        let _g = apply_route_request_overrides(req, state, &entry.desc.options);
        if entry.scoped_state.is_none() && req.try_activate_direct(&entry.desc, &mut params) {
          let result = run_route_with_timeout_mut(state, entry, req.clone(), res, RouteNext::noop(), dl).await;
          if !(result.is_err() || matches!(result, Ok(Some(_))) || res.is_finalized()) {
            req.deactivate_direct();
          }
          result?
        } else {
          invoke_single_with_step(state, entry, params, req, res, dl).await?
        }
      }
    }
    RouteLookup::Matched(matched) => {
      let (out, bailed) = dispatch_matched_cold(state, req, res, matched, dl, has_route_check).await?;
      all_bailed = bailed;
      out
    }
    RouteLookup::MethodNotAllowed(allow_hdr) => {
      #[cfg(feature = "cors")]
      if is_options && has_route_cors(state) {
        let other = snap.routes.other_methods_for_path(req.method(), req.path());
        bail_if!(try_route_cors_preflight(state, req, res, has_event_check, &other).await?, Ok(None));
      }
      return respond_allow(state, res, is_options, allow_hdr).map(|_| None);
    }
    RouteLookup::OtherMethods(other) => {
      #[cfg(feature = "cors")]
      if is_options && has_route_cors(state) {
        bail_if!(try_route_cors_preflight(state, req, res, has_event_check, &other).await?, Ok(None));
      }
      bail_if!(resolve_other_methods(state, req, res, is_options, has_event_check, other)?, Ok(None));
      None
    }
    RouteLookup::NotFound => None,
  };
  bail_if!(out.is_some() || res.is_finalized(), Ok(out));
  finish_unmatched_cold(state, snap, req, res, dl, is_options, all_bailed).await
}

#[inline]
pub(super) fn step_global_mw(c: Arc<GlobalMwChain>, idx: usize) -> RouteOut {
  if let Some(mw) = c.snap.global_hooks.middlewares.get(idx) {
    let next = RouteNext::new(RouteNextState::Global(Arc::clone(&c)), idx + 1);
    mw(c.req.clone(), c.res.clone(), next)
  } else {
    Box::pin(async move {
      let mut sub_dl = c.dl.clone();
      dispatch_route_and_fallbacks(&c.state, &c.snap, &c.req, &c.res, &mut sub_dl).await
    })
  }
}

#[inline]
async fn dispatch_after_request_event(state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, has_global: bool, dl: &mut RequestDeadline) -> Res {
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
      let chain = step_global_mw(Arc::new(GlobalMwChain { req: req.clone(), res: res.clone(), state: Arc::clone(state), snap: Arc::clone(snap), dl: dl.clone() }), 0);
      with_dl(dl, chain).await?
    };
    if let Some(data) = out {
      res.apply_data(data);
    }
  }
  Ok(())
}

async fn dispatch_http_request(
  state: &Arc<ServerState>, snap: &Arc<DispatchSnapshot>, req: &Request, res: &Response, on_send_ran: &mut bool, (has_global, has_req_hooks): (bool, bool), dl: &mut RequestDeadline,
) -> Res {
  #[cfg(feature = "acl")]
  if state.ctx.has_hooks_of::<crate::middleware::acl::ServerHostCheckEvent>() {
    let check = EntryHostCheck {
      state: Arc::clone(state),
      snap: Arc::clone(snap),
      req: req.clone(),
      is_options_star: req.method().as_bytes() == b"OPTIONS" && req.path() == "*",
      has_route_host_acl: has_route_host_acl(state),
    };
    if state.ctx.bail::<crate::middleware::acl::ServerHostCheckEvent, bool>(&check).ok() == Some(Some(true)) {
      return Err(ServerError::not_found("Not Found"));
    }
  }
  if has_req_hooks {
    if dl.timeout_ms > 0 && dl.base.is_none() {
      dl.base = Some(Instant::now() + Duration::from_millis(dl.timeout_ms));
    }
    let payload = Arc::new(ServerRequestPayload { req: req.clone(), res: res.clone() });
    let (st, sn, rq, rs, mut sub_dl) = (Arc::clone(state), Arc::clone(snap), req.clone(), res.clone(), dl.clone());
    with_dl(dl, async {
      state
        .ctx
        .cascade_async::<ServerRequestEvent, _>(payload, move || Box::pin(async move { Ok(dispatch_after_request_event(&st, &sn, &rq, &rs, has_global, &mut sub_dl).await) }) as BoxFuture<'static, _>)
        .await
        .map_err(ServerError::from)?
    })
    .await?;
  } else {
    dispatch_after_request_event(state, snap, req, res, has_global, dl).await?;
  }
  if has_global && !snap.global_hooks.on_send.is_empty() {
    *on_send_ran = true;
    with_dl(dl, run_on_send_hooks(&snap.global_hooks.on_send, req, res)).await?;
  }
  Ok(())
}

pub(super) fn step_route_chain(ctx: Arc<RouteChainCtx>, mut idx: usize) -> RouteOut {
  let has_event_check = ctx.state.ctx.has_hooks_of::<ServerRouteCheckEvent>();
  while let Some((_, entry, params)) = ctx.routes.get(idx) {
    if route_denied(&ctx.state, &ctx.req, entry, params.as_ref(), has_event_check) {
      idx += 1;
      continue;
    }
    break;
  }
  if idx >= ctx.routes.len() {
    return Box::pin(std::future::ready(Ok(None)));
  }
  Box::pin(async move {
    let (_, entry, params) = &ctx.routes[idx];
    let _g = apply_route_request_overrides(&ctx.req, &ctx.state, &entry.desc.options);
    let next = if idx + 1 >= ctx.routes.len() { RouteNext::noop() } else { RouteNext::new(RouteNextState::Routes(Arc::clone(&ctx)), idx + 1) };
    ctx.any_entered.store(true, Ordering::Release);
    let dyn_step = params.as_ref().map(|p| RouteStep::new(Some(p.clone()), Some(Arc::clone(&entry.desc)), entry.scoped_state.clone()));
    let step = dyn_step.as_ref().unwrap_or(&entry.static_step);
    let persist = ChainPersistGuard::new(&ctx.req, step);
    let result = run_route_with_timeout(&ctx.state, entry, ctx.req.with_prebuilt_step(step), &ctx.res, next, &ctx.dl).await;
    persist.finish(&result, &ctx.res);
    result
  })
}
