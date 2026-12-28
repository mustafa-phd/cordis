use crate::wire::services::server::{
  HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest,
  HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
pub use crate::{DEFAULT_MAX_GLOBAL_ROUTES, DEFAULT_MAX_INBOUND_STREAM_BYTES};
use crate::{WasmPluginHandle, WasmPluginHandleSlot, WasmRpcCallerContext, WasmRpcService};
use crate::{bridges::encode_rpc_bounded, wire::services::SERVICE_SERVER};
use cordis_core::{
  lock::{read, write},
  {Context, FiberState},
};
use cordis_server::{BodyLimit, BoxByteStream, HttpError, HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError};
use futures_util::stream;
use std::{
  collections::HashMap,
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, RwLock},
  time::Duration,
};
const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
const DEFAULT_INBOUND_STREAM_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_RESERVED_ROUTE_PREFIXES: &[&str] = &["/hmr"];
const MAX_OPTIONAL_ROUTE_PARAMS: usize = 4;
const MAX_ROUTE_PATH_BYTES: usize = 4096;
const MAX_ROUTE_SEGMENTS: usize = 128;
const MAX_INLINE_DYNAMIC_WILDCARDS: usize = 16;
#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteSegKind<'a> {
  Wildcard,
  OptionalParam,
  RequiredParam,
  InlineDynamic(&'a str),
  Literal(&'a str),
}
fn segments_match_prefix(path_segs: &[&str], prefix_segs: &[&str], case_insensitive: bool) -> bool {
  if prefix_segs.is_empty() {
    return true;
  }
  if path_segs.len() < prefix_segs.len() {
    return false;
  }
  path_segs.iter().zip(prefix_segs).all(|(a, b)| if case_insensitive { a.eq_ignore_ascii_case(b) } else { a == b })
}
fn classify_route_segment(seg: &str) -> RouteSegKind<'_> {
  if seg.starts_with('*') || seg == "{*}" || (seg.starts_with("{*") && seg.ends_with('}')) {
    return RouteSegKind::Wildcard;
  }
  if seg.starts_with(':') {
    return if seg.ends_with('?') { RouteSegKind::OptionalParam } else { RouteSegKind::RequiredParam };
  }
  if seg.starts_with('{') && seg.ends_with('}') && !seg[1..seg.len() - 1].contains(['{', '}']) {
    return if seg.ends_with("?}") { RouteSegKind::OptionalParam } else { RouteSegKind::RequiredParam };
  }
  if seg.contains(':') || seg.contains('{') {
    return RouteSegKind::InlineDynamic(seg);
  }
  RouteSegKind::Literal(seg)
}
fn inline_dynamic_matches_ascii_ci(pattern: &str, target: &str) -> bool {
  let (bytes, mut parts, mut i, mut lit_start, mut wildcards) = (pattern.as_bytes(), Vec::new(), 0usize, 0usize, 0usize);
  while i < bytes.len() {
    if bytes[i] == b':' || bytes[i] == b'{' {
      if i > lit_start {
        parts.push(Some(&bytes[lit_start..i]));
      }
      wildcards += 1;
      if wildcards > MAX_INLINE_DYNAMIC_WILDCARDS {
        return true;
      }
      if !matches!(parts.last(), Some(None)) {
        parts.push(None);
      }
      if bytes[i] == b'{'
        && let Some(close_rel) = bytes[i + 1..].iter().position(|&b| b == b'}')
      {
        i += close_rel + 2;
        lit_start = i;
        continue;
      }
      lit_start = bytes.len();
      break;
    }
    i += 1;
  }
  if lit_start < bytes.len() {
    parts.push(Some(&bytes[lit_start..]));
  }
  let mut rem = target.as_bytes();
  let mut slice = parts.as_slice();
  if wildcards == 0 {
    return match slice {
      [] => rem.is_empty(),
      [Some(lit)] => rem.eq_ignore_ascii_case(lit),
      _ => false,
    };
  }
  if let Some((Some(prefix), rest)) = slice.split_first() {
    if rem.len() < prefix.len() || !rem[..prefix.len()].eq_ignore_ascii_case(prefix) {
      return false;
    }
    rem = &rem[prefix.len()..];
    slice = rest;
  }
  if let Some((Some(suffix), rest)) = slice.split_last() {
    if rem.len() < suffix.len() || !rem[rem.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
      return false;
    }
    rem = &rem[..rem.len() - suffix.len()];
    slice = rest;
  }
  for part in slice {
    let Some(lit) = part else {
      continue;
    };
    if lit.is_empty() {
      continue;
    }
    if rem.len() < lit.len() {
      return false;
    }
    let Some(pos) = (0..=rem.len() - lit.len()).find(|&idx| rem[idx..idx + lit.len()].eq_ignore_ascii_case(lit)) else {
      return false;
    };
    rem = &rem[pos + lit.len()..];
  }
  true
}
fn route_can_shadow_reserved_prefix(path_segs: &[&str], reserved_segs: &[&str]) -> bool {
  if reserved_segs.is_empty() {
    return true;
  }
  if path_segs.iter().filter(|&&seg| matches!(classify_route_segment(seg), RouteSegKind::OptionalParam)).count() > MAX_OPTIONAL_ROUTE_PARAMS {
    return true;
  }
  let r_len = reserved_segs.len();
  let mut reachable = vec![false; r_len + 1];
  reachable[0] = true;
  let mut next = vec![false; r_len + 1];
  for &seg in path_segs {
    next.fill(false);
    let kind = classify_route_segment(seg);
    let mut any = false;
    for r_idx in 0..r_len {
      if !reachable[r_idx] {
        continue;
      }
      match kind {
        RouteSegKind::Wildcard => return true,
        RouteSegKind::OptionalParam => {
          next[r_idx] = true;
          next[r_idx + 1] = true;
          any = true;
        }
        RouteSegKind::RequiredParam => {
          next[r_idx + 1] = true;
          any = true;
        }
        RouteSegKind::InlineDynamic(pat) => {
          if inline_dynamic_matches_ascii_ci(pat, reserved_segs[r_idx]) {
            next[r_idx + 1] = true;
            any = true;
          }
        }
        RouteSegKind::Literal(lit) => {
          if lit.eq_ignore_ascii_case(reserved_segs[r_idx]) {
            next[r_idx + 1] = true;
            any = true;
          }
        }
      }
    }
    if next[r_len] {
      return true;
    }
    if !any {
      return false;
    }
    std::mem::swap(&mut reachable, &mut next);
  }
  reachable[r_len]
}
fn matches_any_prefix(prefixes: &[String], norm_segs: &[&str], matcher: impl Fn(&[&str], &[&str]) -> bool) -> bool {
  let mut pfx_buf = Vec::new();
  prefixes.iter().any(|pfx| {
    let trimmed = pfx.trim();
    if trimmed.is_empty() {
      return false;
    }
    pfx_buf.clear();
    pfx_buf.extend(trimmed.split('/').filter(|s| !s.is_empty()));
    matcher(norm_segs, &pfx_buf)
  })
}
fn validate_plugin_route_path(path: &str, reserved_prefixes: &[String], allowed_prefixes: &[String]) -> Result<String, String> {
  if path.len() > MAX_ROUTE_PATH_BYTES {
    return Err(format!("access denied: route path length {} exceeds maximum allowed ({MAX_ROUTE_PATH_BYTES} bytes)", path.len()));
  }
  if !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\\' | '?' | '#')) {
    return Err(format!("access denied: invalid plugin route path {path:?}"));
  }
  if path
    .as_bytes()
    .windows(3)
    .any(|w| w[0] == b'%' && (w[1..].eq_ignore_ascii_case(b"2e") || w[1..].eq_ignore_ascii_case(b"2f") || w[1..].eq_ignore_ascii_case(b"5c") || w[1..].eq_ignore_ascii_case(b"00")))
  {
    return Err(format!("access denied: route path {path:?} cannot contain percent-encoded traversal or control bytes"));
  }
  let trav_err = || format!("access denied: route path {path:?} cannot contain path traversal segments");
  if path.split('/').any(|s| s == "." || s == "..") {
    return Err(trav_err());
  }
  let canonical = cordis_server::RoutePath::new(path).as_str().to_owned();
  let mut norm_segs = Vec::new();
  for seg in canonical.split('/') {
    if seg == "." || seg == ".." {
      return Err(trav_err());
    }
    if !seg.is_empty() {
      norm_segs.push(seg);
      if norm_segs.len() > MAX_ROUTE_SEGMENTS {
        return Err(format!("access denied: route path segment count exceeds maximum allowed ({MAX_ROUTE_SEGMENTS})"));
      }
    }
  }
  if matches_any_prefix(reserved_prefixes, &norm_segs, route_can_shadow_reserved_prefix) {
    return Err(format!("access denied: route path {path:?} targets or shadows a reserved host prefix"));
  }
  if !allowed_prefixes.is_empty() && !matches_any_prefix(allowed_prefixes, &norm_segs, |n, p| segments_match_prefix(n, p, false)) {
    return Err(format!("access denied: route path {path:?} is outside allowed route prefixes"));
  }
  Ok(canonical)
}
#[derive(Clone)]
pub struct WasmHttpBridge {
  server: Server,
  #[cfg(feature = "wasi-http")]
  trust_forwarded_proto: bool,
}
impl WasmHttpBridge {
  pub fn new(server: Server) -> Self {
    Self {
      server,
      #[cfg(feature = "wasi-http")]
      trust_forwarded_proto: false,
    }
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
    self.trust_forwarded_proto = trust;
    self
  }
  pub fn server(&self) -> &Server {
    &self.server
  }
  #[cfg(feature = "wasi-http")]
  pub fn mount_wasi_http_route(&self, ctx: &Context, method: &str, path: impl Into<String>, handle: WasmPluginHandle, max_body_bytes: usize) -> Result<Arc<HttpRoute>, ServerError> {
    let trust_forwarded_proto = self.trust_forwarded_proto;
    let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
      let handle = handle.clone();
      Box::pin(async move {
        handle_wasi_http_server_request_inner(&handle, &req, &res, max_body_bytes, trust_forwarded_proto).await?;
        Ok(None)
      })
    });
    self.server.register_route(ctx, method, path.into(), middleware, route_opts(max_body_bytes))
  }
}
#[cfg(feature = "wasi-http")]
fn resolve_wasi_incoming_scheme(req: &cordis_server::Request, trust_forwarded_proto: bool) -> Option<String> {
  if trust_forwarded_proto
    && let Some(raw) = req.header_first("x-forwarded-proto")
    && let Some(first) = raw.split(',').next().map(str::trim)
  {
    if first.eq_ignore_ascii_case("https") {
      return Some("https".to_owned());
    }
    if first.eq_ignore_ascii_case("http") {
      return Some("http".to_owned());
    }
  }
  Some("http".to_owned())
}
#[cfg(feature = "wasi-http")]
pub async fn handle_wasi_http_server_request(handle: &WasmPluginHandle, req: &cordis_server::Request, res: &cordis_server::Response, max_body_bytes: usize) -> Result<(), ServerError> {
  handle_wasi_http_server_request_inner(handle, req, res, max_body_bytes, false).await
}
#[cfg(feature = "wasi-http")]
fn for_each_valid_wasi_field(entries: Vec<(String, Vec<u8>)>, is_forbidden: fn(&str) -> bool, mut f: impl FnMut(String, String)) {
  for (k, v) in entries {
    if is_forbidden(&k) || !crate::wire::services::http::is_valid_http_token(&k) || !crate::wire::services::http::is_valid_http_field_value_bytes(&v) {
      continue;
    }
    if let Ok(v_str) = String::from_utf8(v) {
      f(k, v_str);
    }
  }
}
#[cfg(feature = "wasi-http")]
fn build_wasi_trailers(entries: Vec<(String, Vec<u8>)>) -> cordis_server::Headers {
  let mut hdrs = cordis_server::Headers::new();
  for_each_valid_wasi_field(entries, crate::wire::services::http::is_forbidden_http_trailer, |k, v| hdrs.append(k, v));
  hdrs
}
#[cfg(feature = "wasi-http")]
async fn handle_wasi_http_server_request_inner(
  handle: &WasmPluginHandle, req: &cordis_server::Request, res: &cordis_server::Response, max_body_bytes: usize, trust_forwarded_proto: bool,
) -> Result<(), ServerError> {
  use futures_util::StreamExt;
  let (req_stream, inbound_server_overflow) = (req.stream().await?, Arc::new(AtomicBool::new(false)));
  let overflow_flag = Arc::clone(&inbound_server_overflow);
  let body: cordis_http::BoxByteStream = Box::pin(req_stream.map(move |item| {
    item.map_err(|err| {
      if matches!(&err, ServerError::Http(h) if h.status == 413) {
        overflow_flag.store(true, Ordering::Release);
      }
      cordis_http::HttpError::config_error(err.to_string())
    })
  }));
  let incoming = crate::WasiHttpStreamingIncomingRequest {
    method: req.method().to_owned(),
    scheme: resolve_wasi_incoming_scheme(req, trust_forwarded_proto),
    authority: req.header_first("host").map(str::to_owned),
    path_with_query: Some(req.url().to_owned()),
    headers: req.headers().iter().map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec())).collect(),
    body,
    trailers: None,
    max_body_bytes,
    between_bytes_timeout: Some(Duration::from_millis(DEFAULT_INBOUND_STREAM_TIMEOUT_MS)),
  };
  let resp = match handle.handle_wasi_http_request_streaming(incoming).await {
    Ok(resp) => resp,
    Err(err) if err.is_payload_too_large() || inbound_server_overflow.load(Ordering::Acquire) => return Err(payload_too_large()),
    Err(_) => return Err(HttpError::new(502, Some("Bad Gateway")).with_code("WASI_HTTP_BAD_GATEWAY").into()),
  };
  let mut trailers_rx = resp.take_trailers_receiver();
  res.status(resp.status);
  for_each_valid_wasi_field(resp.headers, crate::wire::services::http::is_forbidden_http_header, |k, v| {
    res.append_header(k, v);
  });
  let map_body = |b: cordis_http::BoxByteStream| -> BoxByteStream { Box::pin(b.map(|item| item.map_err(|e| ServerError::internal(e.to_string())))) };
  match trailers_rx.try_recv() {
    Ok(Ok(None)) | Ok(Err(_)) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
      res.stream(map_body(resp.body));
    }
    Ok(Ok(Some(entries))) => {
      let slot = cordis_server::ResponseTrailers::new();
      slot.set(build_wasi_trailers(entries));
      res.stream_with_trailers(map_body(resp.body), slot);
    }
    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
      let slot = cordis_server::ResponseTrailers::new();
      let wrapped = Box::pin(stream::unfold((resp.body, Some(trailers_rx), slot.clone()), |(mut body, mut rx, slot)| async move {
        if let Some(item) = body.next().await {
          return Some((item.map_err(|e| ServerError::internal(e.to_string())), (body, rx, slot)));
        }
        if let Some(rx) = rx.take()
          && let Ok(Ok(Some(entries))) = rx.await
        {
          slot.set(build_wasi_trailers(entries));
        }
        None
      }));
      res.stream_with_trailers(wrapped, slot);
    }
  }
  Ok(())
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RouteMode {
  Buffered,
  ResponseStreaming,
  InboundStreaming,
  DuplexStreaming,
}
impl RouteMode {
  const fn is_inbound_streaming(self) -> bool {
    matches!(self, Self::InboundStreaming | Self::DuplexStreaming)
  }
  const fn is_outbound_streaming(self) -> bool {
    matches!(self, Self::ResponseStreaming | Self::DuplexStreaming)
  }
}
#[derive(Clone)]
struct RouteMountSpec {
  method: String,
  path: String,
  event_name: String,
  mode: RouteMode,
  owner_id: Option<u64>,
  max_payload_bytes: usize,
  max_inbound_stream_bytes: usize,
  max_open_http_streams: usize,
  ctx: Option<Context>,
  handle_slot: Option<WasmPluginHandleSlot>,
}
struct RouteRecord {
  spec: RouteMountSpec,
  live_route: Option<Arc<HttpRoute>>,
}
struct InboundRequestStreamState {
  stream: Option<BoxByteStream>,
  pending: Vec<u8>,
  pending_offset: usize,
  cap: crate::runtime::stream_core::ByteCapTracker,
  closed: bool,
}
struct InboundRequestStreamHandle {
  deadline: tokio::time::Instant,
  timeout_ms: u64,
  overflowed: AtomicBool,
  state: tokio::sync::Mutex<InboundRequestStreamState>,
}
struct InboundRequestGuard {
  registry: Arc<RwLock<RegistryInner>>,
  stream_id: u64,
}
struct InboundStreamState {
  handle: WasmPluginHandle,
  stream_id: u64,
  pending_initial: Option<Vec<u8>>,
  max_payload_bytes: usize,
  terminated: bool,
  guest_eof: bool,
  _inbound_guard: Option<InboundRequestGuard>,
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteDedupKey {
  owner_id: Option<u64>,
  method: String,
  path: String,
  event_name: String,
  mode: RouteMode,
}
struct RegistryInner {
  bridge: Option<(u64, WasmHttpBridge)>,
  routes: super::super::OwnedBridgeTable<RouteRecord>,
  route_dedup: HashMap<RouteDedupKey, u64>,
  inbound_streams: super::super::OwnedBridgeTable<Arc<InboundRequestStreamHandle>>,
  max_global_routes: usize,
  max_inbound_stream_bytes: usize,
}
struct RouteDispatchTarget<'a> {
  handle: WasmPluginHandle,
  res: &'a cordis_server::Response,
  event_name: &'a str,
  outbound_streaming: bool,
  max_payload_bytes: usize,
  guard: Option<InboundRequestGuard>,
}
#[derive(Clone)]
pub struct ServerRouteRegistry {
  inner: Arc<RwLock<RegistryInner>>,
  next_id: Arc<AtomicU64>,
  reserved_prefixes: Arc<[String]>,
  allowed_prefixes: Arc<[String]>,
}
impl Drop for InboundRequestGuard {
  fn drop(&mut self) {
    close_inbound_stream(&self.registry, self.stream_id)
  }
}
impl Drop for InboundStreamState {
  fn drop(&mut self) {
    if !self.guest_eof
      && let Ok(rt) = tokio::runtime::Handle::try_current()
    {
      let (handle, stream_id) = (self.handle.clone(), self.stream_id);
      rt.spawn(async move {
        let _ = handle.call_service_typed::<HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse>(SERVICE_SERVER, "stream_close", &HttpStreamRouteCloseRequest { stream_id }).await;
      });
    }
  }
}
fn payload_too_large() -> ServerError {
  HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into()
}
fn route_opts(body_limit: usize) -> RouteOptions {
  if body_limit > 0 { RouteOptions::default().with_body_limit(BodyLimit::Bytes(body_limit)) } else { RouteOptions::default() }
}
fn is_stale_ctx(ctx: Option<&Context>) -> bool {
  ctx.is_some_and(|c| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed))
}
fn close_inbound_stream(registry: &Arc<RwLock<RegistryInner>>, id: u64) {
  let entry = write(registry).inbound_streams.remove(id);
  if let Some(entry) = entry {
    drop(entry.into_value_and_detach());
  }
}
fn close_inbound_state(state: tokio::sync::MutexGuard<'_, InboundRequestStreamState>, registry: &Arc<RwLock<RegistryInner>>, id: u64) {
  let mut state = state;
  state.closed = true;
  state.stream = None;
  state.pending.clear();
  state.pending_offset = 0;
  drop(state);
  close_inbound_stream(registry, id);
}
fn apply_response_head(res: &cordis_server::Response, status: u16, status_text: String, headers: Vec<(String, String)>) -> Result<(), ServerError> {
  let status = crate::wire::services::http::validate_http_status(status).map_err(ServerError::internal)?;
  crate::wire::services::http::validate_http_headers_bounded(headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes()))).map_err(ServerError::internal)?;
  res.status(status);
  if !status_text.is_empty() {
    res.set_status_text(status_text);
  }
  for (k, v) in headers {
    res.append_header(k, v);
  }
  Ok(())
}
fn dispose_live_route(rec: RouteRecord) {
  if let Some(live) = rec.live_route {
    live.dispose();
  }
}
fn route_dedup_key(owner_id: Option<u64>, spec: &RouteMountSpec) -> RouteDedupKey {
  RouteDedupKey { owner_id, method: spec.method.clone(), path: spec.path.clone(), event_name: spec.event_name.clone(), mode: spec.mode }
}
fn build_streaming_body(handle: WasmPluginHandle, stream_id: u64, initial_chunk: Vec<u8>, max_payload_bytes: usize, inbound_guard: Option<InboundRequestGuard>) -> BoxByteStream {
  let state = InboundStreamState {
    handle,
    stream_id,
    pending_initial: (!initial_chunk.is_empty()).then_some(initial_chunk),
    max_payload_bytes,
    terminated: false,
    guest_eof: false,
    _inbound_guard: inbound_guard,
  };
  Box::pin(stream::unfold(state, |mut st| async move {
    if let Some(init) = st.pending_initial.take() {
      return Some((Ok(init.into()), st));
    }
    if st.terminated {
      return None;
    }
    let chunk_budget = st.max_payload_bytes.saturating_sub(super::STREAM_CHUNK_ENVELOPE_OVERHEAD).max(1);
    let mut empty_pulls = 0usize;
    loop {
      match st
        .handle
        .call_service_typed::<HttpStreamChunkRequest, HttpStreamChunkResponse>(
          SERVICE_SERVER,
          "stream_chunk",
          &HttpStreamChunkRequest { stream_id: st.stream_id, max_bytes: Some(u32::try_from(chunk_budget).unwrap_or(u32::MAX)) },
        )
        .await
      {
        Ok(resp) => {
          if resp.chunk.len() > st.max_payload_bytes {
            st.terminated = true;
            return Some((Err(ServerError::internal(format!("streaming response chunk ({} bytes) exceeds maximum allowed ({} bytes)", resp.chunk.len(), st.max_payload_bytes))), st));
          }
          if resp.eof {
            st.guest_eof = true;
            st.terminated = true;
          }
          if !resp.chunk.is_empty() {
            return Some((Ok(resp.chunk.into()), st));
          }
          if st.terminated {
            return None;
          }
          empty_pulls += 1;
          if empty_pulls >= MAX_CONSECUTIVE_EMPTY_CHUNKS {
            st.terminated = true;
            return Some((Err(ServerError::internal("streaming route handler yielded too many consecutive empty chunks")), st));
          }
        }
        Err(err) => {
          st.terminated = true;
          return Some((Err(ServerError::internal(err.to_string())), st));
        }
      }
    }
  }))
}
impl Default for RegistryInner {
  fn default() -> Self {
    Self {
      bridge: None,
      routes: super::super::OwnedBridgeTable::default(),
      route_dedup: HashMap::new(),
      inbound_streams: super::super::OwnedBridgeTable::default(),
      max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
      max_inbound_stream_bytes: DEFAULT_MAX_INBOUND_STREAM_BYTES,
    }
  }
}
impl RegistryInner {
  fn insert_route(&mut self, id: u64, owner: Option<u64>, rec: RouteRecord) {
    self.route_dedup.entry(route_dedup_key(owner, &rec.spec)).or_insert(id);
    self.routes.insert(id, owner, rec);
  }
  fn remove_route(&mut self, id: u64) -> Option<super::super::OwnedBridgeEntry<RouteRecord>> {
    let entry = self.routes.remove(id)?;
    let key = route_dedup_key(entry.owner, &entry.value.spec);
    if self.route_dedup.get(&key) == Some(&id) {
      self.route_dedup.remove(&key);
    }
    Some(entry)
  }
  fn get_owned_inbound_stream(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<InboundRequestStreamHandle>, String> {
    self.inbound_streams.get_owned(id, caller, "HTTP request body stream")
  }
}
async fn dispatch_route_envelope<Req: serde::Serialize + Sync>(mut target: RouteDispatchTarget<'_>, envelope: &Req, map_err: impl Fn(crate::WasmHostError) -> ServerError) -> Result<(), ServerError> {
  if target.outbound_streaming {
    let resp = target.handle.call_service_typed::<Req, HttpStreamRouteResponse>(SERVICE_SERVER, target.event_name, envelope).await.map_err(map_err)?;
    if resp.initial_chunk.len() > target.max_payload_bytes {
      return Err(ServerError::internal(format!("streaming response initial chunk ({} bytes) exceeds maximum allowed ({} bytes)", resp.initial_chunk.len(), target.max_payload_bytes)));
    }
    apply_response_head(target.res, resp.status, resp.status_text, resp.headers)?;
    if resp.eof {
      target.res.bytes(resp.initial_chunk);
    } else {
      target.res.stream(build_streaming_body(target.handle, resp.stream_id, resp.initial_chunk, target.max_payload_bytes, target.guard.take()));
    }
  } else {
    let resp = target.handle.call_service_typed::<Req, HttpResponseEnvelope>(SERVICE_SERVER, target.event_name, envelope).await.map_err(map_err)?;
    apply_response_head(target.res, resp.status, resp.status_text, resp.headers)?;
    target.res.bytes(resp.body);
  }
  Ok(())
}
impl Default for ServerRouteRegistry {
  fn default() -> Self {
    Self::new()
  }
}
impl ServerRouteRegistry {
  pub fn new() -> Self {
    Self {
      inner: Arc::default(),
      next_id: Arc::new(AtomicU64::new(1)),
      reserved_prefixes: DEFAULT_RESERVED_ROUTE_PREFIXES.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>().into(),
      allowed_prefixes: Arc::from([]),
    }
  }
  pub fn with_max_global_routes(self, max: usize) -> Self {
    write(&self.inner).max_global_routes = max;
    self
  }
  pub fn with_max_inbound_stream_bytes(self, max: usize) -> Self {
    write(&self.inner).max_inbound_stream_bytes = max;
    self
  }
  pub fn with_allowed_route_prefixes(mut self, prefixes: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.allowed_prefixes = prefixes.into_iter().map(Into::into).collect::<Vec<_>>().into();
    self
  }
  pub fn with_reserved_route_prefixes(mut self, prefixes: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.reserved_prefixes = prefixes.into_iter().map(Into::into).collect::<Vec<_>>().into();
    self
  }
  pub fn route_count(&self) -> usize {
    read(&self.inner).routes.len()
  }
  pub fn active_inbound_stream_count(&self) -> usize {
    read(&self.inner).inbound_streams.len()
  }
  pub fn detach_http_bridge(&self) {
    self.detach_bridge_inner(None);
  }
  pub fn detach_http_bridge_if(&self, id: u64) -> bool {
    self.detach_bridge_inner(Some(id))
  }
  fn mount_route(registry: &Arc<RwLock<RegistryInner>>, next_id: &Arc<AtomicU64>, bridge: &WasmHttpBridge, spec: &RouteMountSpec) -> Result<Option<Arc<HttpRoute>>, String> {
    let (Some(ctx), Some(slot)) = (spec.ctx.as_ref(), spec.handle_slot.clone()) else {
      return Ok(None);
    };
    let event_name: Arc<str> = Arc::from(spec.event_name.as_str());
    let (mode, owner_id, max_payload_bytes) = (spec.mode, spec.owner_id, spec.max_payload_bytes);
    let max_inbound_bytes = spec.max_inbound_stream_bytes.min(read(registry).max_inbound_stream_bytes);
    let (max_open_http_streams, reg, nid) = (spec.max_open_http_streams, Arc::clone(registry), Arc::clone(next_id));
    let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
      let (slot, ev, reg, nid) = (slot.clone(), Arc::clone(&event_name), Arc::clone(&reg), Arc::clone(&nid));
      Box::pin(async move {
        let Some(handle) = slot.get() else {
          res.status(503).text("wasm route handler unavailable");
          return Ok(None);
        };
        #[derive(serde::Serialize)]
        struct BorrowedHttpRequestEnvelope<'a, B> {
          method: &'a str,
          url: &'a str,
          path: &'a str,
          query: &'a [(String, String)],
          headers: Vec<(&'a str, &'a str)>,
          params: &'a std::collections::BTreeMap<String, String>,
          body: B,
        }
        fn make_envelope<'a, B>(req: &'a cordis_server::Request, body: B) -> BorrowedHttpRequestEnvelope<'a, B> {
          BorrowedHttpRequestEnvelope { method: req.method(), url: req.url(), path: req.path(), query: req.query(), headers: req.headers().iter().collect(), params: &req.params().named, body }
        }
        let make_target = |guard| RouteDispatchTarget { handle, res: &res, event_name: &ev, outbound_streaming: mode.is_outbound_streaming(), max_payload_bytes, guard };
        if mode.is_inbound_streaming() {
          let body_stream = req.stream().await?;
          let (stream_id, stream_handle) = {
            let mut g = write(&reg);
            if g.inbound_streams.count(owner_id) >= max_open_http_streams {
              return Err(HttpError::new(503, Some("Too Many Open Streams")).with_code("TOO_MANY_STREAMS").into());
            }
            let (id, deadline) = (nid.fetch_add(1, Ordering::Relaxed), tokio::time::Instant::now() + Duration::from_millis(DEFAULT_INBOUND_STREAM_TIMEOUT_MS));
            let stream_handle = Arc::new(InboundRequestStreamHandle {
              deadline,
              timeout_ms: DEFAULT_INBOUND_STREAM_TIMEOUT_MS,
              overflowed: AtomicBool::new(false),
              state: tokio::sync::Mutex::new(InboundRequestStreamState {
                stream: Some(body_stream),
                pending: Vec::new(),
                pending_offset: 0,
                cap: crate::runtime::stream_core::ByteCapTracker::new(Some(max_inbound_bytes)),
                closed: false,
              }),
            });
            g.inbound_streams.insert(id, owner_id, Arc::clone(&stream_handle));
            (id, stream_handle)
          };
          let (guard, envelope) = (Some(InboundRequestGuard { registry: Arc::clone(&reg), stream_id }), make_envelope(&req, stream_id));
          dispatch_route_envelope(make_target(guard), &envelope, |e| if stream_handle.overflowed.load(Ordering::Acquire) { payload_too_large() } else { ServerError::internal(e.to_string()) }).await?;
        } else {
          let body = req.bytes().await?;
          if body.len() > max_payload_bytes {
            return Err(payload_too_large());
          }
          dispatch_route_envelope(make_target(None), &make_envelope(&req, body.as_slice()), |e| ServerError::internal(e.to_string())).await?;
        }
        Ok(None)
      })
    });
    let body_limit = if mode.is_inbound_streaming() { max_inbound_bytes } else { max_payload_bytes };
    let route = bridge.server().register_route(ctx, &spec.method, spec.path.clone(), middleware, route_opts(body_limit)).map_err(|e| e.to_string())?;
    Ok(Some(route))
  }
  fn install_live_route(&self, bridge_id: u64, route_id: u64, live: Arc<HttpRoute>) {
    let displaced = {
      let mut g = write(&self.inner);
      if g.bridge.as_ref().is_some_and(|(cur, _)| *cur == bridge_id)
        && let Some(rec) = g.routes.get_mut(route_id)
      {
        rec.live_route.replace(live)
      } else {
        Some(live)
      }
    };
    if let Some(d) = displaced {
      d.dispose();
    }
  }
  fn prune_stale_route(&self, route_id: u64) {
    let entry = write(&self.inner).remove_route(route_id);
    if let Some(entry) = entry {
      dispose_live_route(entry.into_value_and_detach());
    }
  }
  pub fn attach_http_bridge(&self, bridge: WasmHttpBridge) -> Result<u64, String> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (old_live, snapshot) = {
      let mut g = write(&self.inner);
      g.bridge = Some((id, bridge.clone()));
      let (mut old_live, mut snapshot) = (Vec::new(), Vec::with_capacity(g.routes.len()));
      for (route_id, rec) in g.routes.iter_mut() {
        if let Some(old) = rec.live_route.take() {
          old_live.push(old);
        }
        snapshot.push((route_id, rec.spec.clone()));
      }
      (old_live, snapshot)
    };
    for old in old_live {
      old.dispose();
    }
    for (route_id, spec) in snapshot {
      if is_stale_ctx(spec.ctx.as_ref()) {
        self.prune_stale_route(route_id);
        continue;
      }
      match Self::mount_route(&self.inner, &self.next_id, &bridge, &spec) {
        Ok(Some(live)) => self.install_live_route(id, route_id, live),
        Ok(None) => {}
        Err(err) => {
          if is_stale_ctx(spec.ctx.as_ref()) || err.to_ascii_lowercase().contains("disposed") {
            self.prune_stale_route(route_id);
            continue;
          }
          return Err(err);
        }
      }
    }
    Ok(id)
  }
  fn detach_bridge_inner(&self, expected_id: Option<u64>) -> bool {
    let (hit, old_live) = {
      let mut g = write(&self.inner);
      let hit = expected_id.is_none_or(|id| g.bridge.as_ref().is_some_and(|(cur, _)| *cur == id));
      let old_live = if hit {
        g.bridge = None;
        g.routes.values_mut().filter_map(|rec| rec.live_route.take()).collect()
      } else {
        Vec::new()
      };
      (hit, old_live)
    };
    for old in old_live {
      old.dispose();
    }
    hit
  }
}
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_SERVER, move |caller, method, payload| {
    let (registry, caller, method) = (registry.clone(), caller.clone(), method.to_owned());
    Box::pin(async move {
      let max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "server", method.as_str(), payload, max_bytes;
        "register_route" | "register_streaming_route" | "register_inbound_streaming_route" | "register_duplex_streaming_route" (req: RegisterRouteRequest) => {
          let mode = match method.as_str() {
            "register_streaming_route" => RouteMode::ResponseStreaming,
            "register_inbound_streaming_route" => RouteMode::InboundStreaming,
            "register_duplex_streaming_route" => RouteMode::DuplexStreaming,
            _ => RouteMode::Buffered,
          };
          let canonical_path = if !caller.is_host() {
            validate_plugin_route_path(&req.path, &registry.reserved_prefixes, &registry.allowed_prefixes)?
          } else {
            cordis_server::RoutePath::new(&req.path).as_str().to_owned()
          };
          let (id, encoded, active_bridge, mount_spec) = {
            let mut g = write(&registry.inner);
            if caller.is_reapply() {
              let key = RouteDedupKey { owner_id: caller.owner_id(), method: req.method.clone(), path: canonical_path.clone(), event_name: req.event_name.clone(), mode };
              if let Some(&existing_id) = g.route_dedup.get(&key) { drop(g); return encode_rpc_bounded(&RegisterRouteResponse { route_id: existing_id }, max_bytes); }
            }
            if g.routes.len() >= g.max_global_routes { return Err(format!("global route limit exceeded (max {} routes)", g.max_global_routes)); }
            if g.routes.count(caller.owner_id()) >= caller.max_routes_per_plugin() { return Err(format!("route limit exceeded (max {} routes per plugin)", caller.max_routes_per_plugin())); }
            let id = registry.next_id.fetch_add(1, Ordering::Relaxed);
            let encoded = encode_rpc_bounded(&RegisterRouteResponse { route_id: id }, max_bytes)?;
            let rec = RouteRecord {
              spec: RouteMountSpec {
                method: req.method,
                path: canonical_path,
                event_name: req.event_name,
                mode,
                owner_id: caller.owner_id(),
                max_payload_bytes: max_bytes,
                max_inbound_stream_bytes: caller.max_inbound_stream_bytes(),
                max_open_http_streams: caller.max_open_http_streams(),
                ctx: caller.ctx().cloned(),
                handle_slot: caller.plugin_handle().cloned()
              },
              live_route: None
            };
            let (spec, bridge) = (g.bridge.as_ref().map(|_| rec.spec.clone()), g.bridge.clone());
            g.insert_route(id, caller.owner_id(), rec);
            (id, encoded, bridge, spec)
          };
          if let (Some((bridge_id, bridge)), Some(spec)) = (active_bridge, mount_spec) {
            match ServerRouteRegistry::mount_route(&registry.inner, &registry.next_id, &bridge, &spec) {
              Ok(Some(live)) => registry.install_live_route(bridge_id, id, live),
              Ok(None) => {}
              Err(err) => {
                let entry = write(&registry.inner).remove_route(id);
                if let Some(entry) = entry { dispose_live_route(entry.into_value_without_detach()); }
                return Err(err);
              }
            }
          }
          super::super::register_bridge_cleanup(
            super::super::BridgeCleanupTarget { ctx: caller.ctx(), state: &registry.inner, id, label: "server:route", kind: "route" },
            |g| &mut g.routes,
            RegistryInner::remove_route,
            dispose_live_route
          )?;
          Ok(encoded)
        },
        "unregister_route" (req: UnregisterRouteRequest) -> {
          let removed = super::super::remove_owned_entry(&registry.inner, req.route_id, &caller, |g| &g.routes, RegistryInner::remove_route, dispose_live_route);
          Ok::<_, String>(UnregisterRouteResponse { removed })
        },
        "request_body_read" (req: HttpRequestBodyReadRequest) => {
          let handle = read(&registry.inner).get_owned_inbound_stream(req.stream_id, &caller)?;
          let limit = super::compute_stream_chunk_limit(max_bytes, req.max_bytes);
          let mut state = handle.state.lock().await;
          if state.closed { return Err(format!("HTTP request body stream {} is already closed", req.stream_id)); }
          let InboundRequestStreamState { stream, pending, pending_offset, cap, .. } = &mut *state;
          let Some(stream) = stream.as_mut() else {
            close_inbound_state(state, &registry.inner, req.stream_id);
            return encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, max_bytes);
          };
          let outcome = super::read_bounded_stream_chunk(
            stream,
            super::StreamReadBuffer { pending, offset: pending_offset, cap },
            super::StreamReadLimits { chunk_limit: limit, max_rpc_bytes: max_bytes, deadline: handle.deadline },
            |chunk, cap| encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk, eof: false }, cap),
            |cap| format!("HTTP request body stream {} exceeds maximum cumulative inbound size ({cap} bytes)", req.stream_id),
          )
          .await;
          match outcome {
            super::StreamReadOutcome::Chunk(out) => Ok(out),
            super::StreamReadOutcome::Eof => {
              close_inbound_state(state, &registry.inner, req.stream_id);
              encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, max_bytes)
            }
            super::StreamReadOutcome::Timeout => {
              close_inbound_state(state, &registry.inner, req.stream_id);
              Err(format!("HTTP request body stream {} timed out after {}ms", req.stream_id, handle.timeout_ms))
            }
            super::StreamReadOutcome::Overflow(msg) => { close_inbound_state(state, &registry.inner, req.stream_id); handle.overflowed.store(true, Ordering::Release); Err(msg) }
            super::StreamReadOutcome::StreamErr(err) => {
              close_inbound_state(state, &registry.inner, req.stream_id);
              if matches!(err, ServerError::Http(ref h) if h.status == 413) { handle.overflowed.store(true, Ordering::Release); }
              Err(err.to_string())
            }
            super::StreamReadOutcome::EncodeErr(msg) => { close_inbound_state(state, &registry.inner, req.stream_id); Err(msg) }
          }
        },
        "request_body_close" (req: HttpRequestBodyCloseRequest) -> {
          let closed = super::super::remove_owned_entry(&registry.inner, req.stream_id, &caller, |g| &g.inbound_streams, |g, id| g.inbound_streams.remove(id), |_| {});
          Ok::<_, String>(HttpRequestBodyCloseResponse { closed })
        }
      }
    })
  })
}
