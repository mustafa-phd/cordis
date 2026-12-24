//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).

macro_rules! rpc_dispatch {
  (@arm $payload:expr, $max_bytes:expr, ($req:ident : $req_ty:ty) -> $body:expr) => {{
    let $req: $req_ty = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    let __res = $body?;
    $crate::bridges::encode_rpc_bounded(&__res, $max_bytes)
  }};
  (@arm $payload:expr, $max_bytes:expr, ($req:ident : $req_ty:ty) => $body:expr) => {{
    let $req: $req_ty = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    $body
  }};
  (@arm $payload:expr, $max_bytes:expr, () -> $body:expr) => {{
    let (): () = $crate::bridges::decode_rpc_bounded(&$payload, $max_bytes)?;
    let __res = $body?;
    $crate::bridges::encode_rpc_bounded(&__res, $max_bytes)
  }};
  ($svc:literal, $method:expr, $payload:expr, $max_bytes:expr; $( $($pat:literal)|+ ($($spec:tt)*) -> $body:expr ),+ $(,)?) => {
    match $method {
      $( $($pat)|+ => rpc_dispatch!(@arm $payload, $max_bytes, ($($spec)*) -> $body), )+
      other => Err(format!("unknown {} method \"{other}\"", $svc)),
    }
  };
  ($svc:literal, $method:expr, $payload:expr, $max_bytes:expr; $( $($pat:literal)|+ ($($spec:tt)*) => $body:expr ),+ $(,)?) => {
    match $method {
      $( $($pat)|+ => rpc_dispatch!(@arm $payload, $max_bytes, ($($spec)*) => $body), )+
      other => Err(format!("unknown {} method \"{other}\"", $svc)),
    }
  };
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http"))]
mod net {
  //! Network WASM RPC adapters: HTTP server route registration (`cordis-server`)
  //! and outbound HTTP client / streaming (`cordis-http`).

  const STREAM_CHUNK_ENVELOPE_OVERHEAD: usize = 16;

  fn compute_stream_chunk_limit(max_bytes: usize, requested: Option<u32>) -> usize {
    let max_chunk = max_bytes.saturating_sub(STREAM_CHUNK_ENVELOPE_OVERHEAD).max(1);
    requested.map(|b| usize::try_from(b).unwrap_or(usize::MAX)).unwrap_or(max_chunk).clamp(1, max_chunk)
  }

  #[derive(serde::Serialize)]
  struct BorrowedHttpStreamReadResponse<'a> {
    chunk: &'a [u8],
    eof: bool,
  }

  #[cfg(feature = "bridge-server")]
  pub mod server {
    use crate::bridges::encode_rpc_bounded;
    use crate::wire::services::SERVICE_SERVER;
    use crate::wire::services::server::{
      HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest,
      HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    };
    use crate::{WasmInstanceAffinity, WasmInstancePin, WasmPluginHandle, WasmPluginHandleSlot, WasmRpcCallerContext, WasmRpcService};
    use cordis_core::lock::lock;
    use cordis_core::{Context, FiberState};
    use cordis_server::{BodyLimit, BoxByteStream, HttpError, HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError};
    use futures_util::{StreamExt, stream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    pub use crate::{DEFAULT_MAX_GLOBAL_ROUTES, DEFAULT_MAX_INBOUND_STREAM_BYTES};
    const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
    const DEFAULT_INBOUND_STREAM_TIMEOUT_MS: u64 = 30_000;
    const DEFAULT_RESERVED_ROUTE_PREFIXES: &[&str] = &["/hmr"];

    fn segments_match_prefix(path_segs: &[&str], prefix_segs: &[&str], case_insensitive: bool) -> bool {
      if prefix_segs.is_empty() {
        return true;
      }
      if path_segs.len() < prefix_segs.len() {
        return false;
      }
      path_segs.iter().zip(prefix_segs).all(|(a, b)| if case_insensitive { a.eq_ignore_ascii_case(b) } else { a == b })
    }

    fn route_can_shadow_reserved_prefix(path_segs: &[&str], reserved_segs: &[&str]) -> bool {
      if reserved_segs.is_empty() {
        return true;
      }
      for (i, &res) in reserved_segs.iter().enumerate() {
        let Some(&seg) = path_segs.get(i) else {
          return false;
        };
        if seg.starts_with('*') {
          return true;
        }
        if seg.starts_with(':') {
          continue;
        }
        if !seg.eq_ignore_ascii_case(res) {
          return false;
        }
      }
      true
    }

    fn validate_plugin_route_path(path: &str, reserved_prefixes: &[String], allowed_prefixes: &[String]) -> Result<(), String> {
      if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b'\0' | b'\r' | b'\n' | b'\\' | b'?' | b'#')) {
        return Err(format!("access denied: invalid plugin route path {path:?}"));
      }
      if path
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && (w[1..].eq_ignore_ascii_case(b"2e") || w[1..].eq_ignore_ascii_case(b"2f") || w[1..].eq_ignore_ascii_case(b"5c") || w[1..].eq_ignore_ascii_case(b"00")))
      {
        return Err(format!("access denied: route path {path:?} cannot contain percent-encoded traversal or control bytes"));
      }
      let mut norm_segs = Vec::new();
      for seg in path.split('/') {
        if seg == "." || seg == ".." {
          return Err(format!("access denied: route path {path:?} cannot contain path traversal segments"));
        }
        if !seg.is_empty() {
          norm_segs.push(seg);
        }
      }
      let mut pfx_buf = Vec::new();
      if reserved_prefixes.iter().any(|pfx| {
        let trimmed = pfx.trim();
        if trimmed.is_empty() {
          return false;
        }
        pfx_buf.clear();
        pfx_buf.extend(trimmed.split('/').filter(|s| !s.is_empty()));
        route_can_shadow_reserved_prefix(&norm_segs, &pfx_buf)
      }) {
        return Err(format!("access denied: route path {path:?} targets or shadows a reserved host prefix"));
      }
      if !allowed_prefixes.is_empty()
        && !allowed_prefixes.iter().any(|pfx| {
          let trimmed = pfx.trim();
          if trimmed.is_empty() {
            return false;
          }
          pfx_buf.clear();
          pfx_buf.extend(trimmed.split('/').filter(|s| !s.is_empty()));
          segments_match_prefix(&norm_segs, &pfx_buf, false)
        })
      {
        return Err(format!("access denied: route path {path:?} is outside allowed route prefixes"));
      }
      Ok(())
    }

    #[derive(Clone)]
    pub struct WasmHttpBridge {
      server: Server,
    }

    impl WasmHttpBridge {
      pub fn new(server: Server) -> Self {
        Self { server }
      }
      pub fn server(&self) -> &Server {
        &self.server
      }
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

    fn is_stale_ctx(ctx: Option<&Context>) -> bool {
      ctx.is_some_and(|c| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed))
    }

    struct InboundRequestStreamState {
      stream: Option<BoxByteStream>,
      pending: Vec<u8>,
      pending_offset: usize,
      bytes_read: usize,
      max_bytes: usize,
      closed: bool,
    }

    struct InboundRequestStreamHandle {
      deadline: tokio::time::Instant,
      timeout_ms: u64,
      overflowed: AtomicBool,
      state: tokio::sync::Mutex<InboundRequestStreamState>,
    }

    fn close_inbound_stream(registry: &Arc<Mutex<RegistryInner>>, id: u64) {
      if let Some(entry) = lock(registry).inbound_streams.remove(id) {
        drop(entry.into_value_and_detach());
      }
    }

    fn close_inbound_state(mut state: tokio::sync::MutexGuard<'_, InboundRequestStreamState>, registry: &Arc<Mutex<RegistryInner>>, id: u64) {
      state.closed = true;
      state.stream = None;
      state.pending.clear();
      state.pending_offset = 0;
      drop(state);
      close_inbound_stream(registry, id);
    }

    fn take_inbound_chunk(state: &mut InboundRequestStreamState, limit: usize, max_bytes: usize, stream_id: u64, overflowed: &AtomicBool) -> Result<Vec<u8>, String> {
      let avail = state.pending.len().saturating_sub(state.pending_offset);
      let take = avail.min(limit);
      let Some(next_total) = state.bytes_read.checked_add(take).filter(|&t| t <= state.max_bytes) else {
        overflowed.store(true, Ordering::Release);
        return Err(format!("HTTP request body stream {stream_id} exceeds maximum cumulative inbound size ({} bytes)", state.max_bytes));
      };
      state.bytes_read = next_total;
      let start = state.pending_offset;
      let end = start + take;
      let encoded = encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &state.pending[start..end], eof: false }, max_bytes);
      state.pending_offset = end;
      if state.pending_offset >= state.pending.len() {
        state.pending.clear();
        state.pending_offset = 0;
      }
      encoded
    }

    struct InboundRequestGuard {
      registry: Arc<Mutex<RegistryInner>>,
      stream_id: u64,
    }

    impl Drop for InboundRequestGuard {
      fn drop(&mut self) {
        close_inbound_stream(&self.registry, self.stream_id);
      }
    }

    struct InboundStreamState {
      handle: WasmPluginHandle,
      affinity: WasmInstanceAffinity,
      pin: Option<WasmInstancePin>,
      stream_id: u64,
      pending_initial: Option<Vec<u8>>,
      max_payload_bytes: usize,
      terminated: bool,
      guest_eof: bool,
      _inbound_guard: Option<InboundRequestGuard>,
    }

    impl Drop for InboundStreamState {
      fn drop(&mut self) {
        if !self.guest_eof
          && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
          let handle = self.handle.clone();
          let affinity = self.affinity;
          let pin = self.pin.take();
          let stream_id = self.stream_id;
          rt.spawn(async move {
            let _pin = pin;
            let _ = handle
              .call_service_typed_on_instance::<HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse>(affinity, SERVICE_SERVER, "stream_close", &HttpStreamRouteCloseRequest { stream_id })
              .await;
          });
        }
      }
    }

    fn build_streaming_body(
      handle: WasmPluginHandle, affinity: WasmInstanceAffinity, pin: WasmInstancePin, stream_id: u64, initial_chunk: Vec<u8>, max_payload_bytes: usize, inbound_guard: Option<InboundRequestGuard>,
    ) -> BoxByteStream {
      let state = InboundStreamState {
        handle,
        affinity,
        pin: Some(pin),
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
            .call_service_typed_on_instance::<HttpStreamChunkRequest, HttpStreamChunkResponse>(
              st.affinity,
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

    type RouteDedupKey = (Option<u64>, String, String, String, RouteMode);

    fn route_dedup_key(owner: Option<u64>, spec: &RouteMountSpec) -> RouteDedupKey {
      (owner, spec.method.clone(), spec.path.clone(), spec.event_name.clone(), spec.mode)
    }

    fn apply_response_head(res: &cordis_server::Response, status: u16, status_text: String, headers: Vec<(String, String)>) {
      res.status(status);
      if !status_text.is_empty() {
        res.set_status_text(status_text);
      }
      for (k, v) in headers {
        res.append_header(k, v);
      }
    }

    fn dispose_live_route(rec: RouteRecord) {
      if let Some(live) = rec.live_route {
        live.dispose();
      }
    }

    struct RegistryInner {
      bridge: Option<(u64, WasmHttpBridge)>,
      routes: super::super::OwnedBridgeTable<RouteRecord>,
      inbound_streams: super::super::OwnedBridgeTable<Arc<InboundRequestStreamHandle>>,
      route_dedup: std::collections::HashMap<RouteDedupKey, u64>,
      max_global_routes: usize,
      max_inbound_stream_bytes: usize,
      reserved_prefixes: Vec<String>,
      allowed_prefixes: Vec<String>,
    }

    impl Default for RegistryInner {
      fn default() -> Self {
        Self {
          bridge: None,
          routes: super::super::OwnedBridgeTable::default(),
          inbound_streams: super::super::OwnedBridgeTable::default(),
          route_dedup: std::collections::HashMap::new(),
          max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
          max_inbound_stream_bytes: DEFAULT_MAX_INBOUND_STREAM_BYTES,
          reserved_prefixes: DEFAULT_RESERVED_ROUTE_PREFIXES.iter().map(|s| (*s).to_owned()).collect(),
          allowed_prefixes: Vec::new(),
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

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_route_envelope<Req: serde::Serialize + Sync>(
      handle: WasmPluginHandle, res: &cordis_server::Response, ev: &str, envelope: &Req, outbound_streaming: bool, max_payload_bytes: usize, mut guard: Option<InboundRequestGuard>,
      map_err: impl Fn(crate::WasmHostError) -> ServerError,
    ) -> Result<(), ServerError> {
      if outbound_streaming {
        let (resp, affinity, pin) = handle.call_service_typed_with_pin::<Req, HttpStreamRouteResponse>(SERVICE_SERVER, ev, envelope).await.map_err(map_err)?;
        if resp.initial_chunk.len() > max_payload_bytes {
          return Err(ServerError::internal(format!("streaming response initial chunk ({} bytes) exceeds maximum allowed ({max_payload_bytes} bytes)", resp.initial_chunk.len())));
        }
        apply_response_head(res, resp.status, resp.status_text, resp.headers);
        if resp.eof {
          res.bytes(resp.initial_chunk);
        } else {
          res.stream(build_streaming_body(handle, affinity, pin, resp.stream_id, resp.initial_chunk, max_payload_bytes, guard.take()));
        }
      } else {
        let resp = handle.call_service_typed::<Req, HttpResponseEnvelope>(SERVICE_SERVER, ev, envelope).await.map_err(map_err)?;
        apply_response_head(res, resp.status, resp.status_text, resp.headers);
        res.bytes(resp.body);
      }
      Ok(())
    }

    #[derive(Clone)]
    pub struct ServerRouteRegistry {
      inner: Arc<Mutex<RegistryInner>>,
      next_id: Arc<AtomicU64>,
    }

    impl Default for ServerRouteRegistry {
      fn default() -> Self {
        Self::new()
      }
    }

    impl ServerRouteRegistry {
      pub fn new() -> Self {
        Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
      }

      pub fn with_max_global_routes(self, max: usize) -> Self {
        lock(&self.inner).max_global_routes = max;
        self
      }

      pub fn with_max_inbound_stream_bytes(self, max: usize) -> Self {
        lock(&self.inner).max_inbound_stream_bytes = max;
        self
      }

      pub fn with_allowed_route_prefixes(self, prefixes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        lock(&self.inner).allowed_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
      }

      pub fn with_reserved_route_prefixes(self, prefixes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        lock(&self.inner).reserved_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
      }

      pub fn route_count(&self) -> usize {
        lock(&self.inner).routes.len()
      }

      pub fn active_inbound_stream_count(&self) -> usize {
        lock(&self.inner).inbound_streams.len()
      }

      fn mount_route(registry: &Arc<Mutex<RegistryInner>>, next_id: &Arc<AtomicU64>, bridge: &WasmHttpBridge, spec: &RouteMountSpec) -> Result<Option<Arc<HttpRoute>>, String> {
        let (Some(ctx), Some(slot)) = (spec.ctx.as_ref(), spec.handle_slot.clone()) else {
          return Ok(None);
        };
        let event_name: Arc<str> = Arc::from(spec.event_name.as_str());
        let mode = spec.mode;
        let owner_id = spec.owner_id;
        let max_payload_bytes = spec.max_payload_bytes;
        let max_inbound_bytes = spec.max_inbound_stream_bytes.min(lock(registry).max_inbound_stream_bytes);
        let max_open_http_streams = spec.max_open_http_streams;
        let reg = Arc::clone(registry);
        let nid = Arc::clone(next_id);
        let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
          let (slot, ev, reg, nid) = (slot.clone(), Arc::clone(&event_name), Arc::clone(&reg), Arc::clone(&nid));
          Box::pin(async move {
            let Some(handle) = slot.get() else {
              res.status(503).text("wasm route handler unavailable");
              return Ok(None);
            };
            #[derive(serde::Serialize)]
            struct BorrowedHttpRequestEnvelope<'a> {
              method: &'a str,
              url: &'a str,
              path: &'a str,
              query: &'a [(String, String)],
              headers: Vec<(&'a str, &'a str)>,
              params: &'a std::collections::BTreeMap<String, String>,
              body: &'a [u8],
            }
            #[derive(serde::Serialize)]
            struct BorrowedHttpStreamingRequestEnvelope<'a> {
              method: &'a str,
              url: &'a str,
              path: &'a str,
              query: &'a [(String, String)],
              headers: Vec<(&'a str, &'a str)>,
              params: &'a std::collections::BTreeMap<String, String>,
              body_stream_id: u64,
            }
            if mode.is_inbound_streaming() {
              let body_stream = req.stream().await?;
              let (stream_id, stream_handle) = {
                let mut g = lock(&reg);
                if g.inbound_streams.count(owner_id) >= max_open_http_streams {
                  return Err(HttpError::new(503, Some("Too Many Open Streams")).with_code("TOO_MANY_STREAMS").into());
                }
                let id = nid.fetch_add(1, Ordering::Relaxed);
                let deadline = tokio::time::Instant::now() + Duration::from_millis(DEFAULT_INBOUND_STREAM_TIMEOUT_MS);
                let stream_handle = Arc::new(InboundRequestStreamHandle {
                  deadline,
                  timeout_ms: DEFAULT_INBOUND_STREAM_TIMEOUT_MS,
                  overflowed: AtomicBool::new(false),
                  state: tokio::sync::Mutex::new(InboundRequestStreamState {
                    stream: Some(body_stream),
                    pending: Vec::new(),
                    pending_offset: 0,
                    bytes_read: 0,
                    max_bytes: max_inbound_bytes,
                    closed: false,
                  }),
                });
                g.inbound_streams.insert(id, owner_id, Arc::clone(&stream_handle));
                (id, stream_handle)
              };
              let guard = Some(InboundRequestGuard { registry: Arc::clone(&reg), stream_id });
              let headers: Vec<(&str, &str)> = req.headers().iter().collect();
              let envelope =
                BorrowedHttpStreamingRequestEnvelope { method: req.method(), url: req.url(), path: req.path(), query: req.query(), headers, params: &req.params().named, body_stream_id: stream_id };
              let map_call_err = |e: crate::WasmHostError| {
                if stream_handle.overflowed.load(Ordering::Acquire) {
                  HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into()
                } else {
                  ServerError::internal(e.to_string())
                }
              };
              dispatch_route_envelope(handle, &res, &ev, &envelope, mode.is_outbound_streaming(), max_payload_bytes, guard, map_call_err).await?;
              return Ok(None);
            }
            let body = req.bytes().await?;
            if body.len() > max_payload_bytes {
              return Err(HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into());
            }
            let headers: Vec<(&str, &str)> = req.headers().iter().collect();
            let envelope = BorrowedHttpRequestEnvelope { method: req.method(), url: req.url(), path: req.path(), query: req.query(), headers, params: &req.params().named, body: &body };
            dispatch_route_envelope(handle, &res, &ev, &envelope, mode.is_outbound_streaming(), max_payload_bytes, None, |e| ServerError::internal(e.to_string())).await?;
            Ok(None)
          })
        });
        let body_limit = if mode.is_inbound_streaming() { max_inbound_bytes } else { max_payload_bytes };
        let opts = if body_limit > 0 { RouteOptions::default().with_body_limit(BodyLimit::Bytes(body_limit)) } else { RouteOptions::default() };
        let route = bridge.server().register_route(ctx, &spec.method, spec.path.clone(), middleware, opts).map_err(|e| e.to_string())?;
        Ok(Some(route))
      }

      fn install_live_route(&self, bridge_id: u64, route_id: u64, live: Arc<HttpRoute>) {
        let displaced = {
          let mut g = lock(&self.inner);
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
        if let Some(entry) = lock(&self.inner).remove_route(route_id) {
          dispose_live_route(entry.into_value_and_detach());
        }
      }

      pub fn attach_http_bridge(&self, bridge: WasmHttpBridge) -> Result<u64, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (old_live, snapshot) = {
          let mut g = lock(&self.inner);
          g.bridge = Some((id, bridge.clone()));
          let mut old_live = Vec::new();
          let mut snapshot = Vec::with_capacity(g.routes.len());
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
          let mut g = lock(&self.inner);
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

      pub fn detach_http_bridge(&self) {
        self.detach_bridge_inner(None);
      }

      pub fn detach_http_bridge_if(&self, id: u64) -> bool {
        self.detach_bridge_inner(Some(id))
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
              if caller.is_secondary_apply() {
                let key = (caller.owner_id(), req.method, req.path, req.event_name, mode);
                let existing = lock(&registry.inner).route_dedup.get(&key).copied().unwrap_or(0);
                return encode_rpc_bounded(&RegisterRouteResponse { route_id: existing }, max_bytes);
              }
              let (id, active_bridge, mount_spec) = {
                let mut g = lock(&registry.inner);
                if !caller.is_host() {
                  validate_plugin_route_path(&req.path, &g.reserved_prefixes, &g.allowed_prefixes)?;
                }
                if g.routes.len() >= g.max_global_routes {
                  return Err(format!("global route limit exceeded (max {} routes)", g.max_global_routes));
                }
                if g.routes.count(caller.owner_id()) >= caller.max_routes_per_plugin() {
                  return Err(format!("route limit exceeded (max {} routes per plugin)", caller.max_routes_per_plugin()));
                }
                let id = registry.next_id.fetch_add(1, Ordering::Relaxed);
                let rec = RouteRecord {
                  spec: RouteMountSpec {
                    method: req.method,
                    path: req.path,
                    event_name: req.event_name,
                    mode,
                    owner_id: caller.owner_id(),
                    max_payload_bytes: max_bytes,
                    max_inbound_stream_bytes: caller.max_inbound_stream_bytes(),
                    max_open_http_streams: caller.max_open_http_streams(),
                    ctx: caller.ctx().cloned(),
                    handle_slot: caller.plugin_handle().cloned(),
                  },
                  live_route: None,
                };
                let spec = g.bridge.as_ref().map(|_| rec.spec.clone());
                let bridge = g.bridge.clone();
                g.insert_route(id, caller.owner_id(), rec);
                (id, bridge, spec)
              };
              if let (Some((bridge_id, bridge)), Some(spec)) = (active_bridge, mount_spec) {
                match ServerRouteRegistry::mount_route(&registry.inner, &registry.next_id, &bridge, &spec) {
                  Ok(Some(live)) => registry.install_live_route(bridge_id, id, live),
                  Ok(None) => {}
                  Err(err) => {
                    if let Some(entry) = lock(&registry.inner).remove_route(id) {
                      dispose_live_route(entry.into_value_without_detach());
                    }
                    return Err(err);
                  }
                }
              }
              super::super::register_bridge_cleanup(caller.ctx(), &registry.inner, id, "server:route", "route", |g| &mut g.routes, RegistryInner::remove_route, dispose_live_route)?;
              encode_rpc_bounded(&RegisterRouteResponse { route_id: id }, max_bytes)
            },
            "unregister_route" (req: UnregisterRouteRequest) => {
              let removed = super::super::remove_owned_entry(&registry.inner, req.route_id, &caller, |g| &g.routes, RegistryInner::remove_route, dispose_live_route);
              encode_rpc_bounded(&UnregisterRouteResponse { removed }, max_bytes)
            },
            "request_body_read" (req: HttpRequestBodyReadRequest) => {
              let handle = lock(&registry.inner).get_owned_inbound_stream(req.stream_id, &caller)?;
              let limit = super::compute_stream_chunk_limit(max_bytes, req.max_bytes);
              let mut state = handle.state.lock().await;
              if state.closed {
                return Err(format!("HTTP request body stream {} is already closed", req.stream_id));
              }
              if state.pending_offset < state.pending.len() {
                return match take_inbound_chunk(&mut state, limit, max_bytes, req.stream_id, &handle.overflowed) {
                  Ok(out) => Ok(out),
                  Err(msg) => {
                    close_inbound_state(state, &registry.inner, req.stream_id);
                    Err(msg)
                  }
                };
              }
              loop {
                let Some(stream) = state.stream.as_mut() else {
                  close_inbound_state(state, &registry.inner, req.stream_id);
                  return encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, max_bytes);
                };
                match tokio::time::timeout_at(handle.deadline, stream.next()).await {
                  Err(_) => {
                    close_inbound_state(state, &registry.inner, req.stream_id);
                    return Err(format!("HTTP request body stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
                  }
                  Ok(None) => {
                    close_inbound_state(state, &registry.inner, req.stream_id);
                    return encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, max_bytes);
                  }
                  Ok(Some(Err(err))) => {
                    if matches!(err, ServerError::Http(ref h) if h.status == 413) {
                      handle.overflowed.store(true, Ordering::Release);
                    }
                    close_inbound_state(state, &registry.inner, req.stream_id);
                    return Err(err.to_string());
                  }
                  Ok(Some(Ok(bytes))) if !bytes.is_empty() => {
                    state.pending = bytes.to_vec();
                    state.pending_offset = 0;
                    return match take_inbound_chunk(&mut state, limit, max_bytes, req.stream_id, &handle.overflowed) {
                      Ok(out) => Ok(out),
                      Err(msg) => {
                        close_inbound_state(state, &registry.inner, req.stream_id);
                        Err(msg)
                      }
                    };
                  }
                  Ok(Some(Ok(_))) => {}
                }
              }
            },
            "request_body_close" (req: HttpRequestBodyCloseRequest) => {
              let closed = super::super::remove_owned_entry(&registry.inner, req.stream_id, &caller, |g| &g.inbound_streams, |g, id| g.inbound_streams.remove(id), |_| {});
              encode_rpc_bounded(&HttpRequestBodyCloseResponse { closed }, max_bytes)
            },
          }
        })
      })
    }
  }

  #[cfg(feature = "bridge-http")]
  pub mod http {
    use crate::bridges::encode_rpc_bounded;
    use crate::wire::services::SERVICE_HTTP;
    use crate::wire::services::http::{
      HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
      HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
    };
    use crate::{WasmRpcCallerContext, WasmRpcService};
    use cordis_core::Context;
    use cordis_core::lock::lock;
    use cordis_http::{BoxByteStream, Bytes, Http, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResponseBody};
    use futures_util::{StreamExt, stream};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::{Mutex as AsyncMutex, mpsc};
    use tokio::time::Instant;
    use url::Url;

    const UPLOAD_CHANNEL_CAPACITY: usize = 4;
    pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
    const MAX_UPLOAD_PAYLOAD_MULTIPLIER: usize = 64;
    const MAX_DOWNLOAD_PAYLOAD_MULTIPLIER: usize = 64;

    #[derive(Debug, Clone)]
    pub struct WasmHttpPolicy {
      pub block_private_ips: bool,
      pub allow_loopback: bool,
      pub max_redirects: usize,
      pub default_timeout_ms: u64,
      pub max_timeout_ms: u64,
    }

    impl Default for WasmHttpPolicy {
      fn default() -> Self {
        Self { block_private_ips: true, allow_loopback: false, max_redirects: 5, default_timeout_ms: 10_000, max_timeout_ms: 60_000 }
      }
    }

    impl WasmHttpPolicy {
      pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
      }
      pub fn with_block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
      }
      pub fn with_default_timeout_ms(mut self, ms: u64) -> Self {
        self.default_timeout_ms = ms;
        self
      }
      pub fn with_max_timeout_ms(mut self, ms: u64) -> Self {
        self.max_timeout_ms = ms;
        self
      }
    }

    fn resolve_timeout_ms(policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext, requested: Option<u64>) -> u64 {
      let host_cap = policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1);
      let default_ms = policy.default_timeout_ms.clamp(1, host_cap);
      requested.unwrap_or(default_ms).clamp(1, host_cap)
    }

    fn build_request_config(url: &str, method: String, headers: Vec<(String, String)>, timeout_ms: u64, policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext) -> Result<RequestConfig, String> {
      let parsed = Url::parse(url).map_err(|e| format!("invalid URL {url:?}: {e}"))?;
      if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(format!("unsupported HTTP URL scheme {:?}", parsed.scheme()));
      }
      caller.check_outbound_host(&parsed)?;

      let mut cfg = RequestConfig::new()
        .method(method)
        .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
        .block_private_ips(policy.block_private_ips)
        .allow_loopback(policy.allow_loopback)
        .timeout(timeout_ms);

      for (k, v) in headers {
        cfg.config.headers.push_append(k, v);
      }

      let redirect_caller = caller.clone();
      let max_redirects = policy.max_redirects;
      cfg.on_redirect = Some(Arc::new(move |hop| {
        let rc = redirect_caller.clone();
        Box::pin(async move {
          if hop.hop > max_redirects {
            return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
          }
          rc.check_outbound_host(&hop.to).map_err(HttpError::config_error)?;
          Ok(RedirectAction::default())
        })
      }));

      Ok(cfg)
    }

    enum CancelHandle {
      Download(ResponseBody),
      Upload(tokio::task::AbortHandle),
    }

    impl CancelHandle {
      fn cancel(self) {
        match self {
          Self::Download(body) => body.cancel(),
          Self::Upload(abort) => abort.abort(),
        }
      }
    }

    enum StreamState {
      Download {
        stream: BoxByteStream,
        pending: Bytes,
        bytes_read: usize,
        max_download_bytes: usize,
      },
      Upload {
        tx: Option<mpsc::Sender<Result<Bytes, HttpError>>>,
        response_task: Option<tokio::task::JoinHandle<Result<cordis_http::HttpResponse, String>>>,
        bytes_written: usize,
        max_upload_bytes: usize,
      },
      Closed,
    }

    struct HttpStreamHandle {
      timeout_ms: u64,
      deadline: Instant,
      cancel: Mutex<Option<CancelHandle>>,
      state: AsyncMutex<StreamState>,
    }

    impl HttpStreamHandle {
      fn cancel(&self) {
        if let Some(c) = lock(&self.cancel).take() {
          c.cancel();
        }
      }
    }

    impl Drop for HttpStreamHandle {
      fn drop(&mut self) {
        self.cancel();
      }
    }

    #[derive(Default)]
    struct HttpStreamRegistry {
      streams: super::super::OwnedBridgeTable<Arc<HttpStreamHandle>>,
    }

    impl HttpStreamRegistry {
      fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<HttpStreamHandle>, String> {
        self.streams.get_owned(id, caller, "HTTP stream")
      }
    }

    struct QuotaReservation {
      registry: Arc<Mutex<HttpStreamRegistry>>,
      owner: Option<u64>,
      committed: bool,
    }

    impl QuotaReservation {
      fn acquire(registry: &Arc<Mutex<HttpStreamRegistry>>, owner: Option<u64>, max_streams: usize) -> Result<Self, String> {
        let mut g = lock(registry);
        if g.streams.count(owner) >= max_streams {
          return Err(format!("open HTTP stream limit exceeded (max {max_streams} open streams per plugin)"));
        }
        g.streams.reserve(owner);
        Ok(Self { registry: Arc::clone(registry), owner, committed: false })
      }

      fn commit(mut self, id: u64, handle: Arc<HttpStreamHandle>) {
        lock(&self.registry).streams.insert_reserved(id, self.owner, handle);
        self.committed = true;
      }

      fn commit_handle(self, next_id: &AtomicU64, caller: &WasmRpcCallerContext, timeout_ms: u64, deadline: Instant, cancel: CancelHandle, state: StreamState) -> Result<u64, String> {
        let registry = Arc::clone(&self.registry);
        let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
        let handle = Arc::new(HttpStreamHandle { timeout_ms, deadline, cancel: Mutex::new(Some(cancel)), state: AsyncMutex::new(state) });
        self.commit(stream_id, handle);
        register_stream_cleanup(caller.ctx(), &registry, stream_id)?;
        Ok(stream_id)
      }
    }

    impl Drop for QuotaReservation {
      fn drop(&mut self) {
        if !self.committed {
          lock(&self.registry).streams.release_reservation(self.owner);
        }
      }
    }

    fn register_stream_cleanup(ctx: Option<&Context>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) -> Result<(), String> {
      super::super::register_bridge_cleanup(ctx, registry, id, "http:stream", "HTTP stream", |g| &mut g.streams, |g, id| g.streams.remove(id), |h| h.cancel())
    }

    fn close_and_remove(registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) {
      let removed = lock(registry).streams.remove(id);
      if let Some(entry) = removed {
        let h = entry.into_value_and_detach();
        h.cancel();
      }
    }

    fn close_stream_state(mut state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) {
      *state = StreamState::Closed;
      drop(state);
      close_and_remove(registry, id);
    }

    fn fail_stream<T>(state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64, msg: String) -> Result<T, String> {
      close_stream_state(state, registry, id);
      Err(msg)
    }

    fn extract_response_headers(resp: &cordis_http::HttpResponse) -> Vec<(String, String)> {
      resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
    }

    fn prepare_buffered_request(
      url: &str, method: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64>, policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext,
    ) -> Result<(RequestConfig, u64, usize), String> {
      let max_bytes = caller.max_payload_bytes();
      if body.len() > max_bytes {
        return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len()));
      }
      let timeout_ms = resolve_timeout_ms(policy, caller, timeout_ms);
      let mut cfg = build_request_config(url, method, headers, timeout_ms, policy, caller)?;
      if !body.is_empty() {
        cfg.body = RequestBody::from(body);
      }
      Ok((cfg, timeout_ms, max_bytes))
    }

    pub fn http_client_rpc_service_with_policy(http: Arc<Http>, policy: WasmHttpPolicy) -> WasmRpcService {
      http_client_rpc_service_with_limits(http, policy, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_MAX_DOWNLOAD_BYTES)
    }

    pub fn http_client_rpc_service_with_upload_limit(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize) -> WasmRpcService {
      http_client_rpc_service_with_limits(http, policy, max_upload_bytes_cap, DEFAULT_MAX_DOWNLOAD_BYTES)
    }

    fn take_download_chunk(buf: &mut Bytes, limit: usize, max_bytes: usize, bytes_read: &mut usize, max_download_bytes: usize, stream_id: u64) -> Result<Vec<u8>, String> {
      let take = buf.len().min(limit);
      let Some(next_total) = bytes_read.checked_add(take).filter(|&t| t <= max_download_bytes) else {
        return Err(format!("HTTP download stream {stream_id} exceeds maximum cumulative download size ({max_download_bytes} bytes)"));
      };
      *bytes_read = next_total;
      let head = if buf.len() > limit { buf.split_to(limit) } else { std::mem::take(buf) };
      encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: head.as_ref(), eof: false }, max_bytes)
    }

    pub fn http_client_rpc_service_with_limits(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize, max_download_bytes_cap: usize) -> WasmRpcService {
      let registry: Arc<Mutex<HttpStreamRegistry>> = Arc::new(Mutex::new(HttpStreamRegistry::default()));
      let next_id = Arc::new(AtomicU64::new(1));

      WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
        let (http, policy, caller, registry, next_id, method) = (Arc::clone(&http), policy.clone(), caller.clone(), Arc::clone(&registry), Arc::clone(&next_id), method.to_owned());
        Box::pin(async move {
          let caller_max_bytes = caller.max_payload_bytes();
          rpc_dispatch! {
            "http", method.as_str(), payload, caller_max_bytes;
            "request" (req: HttpRpcRequest) => {
              let (cfg, timeout_ms, max_bytes) = prepare_buffered_request(&req.url, req.method, req.headers, req.body, req.timeout_ms, &policy, &caller)?;
              let cfg = cfg.max_body_bytes(max_bytes.max(1));
              let map_http_err = |e: HttpError| {
                let msg = e.to_string();
                if msg.contains("max_body_bytes") { format!("HTTP response body exceeds maximum allowed ({max_bytes} bytes): {msg}") } else { msg }
              };
              let (status, headers, body) = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
                let resp = http.request(&req.url, cfg).await.map_err(map_http_err)?;
                let status = resp.status;
                let headers = extract_response_headers(&resp);
                let body = resp.bytes().await.map_err(map_http_err)?.to_vec();
                Ok::<_, String>((status, headers, body))
              })
              .await
              .map_err(|_| format!("HTTP request timed out after {timeout_ms}ms"))??;
              if body.len() > max_bytes {
                return Err(format!("HTTP response body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len()));
              }
              encode_rpc_bounded(&HttpRpcResponse { status, headers, body }, caller_max_bytes)
            },
            "stream_open" (req: HttpStreamOpenRequest) => {
              let (cfg, timeout_ms, _) = prepare_buffered_request(&req.url, req.method, req.headers, req.body, req.timeout_ms, &policy, &caller)?;
              let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
              let deadline = Instant::now() + Duration::from_millis(timeout_ms);
              let resp = tokio::time::timeout_at(deadline, http.request(&req.url, cfg)).await.map_err(|_| format!("HTTP stream open timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())?;
              let (status, headers, cancel_body, stream) = (resp.status, extract_response_headers(&resp), resp.body.clone(), resp.stream());
              let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
              let stream_id = reservation.commit_handle(
                &next_id,
                &caller,
                timeout_ms,
                deadline,
                CancelHandle::Download(cancel_body),
                StreamState::Download { stream, pending: Bytes::new(), bytes_read: 0, max_download_bytes },
              )?;
              encode_rpc_bounded(&HttpStreamOpenResponse { stream_id, status, headers }, caller_max_bytes)
            },
            "stream_read" (req: HttpStreamReadRequest) => {
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let limit = super::compute_stream_chunk_limit(caller_max_bytes, req.max_bytes);
              let mut state = handle.state.lock().await;
              let StreamState::Download { stream, pending, bytes_read, max_download_bytes } = &mut *state else {
                return Err(format!("HTTP stream {} is not in readable download state", req.stream_id));
              };
              if !pending.is_empty() {
                let dl_limit = *max_download_bytes;
                return match take_download_chunk(pending, limit, caller_max_bytes, bytes_read, dl_limit, req.stream_id) {
                  Ok(out) => Ok(out),
                  Err(msg) => fail_stream(state, &registry, req.stream_id, msg),
                };
              }
              loop {
                match tokio::time::timeout_at(handle.deadline, stream.next()).await {
                  Err(_) => return fail_stream(state, &registry, req.stream_id, format!("HTTP stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
                  Ok(None) => {
                    close_stream_state(state, &registry, req.stream_id);
                    return encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, caller_max_bytes);
                  }
                  Ok(Some(Err(err))) => return fail_stream(state, &registry, req.stream_id, err.to_string()),
                  Ok(Some(Ok(mut bytes))) if !bytes.is_empty() => {
                    let dl_limit = *max_download_bytes;
                    let res = take_download_chunk(&mut bytes, limit, caller_max_bytes, bytes_read, dl_limit, req.stream_id);
                    if !bytes.is_empty() {
                      *pending = bytes;
                    }
                    return match res {
                      Ok(out) => Ok(out),
                      Err(msg) => fail_stream(state, &registry, req.stream_id, msg),
                    };
                  }
                  Ok(Some(Ok(_))) => {}
                }
              }
            },
            "stream_close" (req: HttpStreamCloseRequest) => {
              let closed = super::super::remove_owned_entry(&registry, req.stream_id, &caller, |g| &g.streams, |g, id| g.streams.remove(id), |h| h.cancel());
              encode_rpc_bounded(&HttpStreamCloseResponse { closed }, caller_max_bytes)
            },
            "stream_request_open" (req: HttpStreamRequestOpenRequest) => {
              let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
              let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?;
              let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
              let deadline = Instant::now() + Duration::from_millis(timeout_ms);
              let max_upload_bytes = caller_max_bytes.saturating_mul(MAX_UPLOAD_PAYLOAD_MULTIPLIER).min(max_upload_bytes_cap);
              let (tx, rx) = mpsc::channel::<Result<Bytes, HttpError>>(UPLOAD_CHANNEL_CAPACITY);
              cfg.body = RequestBody::stream(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) }), None);
              let url = req.url;
              let response_task = tokio::spawn(async move {
                tokio::time::timeout_at(deadline, http.request(&url, cfg)).await.map_err(|_| format!("HTTP upload stream timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())
              });
              let abort_handle = response_task.abort_handle();
              let stream_id = reservation.commit_handle(
                &next_id,
                &caller,
                timeout_ms,
                deadline,
                CancelHandle::Upload(abort_handle),
                StreamState::Upload { tx: Some(tx), response_task: Some(response_task), bytes_written: 0, max_upload_bytes },
              )?;
              encode_rpc_bounded(&HttpStreamRequestOpenResponse { stream_id }, caller_max_bytes)
            },
            "stream_write" (req: HttpStreamWriteRequest) => {
              if req.chunk.len() > caller_max_bytes {
                return Err(format!("HTTP upload chunk ({} bytes) exceeds maximum allowed ({caller_max_bytes} bytes)", req.chunk.len()));
              }
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let mut state = handle.state.lock().await;
              let StreamState::Upload { tx: Some(tx), bytes_written, max_upload_bytes, .. } = &mut *state else {
                return Err(format!("HTTP stream {} is not in writable upload state", req.stream_id));
              };
              let (len, limit) = (req.chunk.len(), *max_upload_bytes);
              let Some(next_total) = bytes_written.checked_add(len).filter(|&t| t <= limit) else {
                return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} exceeds maximum cumulative upload size ({limit} bytes)", req.stream_id));
              };
              if len > 0 {
                match tokio::time::timeout_at(handle.deadline, tx.send(Ok(Bytes::from(req.chunk)))).await {
                  Ok(Ok(())) => *bytes_written = next_total,
                  Ok(Err(_)) => return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} closed by remote", req.stream_id)),
                  Err(_) => return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
                }
              }
              let written = u32::try_from(len).map_err(|_| format!("HTTP upload chunk ({len} bytes) exceeds u32::MAX"))?;
              encode_rpc_bounded(&HttpStreamWriteResponse { written }, caller_max_bytes)
            },
            "stream_finish" (req: HttpStreamFinishRequest) => {
              struct UploadFinishGuard {
                abort_handle: Option<tokio::task::AbortHandle>,
                registry: Arc<Mutex<HttpStreamRegistry>>,
                stream_id: u64,
                armed: bool,
              }
              impl Drop for UploadFinishGuard {
                fn drop(&mut self) {
                  if self.armed {
                    if let Some(abort) = self.abort_handle.take() {
                      abort.abort();
                    }
                    close_and_remove(&self.registry, self.stream_id);
                  }
                }
              }
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let mut state = handle.state.lock().await;
              let task = match &mut *state {
                StreamState::Upload { tx, response_task, .. } => {
                  tx.take();
                  response_task.take().ok_or_else(|| format!("HTTP upload stream {} already finished", req.stream_id))?
                }
                _ => return Err(format!("HTTP stream {} is not an active upload stream", req.stream_id)),
              };
              let mut finish_guard = UploadFinishGuard { abort_handle: Some(task.abort_handle()), registry: Arc::clone(&registry), stream_id: req.stream_id, armed: true };
              let resp = match tokio::time::timeout_at(handle.deadline, task).await {
                Ok(Ok(Ok(r))) => r,
                Ok(Ok(Err(err))) => {
                  finish_guard.armed = false;
                  return fail_stream(state, &registry, req.stream_id, err);
                }
                Ok(Err(join_err)) => {
                  finish_guard.armed = false;
                  return fail_stream(state, &registry, req.stream_id, format!("HTTP upload task failed: {join_err}"));
                }
                Err(_) => {
                  if let Some(abort) = finish_guard.abort_handle.take() {
                    abort.abort();
                  }
                  finish_guard.armed = false;
                  return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
                }
              };
              let (status, headers) = (resp.status, extract_response_headers(&resp));
              let mut cancel_body = Some(resp.body.clone());
              let stream = resp.stream();
              let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
              let still_registered = {
                let reg = lock(&registry);
                if reg.streams.get_entry(req.stream_id).is_some_and(|e| Arc::ptr_eq(&e.value, &handle)) {
                  *lock(&handle.cancel) = cancel_body.take().map(CancelHandle::Download);
                  true
                } else {
                  false
                }
              };
              if !still_registered {
                if let Some(body) = cancel_body {
                  body.cancel();
                }
                drop(stream);
                *state = StreamState::Closed;
                finish_guard.armed = false;
                return Err(format!("HTTP stream {} was closed while finishing", req.stream_id));
              }
              *state = StreamState::Download { stream, pending: Bytes::new(), bytes_read: 0, max_download_bytes };
              let encoded = encode_rpc_bounded(&HttpStreamOpenResponse { stream_id: req.stream_id, status, headers }, caller_max_bytes)?;
              finish_guard.armed = false;
              Ok(encoded)
            },
          }
        })
      })
    }
  }
}

#[cfg(feature = "bridge-http")]
pub use net::http::{
  DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_MAX_UPLOAD_BYTES, WasmHttpPolicy, http_client_rpc_service_with_limits, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit,
};
#[cfg(feature = "bridge-server")]
pub use net::server::{DEFAULT_MAX_INBOUND_STREAM_BYTES, ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(not(feature = "bridge-server"))]
#[derive(Clone, Default)]
pub struct ServerRouteRegistry;
#[cfg(not(feature = "bridge-server"))]
impl ServerRouteRegistry {
  pub fn new() -> Self {
    Self
  }
}

pub use fs::{WasmFsScope, fs_rpc_service, fs_rpc_service_with_max_dir_entries};
pub use kv::{FileKvBackend, KvBackend, KvRouter, KvStore, kv_rpc_service, kv_rpc_service_with_backend};
#[cfg(feature = "bridge-ssr")]
pub use ssr::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "bridge-timer")]
pub use timer::timer_rpc_service;

use crate::wire::services::env::{EnvGetRequest, EnvGetResponse};
use crate::wire::services::logger::LogEntry as LogRpcRequest;
use crate::wire::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
use crate::wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES};
use crate::{WasmRpcCallerContext, WasmRpcService};
use cordis_core::lock::{read, write};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

pub fn encode_rpc_bounded<T: serde::Serialize + ?Sized>(val: &T, max_bytes: usize) -> Result<Vec<u8>, String> {
  crate::wire::codec::encode_bounded(val, max_bytes).map_err(|e| e.to_string())
}

pub fn decode_rpc_bounded<T: serde::de::DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, String> {
  crate::wire::codec::decode_bounded(bytes, max_bytes).map_err(|e| e.to_string())
}

#[derive(Default)]
struct OwnerCounts(HashMap<Option<u64>, usize>);

impl OwnerCounts {
  fn count(&self, owner: Option<u64>) -> usize {
    self.0.get(&owner).copied().unwrap_or(0)
  }

  fn inc(&mut self, owner: Option<u64>) {
    *self.0.entry(owner).or_insert(0) += 1;
  }

  fn dec(&mut self, owner: Option<u64>) {
    if let Some(c) = self.0.get_mut(&owner) {
      if *c <= 1 {
        self.0.remove(&owner);
      } else {
        *c -= 1;
      }
    }
  }
}

fn dispose_cleanup(slot: &mut Option<cordis_core::Disposable>) {
  if let Some(d) = slot.take() {
    let _ = d.dispose_sync();
  }
}

struct OwnedBridgeEntry<T> {
  owner: Option<u64>,
  value: T,
  disposer: Option<cordis_core::Disposable>,
}

impl<T> OwnedBridgeEntry<T> {
  fn into_value_and_detach(mut self) -> T {
    dispose_cleanup(&mut self.disposer);
    self.value
  }

  fn into_value_without_detach(mut self) -> T {
    let _ = self.disposer.take();
    self.value
  }
}

struct OwnedBridgeTable<T> {
  entries: HashMap<u64, OwnedBridgeEntry<T>>,
  counts: OwnerCounts,
}

impl<T> Default for OwnedBridgeTable<T> {
  fn default() -> Self {
    Self { entries: HashMap::new(), counts: OwnerCounts::default() }
  }
}

impl<T> OwnedBridgeTable<T> {
  #[cfg(any(feature = "bridge-server", feature = "bridge-ssr"))]
  fn len(&self) -> usize {
    self.entries.len()
  }

  fn count(&self, owner: Option<u64>) -> usize {
    self.counts.count(owner)
  }

  #[cfg(feature = "bridge-http")]
  fn reserve(&mut self, owner: Option<u64>) {
    self.counts.inc(owner);
  }

  #[cfg(feature = "bridge-http")]
  fn release_reservation(&mut self, owner: Option<u64>) {
    self.counts.dec(owner);
  }

  #[cfg(feature = "bridge-http")]
  fn insert_reserved(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
  }

  fn insert(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
    self.counts.inc(owner);
  }

  #[cfg(any(feature = "bridge-timer", feature = "bridge-ssr"))]
  fn get(&self, id: u64) -> Option<&T> {
    self.entries.get(&id).map(|e| &e.value)
  }

  #[cfg(feature = "bridge-server")]
  fn get_mut(&mut self, id: u64) -> Option<&mut T> {
    self.entries.get_mut(&id).map(|e| &mut e.value)
  }

  #[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
  fn is_accessible_by(&self, id: u64, is_host: bool, caller_owner: Option<u64>) -> bool {
    self.entries.get(&id).is_some_and(|e| is_host || e.owner == caller_owner)
  }

  fn get_entry(&self, id: u64) -> Option<&OwnedBridgeEntry<T>> {
    self.entries.get(&id)
  }

  #[cfg(any(feature = "bridge-server", feature = "bridge-http"))]
  fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext, label: &str) -> Result<T, String>
  where
    T: Clone,
  {
    let Some(entry) = self.entries.get(&id) else {
      return Err(format!("{label} {id} not found or already closed"));
    };
    if !caller.is_host() && entry.owner != caller.owner_id() {
      return Err(format!("{label} {id} does not belong to caller"));
    }
    Ok(entry.value.clone())
  }

  #[cfg(feature = "bridge-server")]
  fn iter_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
    self.entries.iter_mut().map(|(&id, e)| (id, &mut e.value))
  }

  #[cfg(feature = "bridge-server")]
  fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
    self.entries.values_mut().map(|e| &mut e.value)
  }

  fn remove(&mut self, id: u64) -> Option<OwnedBridgeEntry<T>> {
    let entry = self.entries.remove(&id)?;
    self.counts.dec(entry.owner);
    Some(entry)
  }

  fn attach_disposer(&mut self, id: u64, disposer: cordis_core::Disposable) -> Option<cordis_core::Disposable> {
    if let Some(entry) = self.entries.get_mut(&id) {
      entry.disposer = Some(disposer);
      None
    } else {
      Some(disposer)
    }
  }
}

#[allow(clippy::too_many_arguments)]
fn register_bridge_cleanup<S, T, A, R, D>(
  ctx: Option<&cordis_core::Context>, state: &Arc<std::sync::Mutex<S>>, id: u64, label: &'static str, kind: &'static str, mut access: A, remove_entry: R, on_remove: D,
) -> Result<(), String>
where
  S: Send + 'static,
  A: FnMut(&mut S) -> &mut OwnedBridgeTable<T>,
  R: Fn(&mut S, u64) -> Option<OwnedBridgeEntry<T>> + Send + Sync + Clone + 'static,
  D: Fn(T) + Send + Sync + Clone + 'static,
{
  let Some(ctx) = ctx else {
    return Ok(());
  };
  let st = Arc::clone(state);
  let rm = remove_entry.clone();
  let cleanup_fn = on_remove.clone();
  match ctx.effect(
    move || {
      let st = Arc::clone(&st);
      let rm = rm.clone();
      let cleanup_fn = cleanup_fn.clone();
      Ok(cordis_core::EffectOutput::sync(move || {
        let removed = rm(&mut cordis_core::lock::lock(&st), id);
        if let Some(entry) = removed {
          cleanup_fn(entry.into_value_without_detach());
        }
        Ok(())
      }))
    },
    Some(label),
  ) {
    Ok(disposable) => {
      let orphaned = access(&mut cordis_core::lock::lock(state)).attach_disposer(id, disposable);
      if let Some(d) = orphaned {
        let _ = d.dispose_sync();
      }
      Ok(())
    }
    Err(err) => {
      let removed = remove_entry(&mut cordis_core::lock::lock(state), id);
      if let Some(entry) = removed {
        on_remove(entry.into_value_without_detach());
      }
      Err(format!("failed to register {kind} cleanup on plugin fiber: {err}"))
    }
  }
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
fn remove_owned_entry<S, T>(
  state: &std::sync::Mutex<S>, id: u64, caller: &WasmRpcCallerContext, table: impl FnOnce(&S) -> &OwnedBridgeTable<T>, remove: impl FnOnce(&mut S, u64) -> Option<OwnedBridgeEntry<T>>,
  cleanup: impl FnOnce(T),
) -> bool {
  let removed = {
    let mut g = cordis_core::lock::lock(state);
    if table(&g).is_accessible_by(id, caller.is_host(), caller.owner_id()) { remove(&mut g, id) } else { None }
  };
  match removed {
    Some(entry) => {
      cleanup(entry.into_value_and_detach());
      true
    }
    None => false,
  }
}

pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
  F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
  let sink = Arc::new(sink);
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_LOGGER, move |caller, method, payload| {
    if method != "log" {
      return Err(format!("unknown logger method \"{method}\""));
    }
    let max_bytes = caller.max_payload_bytes();
    let entry: LogRpcRequest = decode_rpc_bounded(payload, max_bytes)?;
    sink(entry);
    encode_rpc_bounded(&(), max_bytes)
  })
}

pub fn env_rpc_service_with_keys<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  #[derive(serde::Serialize)]
  struct BorrowedEnvListResponse<'a> {
    keys: Vec<&'a str>,
  }
  let mut sorted: Vec<String> = allow.iter().cloned().collect();
  sorted.sort();
  let sorted_keys: Arc<[String]> = sorted.into();
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_ENV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let req: EnvGetRequest = decode_rpc_bounded(payload, max_bytes)?;
        caller.check_env_key(&req.key)?;
        if !allow.contains(&req.key) {
          return Err(format!("env key {:?} is not in host allowlist", req.key));
        }
        encode_rpc_bounded(&EnvGetResponse { value: reader(&req.key) }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_bounded(payload, max_bytes)?;
        let keys: Vec<&str> = sorted_keys.iter().filter(|k| caller.is_env_key_allowed(k)).map(String::as_str).collect();
        encode_rpc_bounded(&BorrowedEnvListResponse { keys }, max_bytes)
      }
      other => Err(format!("unknown env method \"{other}\"")),
    }
  })
}

type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Clone, Default)]
pub struct VariablesStore {
  values: Arc<RwLock<HashMap<String, String>>>,
  provider: Option<VarProvider>,
}

impl VariablesStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_provider<F>(mut self, provider: F) -> Self
  where
    F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static,
  {
    self.provider = Some(Arc::new(provider));
    self
  }

  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    write(&self.values).insert(key.into(), value.into());
  }

  pub fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    if let Some(v) = read(&self.values).get(key).cloned() {
      return Some(v);
    }
    self.provider.as_ref().and_then(|p| p(caller, key))
  }

  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let mut keys: std::collections::BTreeSet<String> = read(&self.values).keys().filter(|k| caller.is_variable_allowed(k)).cloned().collect();
    if let Some(allowed) = caller.allowed_variables() {
      for k in allowed {
        if !keys.contains(k) && self.provider.as_ref().is_some_and(|p| p(caller, k).is_some()) {
          keys.insert(k.clone());
        }
      }
    }
    keys.into_iter().collect()
  }
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_VARIABLES, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let req: VariableGetRequest = decode_rpc_bounded(payload, max_bytes)?;
        caller.check_variable(&req.key)?;
        encode_rpc_bounded(&VariableGetResponse { value: store.get(caller, &req.key) }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_bounded(payload, max_bytes)?;
        encode_rpc_bounded(&VariableListKeysResponse { keys: store.list_keys(caller) }, max_bytes)
      }
      other => Err(format!("unknown variables method \"{other}\"")),
    }
  })
}

pub mod kv {
  use crate::WasmRpcService;
  use crate::bridges::encode_rpc_bounded;
  use crate::wire::services::SERVICE_KV;
  use crate::wire::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetManyRequest,
    KvGetRequest, KvGetVersionedRequest, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse,
    KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
  };
  use cordis_core::lock::{lock, read, write};
  use cordis_fs::{canonicalize_under_canon_root, normalize_confined_rel_path};
  use futures_util::future::BoxFuture;
  use std::cmp::Reverse;
  use std::collections::{BTreeSet, BinaryHeap, HashMap};
  use std::fs::{File, OpenOptions};
  use std::io::{BufReader, Read, Write};
  use std::ops::Bound;
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, RwLock};
  use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

  const MAX_TTL_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
  const EXPIRY_HEAP_COMPACT_MIN: usize = 64;

  pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
  pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
  pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
  pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
  pub const DEFAULT_MAX_BATCH_ITEMS: usize = 1_024;

  #[derive(serde::Serialize)]
  struct BorrowedKvGetResponse<'a> {
    value: Option<&'a [u8]>,
  }

  #[derive(serde::Serialize)]
  struct BorrowedKvVersionedValue<'a> {
    value: &'a [u8],
    version: u64,
  }

  #[derive(serde::Serialize)]
  struct BorrowedKvGetVersionedResponse<'a> {
    entry: Option<BorrowedKvVersionedValue<'a>>,
  }

  #[derive(serde::Serialize)]
  struct BorrowedKvGetManyResponse<'a> {
    values: Vec<Option<&'a [u8]>>,
  }

  struct KvEntry {
    value: Arc<[u8]>,
    expires_at: Option<Instant>,
    version: u64,
  }

  #[derive(Default)]
  struct StoreBucket {
    entries: HashMap<Arc<str>, KvEntry>,
    sorted_keys: BTreeSet<Arc<str>>,
    bytes: usize,
    live_ttl_entries: usize,
    expiry_heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>,
    next_version: u64,
  }

  impl StoreBucket {
    fn maybe_compact_expiry_heap(&mut self) {
      if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
        let entries = &self.entries;
        self.expiry_heap.retain(|Reverse((_, ver, key))| entries.get(key).is_some_and(|e| e.version == *ver));
      }
    }

    fn remove_entry(&mut self, key: &str, compact_heap: bool) -> Option<(usize, KvEntry)> {
      let removed = self.entries.remove(key)?;
      self.sorted_keys.remove(key);
      let entry_bytes = key.len().saturating_add(removed.value.len());
      self.bytes = self.bytes.saturating_sub(entry_bytes);
      if removed.expires_at.is_some() {
        self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
        if compact_heap {
          self.maybe_compact_expiry_heap();
        }
      }
      Some((entry_bytes, removed))
    }

    fn insert_entry(&mut self, key: &str, value: Vec<u8>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
      let old_had_ttl = self.entries.get(key).is_some_and(|e| e.expires_at.is_some());
      self.next_version = self.next_version.wrapping_add(1);
      let version = self.next_version;
      let shared_key: Arc<str> = if let Some(existing_key) = self.sorted_keys.get(key) {
        Arc::clone(existing_key)
      } else {
        let k: Arc<str> = Arc::from(key);
        self.sorted_keys.insert(Arc::clone(&k));
        k
      };
      if let Some(exp) = expires_at {
        self.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
      }
      let displaced = self.entries.insert(shared_key, KvEntry { value: Arc::from(value), expires_at, version });
      if old_had_ttl {
        self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
      }
      if expires_at.is_some() {
        self.live_ttl_entries = self.live_ttl_entries.saturating_add(1);
      }
      let touched_ttl = old_had_ttl || expires_at.is_some();
      if compact_heap && touched_ttl {
        self.maybe_compact_expiry_heap();
      }
      (version, displaced, touched_ttl)
    }

    fn purge_expired(&mut self, now: Instant) -> (usize, usize) {
      let (mut removed_keys, mut removed_bytes) = (0usize, 0usize);
      while let Some(Reverse((exp, ver, _))) = self.expiry_heap.peek() {
        if *exp > now {
          break;
        }
        let ver = *ver;
        let Some(Reverse((_, _, key))) = self.expiry_heap.pop() else { break };
        if self.entries.get(&key).is_some_and(|e| e.version == ver)
          && let Some((entry_bytes, _)) = self.remove_entry(&key, false)
        {
          removed_keys = removed_keys.saturating_add(1);
          removed_bytes = removed_bytes.saturating_add(entry_bytes);
        }
      }
      (removed_keys, removed_bytes)
    }
  }

  struct KvInner {
    stores: RwLock<HashMap<String, Arc<RwLock<StoreBucket>>>>,
    total_keys: AtomicUsize,
    total_bytes: AtomicUsize,
    max_keys_per_store: AtomicUsize,
    max_total_keys: AtomicUsize,
    max_bytes_per_store: AtomicUsize,
    max_total_bytes: AtomicUsize,
    max_batch_items: AtomicUsize,
    clock_offset_ms: std::sync::atomic::AtomicU64,
  }

  impl Default for KvInner {
    fn default() -> Self {
      Self {
        stores: RwLock::new(HashMap::new()),
        total_keys: AtomicUsize::new(0),
        total_bytes: AtomicUsize::new(0),
        max_keys_per_store: AtomicUsize::new(DEFAULT_MAX_KEYS_PER_STORE),
        max_total_keys: AtomicUsize::new(DEFAULT_MAX_TOTAL_KEYS),
        max_bytes_per_store: AtomicUsize::new(DEFAULT_MAX_BYTES_PER_STORE),
        max_total_bytes: AtomicUsize::new(DEFAULT_MAX_TOTAL_BYTES),
        max_batch_items: AtomicUsize::new(DEFAULT_MAX_BATCH_ITEMS),
        clock_offset_ms: std::sync::atomic::AtomicU64::new(0),
      }
    }
  }

  enum GlobalReserveErr {
    KeysOverflow,
    KeysLimit(usize),
    BytesOverflow,
    BytesLimit { next_total: usize, max: usize },
  }

  type PutBucketResult = Result<Option<KvEntry>, Result<(GlobalReserveErr, Vec<u8>), String>>;

  impl KvInner {
    fn now(&self) -> Instant {
      let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
      let now = Instant::now();
      if offset_ms == 0 { now } else { now.checked_add(Duration::from_millis(offset_ms)).unwrap_or(now) }
    }

    fn resolve_expires_at(&self, now: Instant, ttl_ms: Option<u64>) -> Result<Option<Instant>, String> {
      let Some(ms) = ttl_ms else {
        return Ok(None);
      };
      if ms > MAX_TTL_MS {
        return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_TTL_MS}ms)"));
      }
      let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
      let _ = offset_ms.checked_add(ms).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_TTL_MS}ms): store clock overflow"))?;
      now.checked_add(Duration::from_millis(ms)).map(Some).ok_or_else(|| format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_TTL_MS}ms): store clock overflow"))
    }

    fn apply_purged(&self, removed_keys: usize, removed_bytes: usize) {
      if removed_keys > 0 {
        self.total_keys.fetch_sub(removed_keys, Ordering::AcqRel);
      }
      if removed_bytes > 0 {
        self.total_bytes.fetch_sub(removed_bytes, Ordering::AcqRel);
      }
    }

    fn get_bucket(&self, store: &str) -> Option<Arc<RwLock<StoreBucket>>> {
      read(&self.stores).get(store).cloned()
    }

    fn get_or_create_bucket(&self, store: &str) -> Arc<RwLock<StoreBucket>> {
      if let Some(b) = read(&self.stores).get(store).cloned() {
        return b;
      }
      let mut dir = write(&self.stores);
      Arc::clone(dir.entry(store.to_owned()).or_default())
    }

    fn snapshot_buckets(&self) -> Vec<Arc<RwLock<StoreBucket>>> {
      read(&self.stores).values().cloned().collect()
    }

    fn purge_all_expired(&self, now: Instant) {
      for bucket in self.snapshot_buckets() {
        let (rk, rb) = write(&bucket).purge_expired(now);
        self.apply_purged(rk, rb);
      }
    }

    fn try_reserve_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), GlobalReserveErr> {
      let max_total_keys = self.max_total_keys.load(Ordering::Acquire);
      let max_total_bytes = self.max_total_bytes.load(Ordering::Acquire);
      let mut reserved_keys = false;
      if add_keys > 0 {
        let mut cur = self.total_keys.load(Ordering::Acquire);
        loop {
          let next = cur.checked_add(add_keys).ok_or(GlobalReserveErr::KeysOverflow)?;
          if next > max_total_keys {
            return Err(GlobalReserveErr::KeysLimit(max_total_keys));
          }
          match self.total_keys.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
              reserved_keys = true;
              break;
            }
            Err(observed) => cur = observed,
          }
        }
      }
      if new_bytes > old_bytes {
        let delta = new_bytes - old_bytes;
        let mut cur = self.total_bytes.load(Ordering::Acquire);
        loop {
          let Some(next) = cur.checked_add(delta) else {
            if reserved_keys {
              self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
            }
            return Err(GlobalReserveErr::BytesOverflow);
          };
          if next > max_total_bytes {
            if reserved_keys {
              self.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
            }
            return Err(GlobalReserveErr::BytesLimit { next_total: next, max: max_total_bytes });
          }
          match self.total_bytes.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
          }
        }
      } else if old_bytes > new_bytes {
        self.total_bytes.fetch_sub(old_bytes - new_bytes, Ordering::AcqRel);
      }
      Ok(())
    }

    fn format_reserve_err(err: GlobalReserveErr) -> String {
      match err {
        GlobalReserveErr::KeysOverflow => "kv total key count overflow".to_owned(),
        GlobalReserveErr::KeysLimit(max) => format!("kv global key limit exceeded (max {max} total keys)"),
        GlobalReserveErr::BytesOverflow => "kv global byte size overflow".to_owned(),
        GlobalReserveErr::BytesLimit { next_total, max } => format!("kv global byte limit exceeded ({next_total} > {max} bytes)"),
      }
    }

    fn read_bucket_purged<'a>(&self, bucket: &'a RwLock<StoreBucket>, now: Instant) -> std::sync::RwLockReadGuard<'a, StoreBucket> {
      let g = read(bucket);
      if g.expiry_heap.peek().is_some_and(|Reverse((exp, _, _))| *exp <= now) {
        drop(g);
        let (rk, rb) = write(bucket).purge_expired(now);
        self.apply_purged(rk, rb);
        read(bucket)
      } else {
        g
      }
    }

    fn check_store_quota(&self, store: &str, bucket: &StoreBucket, removed_keys: usize, added_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<usize, String> {
      let max_keys_per_store = self.max_keys_per_store.load(Ordering::Acquire);
      let next_store_keys = bucket.entries.len().saturating_sub(removed_keys).checked_add(added_keys).ok_or_else(|| "kv store key count overflow".to_owned())?;
      if next_store_keys > max_keys_per_store {
        return Err(format!("kv store {store:?} key limit exceeded (max {max_keys_per_store} keys per store)"));
      }
      let max_bytes_per_store = self.max_bytes_per_store.load(Ordering::Acquire);
      let next_store_bytes = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
      if next_store_bytes > max_bytes_per_store {
        return Err(format!("kv store {store:?} byte limit exceeded ({next_store_bytes} > {max_bytes_per_store} bytes)"));
      }
      Ok(next_store_bytes)
    }

    fn put_into_bucket(&self, store: &str, bucket: &mut StoreBucket, key: &str, value: Vec<u8>, expires_at: Option<Instant>) -> PutBucketResult {
      let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
      let (old_bytes, is_new_key) = match bucket.entries.get(key) {
        Some(e) => (key.len().saturating_add(e.value.len()), false),
        None => (0, true),
      };
      let next_store_bytes = self.check_store_quota(store, bucket, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
      if let Err(err) = self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes) {
        return Err(Ok((err, value)));
      }
      let (_, displaced, _) = bucket.insert_entry(key, value, expires_at, true);
      bucket.bytes = next_store_bytes;
      Ok(displaced)
    }

    fn retry_in_bucket<T>(&self, bucket: &RwLock<StoreBucket>, now: Instant, mut op: impl FnMut(&mut StoreBucket) -> Result<T, Result<GlobalReserveErr, String>>) -> Result<T, String> {
      let mut retried = false;
      loop {
        let res = {
          let mut g = write(bucket);
          let (rk, rb) = g.purge_expired(now);
          self.apply_purged(rk, rb);
          op(&mut g)
        };
        match res {
          Ok(val) => return Ok(val),
          Err(Err(fatal)) => return Err(fatal),
          Err(Ok(global_err)) => {
            if retried {
              return Err(Self::format_reserve_err(global_err));
            }
            self.purge_all_expired(now);
            retried = true;
          }
        }
      }
    }
  }

  #[derive(Clone, Default)]
  pub struct KvStore {
    inner: Arc<KvInner>,
  }

  macro_rules! kv_limit_setters {
    ($($fn:ident => $field:ident),+ $(,)?) => {
      $(
        pub fn $fn(self, max: usize) -> Self {
          self.inner.$field.store(max, Ordering::Release);
          self
        }
      )+
    };
  }

  impl KvStore {
    pub fn new() -> Self {
      Self::default()
    }

    kv_limit_setters!(
      with_max_keys_per_store => max_keys_per_store,
      with_max_total_keys => max_total_keys,
      with_max_bytes_per_store => max_bytes_per_store,
      with_max_total_bytes => max_total_bytes,
      with_max_batch_items => max_batch_items,
    );

    pub fn advance_clock(&self, delta: Duration) {
      let ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
      let _ = self.inner.clock_offset_ms.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_add(ms)));
    }

    pub fn total_keys(&self) -> usize {
      self.inner.purge_all_expired(self.inner.now());
      self.inner.total_keys.load(Ordering::Acquire)
    }

    pub fn total_bytes(&self) -> usize {
      self.inner.purge_all_expired(self.inner.now());
      self.inner.total_bytes.load(Ordering::Acquire)
    }

    pub fn store_bytes(&self, store: &str) -> usize {
      let Some(bucket) = self.inner.get_bucket(store) else {
        return 0;
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(self.inner.now());
      let bytes = g.bytes;
      drop(g);
      self.inner.apply_purged(rk, rb);
      bytes
    }

    pub fn expiry_heap_len(&self) -> usize {
      self.inner.snapshot_buckets().iter().map(|b| read(b).expiry_heap.len()).sum()
    }

    pub fn get_shared(&self, store: &str, key: &str) -> Option<Arc<[u8]>> {
      let now = self.inner.now();
      let bucket = self.inner.get_bucket(store)?;
      let g = read(&bucket);
      g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| Arc::clone(&e.value))
    }

    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
      self.get_shared(store, key).map(|v| v.to_vec())
    }

    pub fn exists(&self, store: &str, key: &str) -> bool {
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return false;
      };
      let g = read(&bucket);
      g.entries.get(key).is_some_and(|e| e.expires_at.is_none_or(|t| t > now))
    }

    fn parse_i64_entry(entry: Option<&KvEntry>) -> Result<(i64, Option<Instant>), String> {
      match entry {
        Some(e) => {
          let s = std::str::from_utf8(&e.value).map_err(|_| "kv value is not a valid UTF-8 integer".to_owned())?;
          let val = s.trim().parse::<i64>().map_err(|_| "kv value is not a valid i64 integer".to_owned())?;
          Ok((val, e.expires_at))
        }
        None => Ok((0, None)),
      }
    }

    pub fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<(), String> {
      if ttl_ms == Some(0) {
        self.delete(&store, &key);
        return Ok(());
      }
      let now = self.inner.now();
      let expires_at = self.inner.resolve_expires_at(now, ttl_ms)?;
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut slot = Some(value);
      let old = self.inner.retry_in_bucket(&bucket, now, |g| {
        let v = slot.take().unwrap_or_default();
        self.inner.put_into_bucket(&store, g, &key, v, expires_at).map_err(|e| match e {
          Ok((ge, returned)) => {
            slot = Some(returned);
            Ok(ge)
          }
          Err(fatal) => Err(fatal),
        })
      })?;
      drop(old);
      Ok(())
    }

    pub fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
      let now = self.inner.now();
      if ttl_ms == Some(0) {
        let Some(bucket) = self.inner.get_bucket(&store) else {
          return 0i64.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned());
        };
        let mut g = write(&bucket);
        let (rk, rb) = g.purge_expired(now);
        let (current, _) = Self::parse_i64_entry(g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)))?;
        let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
        let removed = g.remove_entry(key.as_str(), true);
        drop(g);
        self.inner.apply_purged(rk, rb);
        if let Some((entry_bytes, old)) = removed {
          drop(old);
          self.inner.apply_purged(1, entry_bytes);
        }
        return Ok(next);
      }
      let explicit_exp = self.inner.resolve_expires_at(now, ttl_ms)?;
      let bucket = self.inner.get_or_create_bucket(&store);
      let (next, old) = self.inner.retry_in_bucket(&bucket, now, |g| {
        let (current, existing_exp) = Self::parse_i64_entry(g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now))).map_err(Err)?;
        let next = current.checked_add(delta).ok_or_else(|| Err("kv increment overflow".to_owned()))?;
        let expires_at = explicit_exp.or(existing_exp);
        self.inner.put_into_bucket(&store, g, &key, next.to_string().into_bytes(), expires_at).map(|old| (next, old)).map_err(|e| e.map(|(ge, _)| ge))
      })?;
      drop(old);
      Ok(next)
    }

    pub fn delete(&self, store: &str, key: &str) -> bool {
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return false;
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let removed = g.remove_entry(key, true);
      drop(g);
      self.inner.apply_purged(rk, rb);
      if let Some((entry_bytes, old)) = removed {
        drop(old);
        self.inner.apply_purged(1, entry_bytes);
        true
      } else {
        false
      }
    }

    fn postcard_varint_len(mut n: usize) -> usize {
      let mut len = 1;
      while n >= 0x80 {
        n >>= 7;
        len += 1;
      }
      len
    }

    fn scan_keys_inner(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: Option<usize>, paginated: bool) -> Result<KvListKeysPageResponse, String> {
      let op = if paginated { "list_keys_page" } else { "list_keys" };
      let empty_encoded = Self::postcard_varint_len(0) + usize::from(paginated);
      if let Some(cap) = max_bytes
        && empty_encoded > cap
      {
        return Err(format!("kv {op} payload ({empty_encoded} bytes) exceeds maximum allowed ({cap} bytes)"));
      }
      if paginated && limit == Some(0) {
        return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
      }
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
      };
      let g = self.inner.read_bucket_purged(&bucket, now);
      let pfx = prefix.filter(|p| !p.is_empty());
      let start_bound = match (cursor, pfx) {
        (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
        (Some(_), Some(p)) => Bound::Included(p),
        (Some(c), None) => Bound::Excluded(c),
        (None, Some(p)) => Bound::Included(p),
        (None, None) => Bound::Unbounded,
      };
      let max_items = limit.map(|l| l as usize);
      let mut keys: Vec<String> = Vec::new();
      let mut keys_encoded_bytes = 0usize;
      let mut last_key_frame = 0usize;
      let mut has_more = false;
      for k in g.sorted_keys.range::<str, _>((start_bound, Bound::Unbounded)) {
        if let Some(p) = pfx
          && !k.starts_with(p)
        {
          break;
        }
        if !g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
          continue;
        }
        if let Some(cap) = max_bytes {
          let key_frame = Self::postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
          if !paginated {
            let next_keys_bytes = keys_encoded_bytes.checked_add(key_frame).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
            let total_encoded = Self::postcard_varint_len(keys.len() + 1).checked_add(next_keys_bytes).ok_or_else(|| format!("kv {op} payload exceeds maximum allowed ({cap} bytes)"))?;
            if total_encoded > cap {
              return Err(format!("kv {op} payload ({total_encoded} bytes) exceeds maximum allowed ({cap} bytes)"));
            }
            keys_encoded_bytes = next_keys_bytes;
            keys.push(k.as_ref().to_owned());
            continue;
          }
          if keys.is_empty() {
            let without_cursor = Self::postcard_varint_len(1).checked_add(key_frame).and_then(|n| n.checked_add(1));
            if without_cursor.is_none_or(|total| total > cap) {
              return Err(format!("kv list_keys_page single key ({} bytes) exceeds maximum allowed ({cap} bytes)", k.len()));
            }
            keys.push(k.as_ref().to_owned());
            keys_encoded_bytes = key_frame;
            last_key_frame = key_frame;
            continue;
          }
          let at_limit = max_items.is_some_and(|lim| keys.len() >= lim);
          let next_keys_bytes = keys_encoded_bytes.checked_add(key_frame);
          let with_cursor_if_added = next_keys_bytes.and_then(|kb| Self::postcard_varint_len(keys.len() + 1).checked_add(kb)).and_then(|n| n.checked_add(1)).and_then(|n| n.checked_add(key_frame));
          if !at_limit
            && let Some(kb) = next_keys_bytes
            && with_cursor_if_added.is_some_and(|total| total <= cap)
          {
            keys.push(k.as_ref().to_owned());
            keys_encoded_bytes = kb;
            last_key_frame = key_frame;
            continue;
          }
          let current_with_cursor = Self::postcard_varint_len(keys.len()).checked_add(keys_encoded_bytes).and_then(|n| n.checked_add(1)).and_then(|n| n.checked_add(last_key_frame));
          if current_with_cursor.is_none_or(|total| total > cap) {
            return Err(format!("kv list_keys_page single key with cursor exceeds maximum allowed ({cap} bytes)"));
          }
          has_more = true;
          break;
        }
        keys.push(k.as_ref().to_owned());
      }
      let next_cursor = if has_more { keys.last().cloned() } else { None };
      Ok(KvListKeysPageResponse { keys, next_cursor })
    }

    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
      self.scan_keys_inner(store, prefix, None, None, None, false).map(|r| r.keys).unwrap_or_default()
    }

    pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
      self.scan_keys_inner(store, prefix, None, None, Some(max_bytes), false).map(|r| r.keys)
    }

    pub fn list_keys_page(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: usize) -> Result<KvListKeysPageResponse, String> {
      self.scan_keys_inner(store, prefix, cursor, limit, Some(max_bytes), true)
    }

    pub fn get_versioned_shared(&self, store: &str, key: &str) -> Option<(Arc<[u8]>, u64)> {
      let now = self.inner.now();
      let bucket = self.inner.get_bucket(store)?;
      let g = read(&bucket);
      g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| (Arc::clone(&e.value), e.version))
    }

    pub fn get_versioned(&self, store: &str, key: &str) -> Option<KvVersionedValue> {
      self.get_versioned_shared(store, key).map(|(v, version)| KvVersionedValue { value: v.to_vec(), version })
    }

    pub fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
      let now = self.inner.now();
      if ttl_ms == Some(0) {
        let Some(bucket) = self.inner.get_bucket(&store) else {
          return Ok(KvCasResult::Conflict { current_version: None });
        };
        let mut g = write(&bucket);
        let (rk, rb) = g.purge_expired(now);
        let current_version = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.version);
        if current_version != expected_version || current_version.is_none() {
          drop(g);
          self.inner.apply_purged(rk, rb);
          return Ok(KvCasResult::Conflict { current_version });
        }
        let removed = g.remove_entry(key.as_str(), true);
        g.next_version = g.next_version.wrapping_add(1);
        let version = g.next_version;
        drop(g);
        self.inner.apply_purged(rk, rb);
        if let Some((entry_bytes, old)) = removed {
          drop(old);
          self.inner.apply_purged(1, entry_bytes);
        }
        return Ok(KvCasResult::Swapped { version });
      }
      let expires_at = self.inner.resolve_expires_at(now, ttl_ms)?;
      let bucket = if expected_version.is_some() {
        let Some(existing) = self.inner.get_bucket(&store) else {
          return Ok(KvCasResult::Conflict { current_version: None });
        };
        existing
      } else {
        self.inner.get_or_create_bucket(&store)
      };
      let mut slot = Some(value);
      let (result, old) = self.inner.retry_in_bucket(&bucket, now, |g| {
        let current_version = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)).map(|e| e.version);
        if current_version != expected_version {
          return Ok((KvCasResult::Conflict { current_version }, None));
        }
        let v = slot.take().unwrap_or_default();
        match self.inner.put_into_bucket(&store, g, &key, v, expires_at) {
          Ok(old) => Ok((KvCasResult::Swapped { version: g.next_version }, old)),
          Err(Ok((ge, returned))) => {
            slot = Some(returned);
            Err(Ok(ge))
          }
          Err(Err(fatal)) => Err(Err(fatal)),
        }
      })?;
      drop(old);
      Ok(result)
    }

    fn check_batch_len(&self, op: &str, len: usize) -> Result<(), String> {
      let max = self.inner.max_batch_items.load(Ordering::Acquire);
      if len > max { Err(format!("kv {op} batch size ({len}) exceeds maximum allowed ({max} items)")) } else { Ok(()) }
    }

    pub fn get_many_bounded(&self, store: &str, keys: &[String], max_bytes: usize) -> Result<Vec<Option<Arc<[u8]>>>, String> {
      self.check_batch_len("get_many", keys.len())?;
      let min_encoded = Self::postcard_varint_len(keys.len()).checked_add(keys.len());
      if min_encoded.is_none_or(|n| n > max_bytes) {
        return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
      }
      if keys.is_empty() {
        return Ok(Vec::new());
      }
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Ok(vec![None; keys.len()]);
      };
      let g = read(&bucket);
      let mut total_encoded = Self::postcard_varint_len(keys.len());
      let mut values = Vec::with_capacity(keys.len());
      for key in keys {
        let entry = g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now));
        let item_bytes = match entry {
          Some(e) => 1usize.checked_add(Self::postcard_varint_len(e.value.len())).and_then(|n| n.checked_add(e.value.len())),
          None => Some(1),
        };
        let next_total = item_bytes.and_then(|b| total_encoded.checked_add(b));
        let Some(next_total) = next_total else {
          return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
        };
        if next_total > max_bytes {
          return Err(format!("kv get_many payload ({next_total} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
        }
        total_encoded = next_total;
        values.push(entry.map(|e| Arc::clone(&e.value)));
      }
      Ok(values)
    }

    pub fn get_many(&self, store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
      self.get_many_bounded(store, keys, usize::MAX).map(|vals| vals.into_iter().map(|v| v.map(|a| a.to_vec())).collect())
    }

    pub fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> Result<(), String> {
      self.check_batch_len("set_many", entries.len())?;
      let now = self.inner.now();
      if entries.is_empty() {
        return Ok(());
      }
      let mut resolved_expiries = Vec::with_capacity(entries.len());
      for entry in &entries {
        if let Some(max) = max_value_bytes {
          check_kv_val_len(entry.value.len(), max)?;
        }
        let exp = if entry.ttl_ms != Some(0) { self.inner.resolve_expires_at(now, entry.ttl_ms)? } else { None };
        entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
        resolved_expiries.push(exp);
      }
      // Deduplicate keys (last-write-wins) in O(k) before locking; skip map/sort for single-entry batches.
      let effective: Vec<(KvSetEntry, Option<Instant>)> = if entries.len() <= 1 {
        entries.into_iter().zip(resolved_expiries).collect()
      } else {
        let mut last_idx: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
          last_idx.insert(entry.key.as_str(), idx);
        }
        if last_idx.len() == entries.len() {
          entries.into_iter().zip(resolved_expiries).collect()
        } else {
          let mut effective_indices: Vec<usize> = last_idx.into_values().collect();
          effective_indices.sort_unstable();
          let mut out = Vec::with_capacity(effective_indices.len());
          let mut iter = entries.into_iter().zip(resolved_expiries).enumerate();
          for target in effective_indices {
            for (idx, item) in iter.by_ref() {
              if idx == target {
                out.push(item);
                break;
              }
            }
          }
          out
        }
      };
      let has_any_set = effective.iter().any(|(e, _)| e.ttl_ms != Some(0));
      let bucket = if has_any_set {
        self.inner.get_or_create_bucket(&store)
      } else {
        let Some(b) = self.inner.get_bucket(&store) else {
          return Ok(());
        };
        b
      };
      let mut effective_slot = Some(effective);
      let displaced = self.inner.retry_in_bucket(&bucket, now, |g| {
        let effective = effective_slot.as_deref().unwrap_or(&[]);
        let (mut added_keys, mut removed_keys, mut old_bytes, mut new_bytes) = (0usize, 0usize, 0usize, 0usize);
        for (entry, _) in effective {
          let existing = g.entries.get(entry.key.as_str());
          if let Some(e) = existing {
            old_bytes = old_bytes.checked_add(entry.key.len().saturating_add(e.value.len())).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
          }
          if entry.ttl_ms == Some(0) {
            if existing.is_some() {
              removed_keys += 1;
            }
          } else {
            if existing.is_none() {
              added_keys += 1;
            }
            let entry_bytes = entry.key.len().checked_add(entry.value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
            new_bytes = new_bytes.checked_add(entry_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
          }
        }
        let next_store_bytes = self.inner.check_store_quota(&store, g, removed_keys, added_keys, old_bytes, new_bytes).map_err(Err)?;
        let net_add_keys = added_keys.saturating_sub(removed_keys);
        self.inner.try_reserve_global(net_add_keys, old_bytes, new_bytes).map_err(Ok)?;
        if removed_keys > added_keys {
          self.inner.total_keys.fetch_sub(removed_keys - added_keys, Ordering::AcqRel);
        }
        let mut displaced = Vec::new();
        let mut touched_ttl = false;
        for (entry, expires_at) in effective_slot.take().unwrap_or_default() {
          if entry.ttl_ms == Some(0) {
            if let Some((_, old)) = g.remove_entry(&entry.key, false) {
              touched_ttl |= old.expires_at.is_some();
              displaced.push(old);
            }
          } else {
            let (_, old, t) = g.insert_entry(&entry.key, entry.value, expires_at, false);
            touched_ttl |= t;
            if let Some(old) = old {
              displaced.push(old);
            }
          }
        }
        g.bytes = next_store_bytes;
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
        Ok(displaced)
      })?;
      drop(displaced);
      Ok(())
    }

    pub fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String> {
      self.check_batch_len("delete_many", keys.len())?;
      if keys.is_empty() {
        return Ok(0);
      }
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return Ok(0);
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
      let mut displaced = Vec::new();
      let mut touched_ttl = false;
      for key in keys {
        if let Some((entry_bytes, old)) = g.remove_entry(key.as_str(), false) {
          if old.expires_at.is_some() {
            touched_ttl = true;
          }
          deleted_count = deleted_count.saturating_add(1);
          deleted_bytes = deleted_bytes.saturating_add(entry_bytes);
          displaced.push(old);
        }
      }
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      drop(g);
      drop(displaced);
      self.inner.apply_purged(rk.saturating_add(deleted_count), rb.saturating_add(deleted_bytes));
      Ok(u32::try_from(deleted_count).unwrap_or(u32::MAX))
    }

    fn bucket_next_version(&self, store: &str) -> u64 {
      self.inner.get_bucket(store).map_or(0, |b| read(&b).next_version)
    }

    fn restore_version_floor(&self, store: &str, version: u64) {
      let bucket = self.inner.get_or_create_bucket(store);
      let mut g = write(&bucket);
      g.next_version = g.next_version.max(version);
    }

    fn restore_delete(&self, store: &str, key: &str, version: u64) {
      let bucket = self.inner.get_or_create_bucket(store);
      let mut g = write(&bucket);
      g.next_version = g.next_version.max(version);
      let removed = g.remove_entry(key, true);
      drop(g);
      if let Some((entry_bytes, old)) = removed {
        drop(old);
        self.inner.apply_purged(1, entry_bytes);
      }
    }

    fn restore_entry(&self, store: &str, key: String, value: Vec<u8>, expires_at: Option<Instant>, version: u64) -> Result<(), String> {
      let now = self.inner.now();
      let bucket = self.inner.get_or_create_bucket(store);
      let mut slot = Some(value);
      let old = self.inner.retry_in_bucket(&bucket, now, |g| {
        let v = slot.take().unwrap_or_default();
        let new_bytes = key.len().checked_add(v.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
        let (old_bytes, is_new_key) = match g.entries.get(key.as_str()) {
          Some(e) => (key.len().saturating_add(e.value.len()), false),
          None => (0, true),
        };
        let next_store_bytes = self.inner.check_store_quota(store, g, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
        if let Err(err) = self.inner.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes) {
          slot = Some(v);
          return Err(Ok(err));
        }
        let old_had_ttl = g.entries.get(key.as_str()).is_some_and(|e| e.expires_at.is_some());
        g.next_version = g.next_version.max(version);
        let shared_key: Arc<str> = if let Some(existing_key) = g.sorted_keys.get(key.as_str()) {
          Arc::clone(existing_key)
        } else {
          let k: Arc<str> = Arc::from(key.as_str());
          g.sorted_keys.insert(Arc::clone(&k));
          k
        };
        if let Some(exp) = expires_at {
          g.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
        }
        let displaced = g.entries.insert(shared_key, KvEntry { value: Arc::from(v), expires_at, version });
        if old_had_ttl {
          g.live_ttl_entries = g.live_ttl_entries.saturating_sub(1);
        }
        if expires_at.is_some() {
          g.live_ttl_entries = g.live_ttl_entries.saturating_add(1);
        }
        if old_had_ttl || expires_at.is_some() {
          g.maybe_compact_expiry_heap();
        }
        g.bytes = next_store_bytes;
        Ok(displaced)
      })?;
      drop(old);
      Ok(())
    }

    fn snapshot_live_entries(&self, store: &str) -> (Vec<(String, Vec<u8>, u64)>, u64) {
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return (Vec::new(), 0);
      };
      let mut g = write(&bucket);
      let (rk, rb) = g.purge_expired(now);
      let entries = g.entries.iter().filter(|(_, e)| e.expires_at.is_none_or(|t| t > now)).map(|(k, e)| (k.as_ref().to_owned(), e.value.to_vec(), e.version)).collect();
      let next_version = g.next_version;
      drop(g);
      self.inner.apply_purged(rk, rb);
      (entries, next_version)
    }

    fn entry_has_expiry(&self, store: &str, key: &str) -> bool {
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        return false;
      };
      let g = read(&bucket);
      g.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now)).is_some_and(|e| e.expires_at.is_some())
    }

    fn snapshot_keys_for_rollback(&self, store: &str, keys: &[&str]) -> KvRollbackSnapshot {
      let Some(bucket) = self.inner.get_bucket(store) else {
        return KvRollbackSnapshot { next_version: 0, entries: keys.iter().map(|&k| (k.to_owned(), None)).collect() };
      };
      let g = read(&bucket);
      let entries = keys.iter().map(|&k| (k.to_owned(), g.entries.get(k).map(|e| (Arc::clone(&e.value), e.expires_at, e.version)))).collect();
      KvRollbackSnapshot { next_version: g.next_version, entries }
    }

    fn rollback_keys(&self, store: &str, snap: KvRollbackSnapshot) {
      let Some(bucket) = self.inner.get_bucket(store) else {
        return;
      };
      let mut g = write(&bucket);
      let mut removed_keys = 0usize;
      let mut removed_bytes = 0usize;
      let mut added_keys = 0usize;
      let mut added_bytes = 0usize;
      let mut touched_ttl = false;
      let mut displaced = Vec::new();
      for (key, prev) in snap.entries {
        if let Some((entry_bytes, old)) = g.remove_entry(&key, false) {
          touched_ttl |= old.expires_at.is_some();
          removed_keys += 1;
          removed_bytes = removed_bytes.saturating_add(entry_bytes);
          displaced.push(old);
        }
        if let Some((value, expires_at, version)) = prev {
          let entry_bytes = key.len().saturating_add(value.len());
          let shared_key: Arc<str> = if let Some(existing_key) = g.sorted_keys.get(key.as_str()) {
            Arc::clone(existing_key)
          } else {
            let k: Arc<str> = Arc::from(key.as_str());
            g.sorted_keys.insert(Arc::clone(&k));
            k
          };
          if let Some(exp) = expires_at {
            g.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
            g.live_ttl_entries = g.live_ttl_entries.saturating_add(1);
            touched_ttl = true;
          }
          g.entries.insert(shared_key, KvEntry { value, expires_at, version });
          g.bytes = g.bytes.saturating_add(entry_bytes);
          added_keys += 1;
          added_bytes = added_bytes.saturating_add(entry_bytes);
        }
      }
      g.next_version = snap.next_version;
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      drop(g);
      drop(displaced);
      if added_keys > removed_keys {
        self.inner.total_keys.fetch_add(added_keys - removed_keys, Ordering::AcqRel);
      } else if removed_keys > added_keys {
        self.inner.total_keys.fetch_sub(removed_keys - added_keys, Ordering::AcqRel);
      }
      if added_bytes > removed_bytes {
        self.inner.total_bytes.fetch_add(added_bytes - removed_bytes, Ordering::AcqRel);
      } else if removed_bytes > added_bytes {
        self.inner.total_bytes.fetch_sub(removed_bytes - added_bytes, Ordering::AcqRel);
      }
    }
  }

  type KvEntrySnapshot = (Arc<[u8]>, Option<Instant>, u64);

  struct KvRollbackSnapshot {
    next_version: u64,
    entries: Vec<(String, Option<KvEntrySnapshot>)>,
  }

  fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
    if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
  }

  fn validate_ttl_ms(ttl_ms: Option<u64>) -> Result<(), String> {
    match ttl_ms {
      Some(ms) if ms > MAX_TTL_MS => Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_TTL_MS}ms)")),
      _ => Ok(()),
    }
  }

  fn check_batch_len_limit(op: &str, len: usize, max: usize) -> Result<(), String> {
    if len > max { Err(format!("kv {op} batch size ({len}) exceeds maximum allowed ({max} items)")) } else { Ok(()) }
  }

  /// Object-safe async backend trait for `SERVICE_KV` (`cordis:plugin@1.0.0`).
  pub trait KvBackend: Send + Sync + 'static {
    fn max_batch_items(&self) -> usize {
      DEFAULT_MAX_BATCH_ITEMS
    }
    fn get(&self, store: String, key: String) -> BoxFuture<'static, Result<Option<Vec<u8>>, String>>;
    fn exists(&self, store: String, key: String) -> BoxFuture<'static, Result<bool, String>>;
    fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<(), String>>;
    fn delete(&self, store: String, key: String) -> BoxFuture<'static, Result<bool, String>>;
    fn list_keys(&self, store: String, prefix: Option<String>, max_bytes: usize) -> BoxFuture<'static, Result<Vec<String>, String>>;
    fn list_keys_page(&self, store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32>, max_bytes: usize) -> BoxFuture<'static, Result<KvListKeysPageResponse, String>>;
    fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<i64, String>>;
    fn get_versioned(&self, store: String, key: String) -> BoxFuture<'static, Result<Option<KvVersionedValue>, String>>;
    fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<KvCasResult, String>>;
    fn get_many(&self, store: String, keys: Vec<String>, max_bytes: usize) -> BoxFuture<'static, Result<Vec<Option<Vec<u8>>>, String>>;
    fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> BoxFuture<'static, Result<(), String>>;
    fn delete_many(&self, store: String, keys: Vec<String>) -> BoxFuture<'static, Result<u32, String>>;
  }

  macro_rules! kv_store_ready {
    ($self:ident; $($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $body:expr;)*) => {
      $(fn $name(&$self, $($arg: $ty),*) -> BoxFuture<'static, Result<$ret, String>> { Box::pin(std::future::ready($body)) })*
    };
  }

  impl KvBackend for KvStore {
    fn max_batch_items(&self) -> usize {
      self.inner.max_batch_items.load(Ordering::Acquire)
    }
    kv_store_ready! {
      self;
      get(store: String, key: String) -> Option<Vec<u8>> => Ok(self.get(&store, &key));
      exists(store: String, key: String) -> bool => Ok(self.exists(&store, &key));
      set(store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> () => self.set(store, key, value, ttl_ms);
      delete(store: String, key: String) -> bool => Ok(self.delete(&store, &key));
      list_keys(store: String, prefix: Option<String>, max_bytes: usize) -> Vec<String> => self.list_keys_bounded(&store, prefix.as_deref(), max_bytes);
      list_keys_page(store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32>, max_bytes: usize) -> KvListKeysPageResponse => self.list_keys_page(&store, prefix.as_deref(), cursor.as_deref(), limit, max_bytes);
      increment(store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> i64 => self.increment(store, key, delta, ttl_ms);
      get_versioned(store: String, key: String) -> Option<KvVersionedValue> => Ok(self.get_versioned(&store, &key));
      compare_and_swap(store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> KvCasResult => self.compare_and_swap(store, key, expected_version, value, ttl_ms);
      get_many(store: String, keys: Vec<String>, max_bytes: usize) -> Vec<Option<Vec<u8>>> => self.get_many_bounded(&store, &keys, max_bytes).map(|vals| vals.into_iter().map(|v| v.map(|a| a.to_vec())).collect());
      set_many(store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> () => self.set_many(store, entries, max_value_bytes);
      delete_many(store: String, keys: Vec<String>) -> u32 => self.delete_many(&store, &keys);
    }
  }

  /// Per-store O(1) router dispatching named KV stores to distinct [`KvBackend`] implementations.
  #[derive(Clone, Default)]
  pub struct KvRouter {
    stores: Arc<HashMap<String, Arc<dyn KvBackend>>>,
    default_backend: Option<Arc<dyn KvBackend>>,
  }

  impl KvRouter {
    pub fn new() -> Self {
      Self::default()
    }

    pub fn with_store(mut self, store: impl Into<String>, backend: Arc<dyn KvBackend>) -> Self {
      Arc::make_mut(&mut self.stores).insert(store.into(), backend);
      self
    }

    pub fn with_default(mut self, backend: Arc<dyn KvBackend>) -> Self {
      self.default_backend = Some(backend);
      self
    }

    fn resolve(&self, store: &str) -> Result<Arc<dyn KvBackend>, String> {
      self.stores.get(store).or(self.default_backend.as_ref()).map(Arc::clone).ok_or_else(|| format!("kv store {store:?} is not configured"))
    }
  }

  macro_rules! kv_router_forward {
    ($($name:ident(store: String $(, $arg:ident: $ty:ty)*) -> $ret:ty;)*) => {
      $(
        fn $name(&self, store: String $(, $arg: $ty)*) -> BoxFuture<'static, Result<$ret, String>> {
          match self.resolve(&store) {
            Ok(b) => b.$name(store $(, $arg)*),
            Err(e) => Box::pin(std::future::ready(Err(e))),
          }
        }
      )*
    };
  }

  impl KvBackend for KvRouter {
    fn max_batch_items(&self) -> usize {
      self.default_backend.as_ref().map_or(DEFAULT_MAX_BATCH_ITEMS, |b| b.max_batch_items())
    }
    kv_router_forward! {
      get(store: String, key: String) -> Option<Vec<u8>>;
      exists(store: String, key: String) -> bool;
      set(store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> ();
      delete(store: String, key: String) -> bool;
      list_keys(store: String, prefix: Option<String>, max_bytes: usize) -> Vec<String>;
      list_keys_page(store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32>, max_bytes: usize) -> KvListKeysPageResponse;
      increment(store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> i64;
      get_versioned(store: String, key: String) -> Option<KvVersionedValue>;
      compare_and_swap(store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> KvCasResult;
      get_many(store: String, keys: Vec<String>, max_bytes: usize) -> Vec<Option<Vec<u8>>>;
      set_many(store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> ();
      delete_many(store: String, keys: Vec<String>) -> u32;
    }
  }

  const DEFAULT_COMPACT_THRESHOLD: usize = 256;
  const KVLOG_EXT: &str = "kvlog";
  const MAX_KVLOG_RECORD_BYTES: usize = 16 * 1024 * 1024;

  #[derive(serde::Serialize, serde::Deserialize)]
  enum FileKvRecord {
    Set { key: String, value: Vec<u8>, expires_at_unix_ms: Option<u64>, version: u64 },
    Delete { key: String, version: u64 },
    VersionFloor { version: u64 },
  }

  #[derive(serde::Serialize)]
  enum BorrowedFileKvRecord<'a> {
    Set { key: &'a str, value: &'a [u8], expires_at_unix_ms: Option<u64>, version: u64 },
    Delete { key: &'a str, version: u64 },
    VersionFloor { version: u64 },
  }

  fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
  }

  fn validate_store_name(store: &str) -> Result<(), String> {
    if store.trim().is_empty() || store == "." || store == ".." || store.starts_with('.') || store.contains("..") || store.bytes().any(|b| matches!(b, b'/' | b'\\' | b'\0')) {
      return Err(format!("invalid kv store name {store:?}: path traversal or separator characters are forbidden"));
    }
    Ok(())
  }

  fn confined_store_file(canon_root: &Path, file_name: &str) -> Result<PathBuf, String> {
    let rel = normalize_confined_rel_path(Path::new(file_name)).ok_or_else(|| format!("kv store path {file_name:?} escapes storage directory"))?;
    if rel.as_os_str().is_empty() || rel.components().count() != 1 {
      return Err(format!("kv store path {file_name:?} escapes storage directory"));
    }
    let full = canon_root.join(&rel);
    match std::fs::symlink_metadata(&full) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          return Err(format!("kv store path {file_name:?} cannot be a symlink"));
        }
        canonicalize_under_canon_root(canon_root, &full, false).map_err(|e| format!("kv store path {file_name:?} escapes storage directory: {e:?}"))?;
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => return Err(format!("failed to inspect kv store path {file_name:?}: {e}")),
    }
    Ok(full)
  }

  fn append_framed_record<T: serde::Serialize>(buf: &mut Vec<u8>, record: &T) -> Result<(), String> {
    let encoded = crate::encode_postcard(record).map_err(|e| format!("failed to encode kv log record: {e}"))?;
    if encoded.len() > MAX_KVLOG_RECORD_BYTES {
      return Err(format!("kv log record ({} bytes) exceeds maximum allowed ({MAX_KVLOG_RECORD_BYTES} bytes)", encoded.len()));
    }
    let len = u32::try_from(encoded.len()).map_err(|_| "kv log record exceeds u32::MAX bytes".to_owned())?;
    buf.reserve(4 + encoded.len());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&encoded);
    Ok(())
  }

  fn write_record<T: serde::Serialize>(file: &mut File, record: &T) -> Result<(), String> {
    let mut frame = Vec::new();
    append_framed_record(&mut frame, record)?;
    file.write_all(&frame).map_err(|e| format!("failed to write kv log record: {e}"))
  }

  fn snapshot_wall_expiries(expiries: &HashMap<String, u64>, keys: &[&str]) -> Vec<(String, Option<u64>)> {
    keys.iter().map(|&k| (k.to_owned(), expiries.get(k).copied())).collect()
  }

  fn restore_wall_expiries(expiries: &mut HashMap<String, u64>, saved: Vec<(String, Option<u64>)>) {
    for (k, v) in saved {
      match v {
        Some(exp) => {
          expiries.insert(k, exp);
        }
        None => {
          expiries.remove(&k);
        }
      }
    }
  }

  #[derive(Default)]
  struct StoreLog {
    wall_expiries: HashMap<String, u64>,
    ops_since_compact: usize,
  }

  struct FileKvInner {
    canon_root: PathBuf,
    store: KvStore,
    logs: RwLock<HashMap<String, Arc<Mutex<StoreLog>>>>,
    compact_threshold: AtomicUsize,
  }

  impl FileKvInner {
    fn store_log(&self, store: &str) -> Arc<Mutex<StoreLog>> {
      if let Some(l) = read(&self.logs).get(store).cloned() {
        return l;
      }
      let mut g = write(&self.logs);
      Arc::clone(g.entry(store.to_owned()).or_default())
    }

    fn log_path(&self, store: &str) -> Result<PathBuf, String> {
      validate_store_name(store)?;
      confined_store_file(&self.canon_root, &format!("{store}.{KVLOG_EXT}"))
    }

    fn tmp_path(&self, store: &str) -> Result<PathBuf, String> {
      validate_store_name(store)?;
      confined_store_file(&self.canon_root, &format!("{store}.{KVLOG_EXT}.tmp"))
    }

    fn append_records_to_disk<T: serde::Serialize>(&self, store: &str, records: &[T]) -> Result<(), String> {
      if records.is_empty() {
        return Ok(());
      }
      let mut frame = Vec::new();
      for rec in records {
        append_framed_record(&mut frame, rec)?;
      }
      let path = self.log_path(store)?;
      let mut file = OpenOptions::new().create(true).append(true).open(&path).map_err(|e| format!("failed to open kv log for {store:?}: {e}"))?;
      file.write_all(&frame).map_err(|e| format!("failed to write kv log for {store:?}: {e}"))?;
      file.sync_data().map_err(|e| format!("failed to sync kv log for {store:?}: {e}"))
    }

    fn maybe_compact(&self, store: &str, log: &mut StoreLog, added_ops: usize) -> Result<(), String> {
      if added_ops == 0 {
        return Ok(());
      }
      log.ops_since_compact = log.ops_since_compact.saturating_add(added_ops);
      let threshold = self.compact_threshold.load(Ordering::Acquire);
      if threshold > 0 && log.ops_since_compact >= threshold {
        self.compact_locked(store, log)?;
      }
      Ok(())
    }

    fn compact_locked(&self, store: &str, log: &mut StoreLog) -> Result<(), String> {
      let now_ms = now_unix_ms();
      let (entries, next_version) = self.store.snapshot_live_entries(store);
      let tmp = self.tmp_path(store)?;
      let target = self.log_path(store)?;
      let write_res: Result<HashMap<String, u64>, String> = (|| {
        let mut file = OpenOptions::new().create(true).write(true).truncate(true).open(&tmp).map_err(|e| format!("failed to create kv compaction file for {store:?}: {e}"))?;
        let mut max_written_version = 0u64;
        let mut live_keys: HashMap<String, u64> = HashMap::new();
        for (key, value, version) in entries {
          let expires_at_unix_ms = log.wall_expiries.get(&key).copied();
          if expires_at_unix_ms.is_some_and(|exp| exp <= now_ms) {
            continue;
          }
          if let Some(exp) = expires_at_unix_ms {
            live_keys.insert(key.clone(), exp);
          }
          max_written_version = max_written_version.max(version);
          write_record(&mut file, &BorrowedFileKvRecord::Set { key: &key, value: &value, expires_at_unix_ms, version })?;
        }
        if next_version > max_written_version {
          write_record(&mut file, &BorrowedFileKvRecord::VersionFloor { version: next_version })?;
        }
        file.sync_all().map_err(|e| format!("failed to sync kv compaction file for {store:?}: {e}"))?;
        drop(file);
        std::fs::rename(&tmp, &target).map_err(|e| format!("failed to replace kv log for {store:?}: {e}"))?;
        Ok(live_keys)
      })();
      match write_res {
        Ok(live_keys) => {
          log.wall_expiries = live_keys;
          log.ops_since_compact = 0;
          Ok(())
        }
        Err(err) => {
          let _ = std::fs::remove_file(&tmp);
          Err(err)
        }
      }
    }

    fn replay_store(&self, store: &str, path: &Path) -> Result<(), String> {
      let file = File::open(path).map_err(|e| format!("failed to open kv log {}: {e}", path.display()))?;
      let file_len = file.metadata().map_err(|e| format!("failed to stat kv log {}: {e}", path.display()))?.len();
      let mut reader = BufReader::new(file);
      let log_arc = self.store_log(store);
      let mut log = lock(&log_arc);
      let now_ms = now_unix_ms();
      let now_instant = self.store.inner.now();
      let mut valid_offset = 0u64;
      let mut needs_truncate = false;
      let mut len_buf = [0u8; 4];
      loop {
        let mut header_read = 0usize;
        while header_read < len_buf.len() {
          match reader.read(&mut len_buf[header_read..]) {
            Ok(0) => break,
            Ok(n) => header_read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to read kv log header {}: {e}", path.display())),
          }
        }
        if header_read == 0 {
          break;
        }
        if header_read < len_buf.len() {
          needs_truncate = true;
          break;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_KVLOG_RECORD_BYTES {
          return Err(format!("corrupt kv log record length ({len} bytes, max {MAX_KVLOG_RECORD_BYTES} bytes) in {}", path.display()));
        }
        let payload_start = valid_offset.saturating_add(4);
        let remaining = file_len.saturating_sub(payload_start);
        if (len as u64) > remaining {
          needs_truncate = true;
          break;
        }
        let mut rec_buf = vec![0u8; len];
        match reader.read_exact(&mut rec_buf) {
          Ok(()) => {}
          Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            needs_truncate = true;
            break;
          }
          Err(e) => return Err(format!("failed to read kv log record {}: {e}", path.display())),
        }
        let record: FileKvRecord = crate::decode_postcard(&rec_buf).map_err(|e| format!("failed to decode kv log record {}: {e}", path.display()))?;
        match record {
          FileKvRecord::Set { key, value, expires_at_unix_ms, version } => match expires_at_unix_ms {
            Some(exp_ms) if exp_ms <= now_ms => {
              self.store.restore_delete(store, &key, version);
              log.wall_expiries.remove(&key);
            }
            Some(exp_ms) => {
              let remaining = Duration::from_millis(exp_ms.saturating_sub(now_ms));
              let expires_at = now_instant.checked_add(remaining).ok_or_else(|| format!("kv log record expiry overflow for key {key:?} in {}", path.display()))?;
              self.store.restore_entry(store, key.clone(), value, Some(expires_at), version)?;
              log.wall_expiries.insert(key, exp_ms);
            }
            None => {
              self.store.restore_entry(store, key.clone(), value, None, version)?;
              log.wall_expiries.remove(&key);
            }
          },
          FileKvRecord::Delete { key, version } => {
            self.store.restore_delete(store, &key, version);
            log.wall_expiries.remove(&key);
          }
          FileKvRecord::VersionFloor { version } => {
            self.store.restore_version_floor(store, version);
          }
        }
        valid_offset = payload_start.saturating_add(len as u64);
      }
      drop(reader);
      if needs_truncate {
        let f = OpenOptions::new().write(true).open(path).map_err(|e| format!("failed to open kv log {} for torn-tail truncation: {e}", path.display()))?;
        f.set_len(valid_offset).map_err(|e| format!("failed to truncate torn tail of kv log {}: {e}", path.display()))?;
        f.sync_data().map_err(|e| format!("failed to sync truncated kv log {}: {e}", path.display()))?;
      }
      Ok(())
    }
  }

  fn run_blocking<T, F>(f: F) -> BoxFuture<'static, Result<T, String>>
  where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
  {
    match tokio::runtime::Handle::try_current() {
      Ok(rt) => Box::pin(async move { rt.spawn_blocking(f).await.map_err(|e| format!("kv persistence task failed: {e}"))? }),
      Err(_) => Box::pin(std::future::ready(f())),
    }
  }

  /// Zero-dependency durable [`KvBackend`] serving O(1) reads from an in-memory [`KvStore`]
  /// and persisting writes to confined per-store `postcard` append-only logs with compaction.
  #[derive(Clone)]
  pub struct FileKvBackend {
    inner: Arc<FileKvInner>,
  }

  impl FileKvBackend {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
      Self::open_with_store(dir, KvStore::new())
    }

    pub fn open_with_store(dir: impl AsRef<Path>, store: KvStore) -> Result<Self, String> {
      let dir = dir.as_ref();
      std::fs::create_dir_all(dir).map_err(|e| format!("failed to create kv storage directory {}: {e}", dir.display()))?;
      let canon_root = std::fs::canonicalize(dir).map_err(|e| format!("failed to canonicalize kv storage directory {}: {e}", dir.display()))?;
      let inner = Arc::new(FileKvInner { canon_root, store, logs: RwLock::new(HashMap::new()), compact_threshold: AtomicUsize::new(DEFAULT_COMPACT_THRESHOLD) });
      for entry in std::fs::read_dir(&inner.canon_root).map_err(|e| format!("failed to read kv storage directory: {e}"))? {
        let entry = entry.map_err(|e| format!("failed to read kv storage entry: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(KVLOG_EXT) {
          continue;
        }
        let Some(store_name) = path.file_stem().and_then(|s| s.to_str()) else {
          continue;
        };
        if validate_store_name(store_name).is_err() {
          continue;
        }
        let confined = inner.log_path(store_name)?;
        inner.replay_store(store_name, &confined)?;
      }
      Ok(Self { inner })
    }

    pub fn with_compact_threshold(self, threshold: usize) -> Self {
      self.inner.compact_threshold.store(threshold, Ordering::Release);
      self
    }

    pub fn store(&self) -> &KvStore {
      &self.inner.store
    }

    pub fn compact(&self, store: &str) -> Result<(), String> {
      validate_store_name(store)?;
      let log_arc = self.inner.store_log(store);
      let mut log = lock(&log_arc);
      self.inner.compact_locked(store, &mut log)
    }
  }

  fn wall_expiry_from_ttl(now_ms: u64, ttl_ms: Option<u64>) -> Result<Option<u64>, String> {
    match ttl_ms {
      Some(ms) if ms > 0 => Ok(Some(now_ms.checked_add(ms).ok_or_else(|| format!("kv ttl_ms overflow: {ms}"))?)),
      _ => Ok(None),
    }
  }

  fn set_wall_expiry(expiries: &mut HashMap<String, u64>, key: &str, expires_at_unix_ms: Option<u64>) {
    match expires_at_unix_ms {
      Some(exp) => {
        expiries.insert(key.to_owned(), exp);
      }
      None => {
        expiries.remove(key);
      }
    }
  }

  impl KvBackend for FileKvBackend {
    fn max_batch_items(&self) -> usize {
      self.inner.store.max_batch_items()
    }

    kv_store_ready! {
      self;
      get(store: String, key: String) -> Option<Vec<u8>> => validate_store_name(&store).map(|()| self.inner.store.get(&store, &key));
      exists(store: String, key: String) -> bool => validate_store_name(&store).map(|()| self.inner.store.exists(&store, &key));
      list_keys(store: String, prefix: Option<String>, max_bytes: usize) -> Vec<String> => validate_store_name(&store).and_then(|()| self.inner.store.list_keys_bounded(&store, prefix.as_deref(), max_bytes));
      list_keys_page(store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32>, max_bytes: usize) -> KvListKeysPageResponse => validate_store_name(&store).and_then(|()| self.inner.store.list_keys_page(&store, prefix.as_deref(), cursor.as_deref(), limit, max_bytes));
      get_versioned(store: String, key: String) -> Option<KvVersionedValue> => validate_store_name(&store).map(|()| self.inner.store.get_versioned(&store, &key));
      get_many(store: String, keys: Vec<String>, max_bytes: usize) -> Vec<Option<Vec<u8>>> => validate_store_name(&store).and_then(|()| self.inner.store.get_many_bounded(&store, &keys, max_bytes).map(|vals| vals.into_iter().map(|v| v.map(|a| a.to_vec())).collect()));
    }

    fn set(&self, store: String, key: String, value: Vec<u8>, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<(), String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let snap = inner.store.snapshot_keys_for_rollback(&store, &[key.as_str()]);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &[key.as_str()]);
        if ttl_ms == Some(0) {
          if inner.store.delete(&store, &key) {
            log.wall_expiries.remove(&key);
            let version = inner.store.bucket_next_version(&store);
            if let Err(err) = inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Delete { key: &key, version }]) {
              inner.store.rollback_keys(&store, snap);
              restore_wall_expiries(&mut log.wall_expiries, saved_exp);
              return Err(err);
            }
            inner.maybe_compact(&store, &mut log, 1)?;
          }
          return Ok(());
        }
        let expires_at_unix_ms = wall_expiry_from_ttl(now_unix_ms(), ttl_ms)?;
        inner.store.set(store.clone(), key.clone(), value, ttl_ms)?;
        set_wall_expiry(&mut log.wall_expiries, &key, expires_at_unix_ms);
        if let Some((val, version)) = inner.store.get_versioned_shared(&store, &key) {
          if let Err(err) = inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Set { key: &key, value: &val, expires_at_unix_ms, version }]) {
            inner.store.rollback_keys(&store, snap);
            restore_wall_expiries(&mut log.wall_expiries, saved_exp);
            return Err(err);
          }
          inner.maybe_compact(&store, &mut log, 1)
        } else {
          Ok(())
        }
      })
    }

    fn delete(&self, store: String, key: String) -> BoxFuture<'static, Result<bool, String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let snap = inner.store.snapshot_keys_for_rollback(&store, &[key.as_str()]);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &[key.as_str()]);
        let deleted = inner.store.delete(&store, &key);
        if deleted {
          log.wall_expiries.remove(&key);
          let version = inner.store.bucket_next_version(&store);
          if let Err(err) = inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Delete { key: &key, version }]) {
            inner.store.rollback_keys(&store, snap);
            restore_wall_expiries(&mut log.wall_expiries, saved_exp);
            return Err(err);
          }
          inner.maybe_compact(&store, &mut log, 1)?;
        }
        Ok(deleted)
      })
    }

    fn increment(&self, store: String, key: String, delta: i64, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<i64, String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let now_ms = now_unix_ms();
        let wall_exp = wall_expiry_from_ttl(now_ms, ttl_ms)?;
        let snap = inner.store.snapshot_keys_for_rollback(&store, &[key.as_str()]);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &[key.as_str()]);
        let next = inner.store.increment(store.clone(), key.clone(), delta, ttl_ms)?;
        if ttl_ms == Some(0) {
          log.wall_expiries.remove(&key);
          let version = inner.store.bucket_next_version(&store);
          if let Err(err) = inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Delete { key: &key, version }]) {
            inner.store.rollback_keys(&store, snap);
            restore_wall_expiries(&mut log.wall_expiries, saved_exp);
            return Err(err);
          }
          inner.maybe_compact(&store, &mut log, 1)?;
          return Ok(next);
        }
        let expires_at_unix_ms = match wall_exp {
          Some(exp) => {
            log.wall_expiries.insert(key.clone(), exp);
            Some(exp)
          }
          None => {
            if inner.store.entry_has_expiry(&store, &key) {
              match log.wall_expiries.get(&key).copied().filter(|&exp| exp > now_ms) {
                Some(exp) => Some(exp),
                None => {
                  log.wall_expiries.remove(&key);
                  None
                }
              }
            } else {
              log.wall_expiries.remove(&key);
              None
            }
          }
        };
        let version = inner.store.get_versioned_shared(&store, &key).map_or_else(|| inner.store.bucket_next_version(&store), |(_, v)| v);
        let val_str = next.to_string();
        if let Err(err) = inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Set { key: &key, value: val_str.as_bytes(), expires_at_unix_ms, version }]) {
          inner.store.rollback_keys(&store, snap);
          restore_wall_expiries(&mut log.wall_expiries, saved_exp);
          return Err(err);
        }
        inner.maybe_compact(&store, &mut log, 1)?;
        Ok(next)
      })
    }

    fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64>) -> BoxFuture<'static, Result<KvCasResult, String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let wall_exp = wall_expiry_from_ttl(now_unix_ms(), ttl_ms)?;
        let snap = inner.store.snapshot_keys_for_rollback(&store, &[key.as_str()]);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &[key.as_str()]);
        let res = inner.store.compare_and_swap(store.clone(), key.clone(), expected_version, value, ttl_ms)?;
        if let KvCasResult::Swapped { version } = res {
          let persist_res = if ttl_ms == Some(0) {
            log.wall_expiries.remove(&key);
            inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Delete { key: &key, version }])
          } else {
            let expires_at_unix_ms = wall_exp;
            set_wall_expiry(&mut log.wall_expiries, &key, expires_at_unix_ms);
            if let Some((val, _)) = inner.store.get_versioned_shared(&store, &key) {
              inner.append_records_to_disk(&store, &[BorrowedFileKvRecord::Set { key: &key, value: &val, expires_at_unix_ms, version }])
            } else {
              Ok(())
            }
          };
          if let Err(err) = persist_res {
            inner.store.rollback_keys(&store, snap);
            restore_wall_expiries(&mut log.wall_expiries, saved_exp);
            return Err(err);
          }
          inner.maybe_compact(&store, &mut log, 1)?;
        }
        Ok(res)
      })
    }

    fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> BoxFuture<'static, Result<(), String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let now_ms = now_unix_ms();
        let meta: Vec<(String, Option<u64>, Option<u64>)> = entries.iter().map(|e| Ok((e.key.clone(), e.ttl_ms, wall_expiry_from_ttl(now_ms, e.ttl_ms)?))).collect::<Result<_, String>>()?;
        let unique_keys: Vec<&str> = {
          let mut seen = std::collections::HashSet::with_capacity(meta.len());
          meta.iter().filter_map(|(k, _, _)| seen.insert(k.as_str()).then_some(k.as_str())).collect()
        };
        let snap = inner.store.snapshot_keys_for_rollback(&store, &unique_keys);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &unique_keys);
        inner.store.set_many(store.clone(), entries, max_value_bytes)?;
        let fallback_ver = inner.store.bucket_next_version(&store);
        enum PendingSetManyRecord {
          Set { key: String, value: Arc<[u8]>, expires_at_unix_ms: Option<u64>, version: u64 },
          Delete { key: String, version: u64 },
        }
        let mut pending = Vec::with_capacity(meta.len());
        for (key, ttl_ms, expires_at_unix_ms) in meta {
          if ttl_ms == Some(0) {
            log.wall_expiries.remove(&key);
            pending.push(PendingSetManyRecord::Delete { key, version: fallback_ver });
          } else if let Some((val, version)) = inner.store.get_versioned_shared(&store, &key) {
            set_wall_expiry(&mut log.wall_expiries, &key, expires_at_unix_ms);
            pending.push(PendingSetManyRecord::Set { key, value: val, expires_at_unix_ms, version });
          }
        }
        let records: Vec<BorrowedFileKvRecord<'_>> = pending
          .iter()
          .map(|r| match r {
            PendingSetManyRecord::Set { key, value, expires_at_unix_ms, version } => {
              BorrowedFileKvRecord::Set { key: key.as_str(), value: value.as_ref(), expires_at_unix_ms: *expires_at_unix_ms, version: *version }
            }
            PendingSetManyRecord::Delete { key, version } => BorrowedFileKvRecord::Delete { key: key.as_str(), version: *version },
          })
          .collect();
        if let Err(err) = inner.append_records_to_disk(&store, &records) {
          inner.store.rollback_keys(&store, snap);
          restore_wall_expiries(&mut log.wall_expiries, saved_exp);
          return Err(err);
        }
        inner.maybe_compact(&store, &mut log, records.len())
      })
    }

    fn delete_many(&self, store: String, keys: Vec<String>) -> BoxFuture<'static, Result<u32, String>> {
      let inner = Arc::clone(&self.inner);
      run_blocking(move || {
        validate_store_name(&store)?;
        let log_arc = inner.store_log(&store);
        let mut log = lock(&log_arc);
        let unique_keys: Vec<&str> = {
          let mut seen = std::collections::HashSet::with_capacity(keys.len());
          keys.iter().filter_map(|k| seen.insert(k.as_str()).then_some(k.as_str())).collect()
        };
        let snap = inner.store.snapshot_keys_for_rollback(&store, &unique_keys);
        let saved_exp = snapshot_wall_expiries(&log.wall_expiries, &unique_keys);
        let deleted = inner.store.delete_many(&store, &keys)?;
        if deleted > 0 {
          let version = inner.store.bucket_next_version(&store);
          for key in &keys {
            log.wall_expiries.remove(key);
          }
          let records: Vec<BorrowedFileKvRecord<'_>> = keys.iter().map(|key| BorrowedFileKvRecord::Delete { key: key.as_str(), version }).collect();
          if let Err(err) = inner.append_records_to_disk(&store, &records) {
            inner.store.rollback_keys(&store, snap);
            restore_wall_expiries(&mut log.wall_expiries, saved_exp);
            return Err(err);
          }
          inner.maybe_compact(&store, &mut log, records.len())?;
        }
        Ok(deleted)
      })
    }
  }

  fn check_encoded_payload_cap(op: &str, encoded: Vec<u8>, max_bytes: usize) -> Result<Vec<u8>, String> {
    if encoded.len() > max_bytes {
      return Err(format!("kv {op} payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", encoded.len()));
    }
    Ok(encoded)
  }

  macro_rules! kv_rpc_dispatch {
    ($caller:expr, $method:expr, $payload:expr, $max_bytes:expr; $( $name:literal ($req:ident : $req_ty:ty) => $body:expr ),+ $(,)?) => {
      rpc_dispatch! {
        "kv", $method, $payload, $max_bytes;
        $( $name ($req : $req_ty) => { $caller.check_kv_store(&$req.store)?; $body } ),+
      }
    };
  }

  pub fn kv_rpc_service_with_backend(backend: Arc<dyn KvBackend>) -> WasmRpcService {
    WasmRpcService::new_with_context(SERVICE_KV, move |caller, method, payload| {
      let (backend, caller, method) = (Arc::clone(&backend), caller.clone(), method.to_owned());
      Box::pin(async move {
        let max_bytes = caller.max_payload_bytes();
        let max_batch = backend.max_batch_items();
        kv_rpc_dispatch! {
          caller, method.as_str(), payload, max_bytes;
          "get" (req: KvGetRequest) => encode_rpc_bounded(&BorrowedKvGetResponse { value: backend.get(req.store, req.key).await?.as_deref() }, max_bytes),
          "exists" (req: KvExistsRequest) => encode_rpc_bounded(&KvExistsResponse { exists: backend.exists(req.store, req.key).await? }, max_bytes),
          "set" (req: KvSetRequest) => {
            check_kv_val_len(req.value.len(), max_bytes)?;
            backend.set(req.store, req.key, req.value, None).await?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "set_with_ttl" (req: KvSetWithTtlRequest) => {
            check_kv_val_len(req.value.len(), max_bytes)?;
            validate_ttl_ms(Some(req.ttl_ms))?;
            backend.set(req.store, req.key, req.value, Some(req.ttl_ms)).await?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "delete" (req: KvDeleteRequest) => encode_rpc_bounded(&KvDeleteResponse { deleted: backend.delete(req.store, req.key).await? }, max_bytes),
          "list_keys" (req: KvListKeysRequest) => {
            let keys = backend.list_keys(req.store, None, max_bytes).await?;
            check_encoded_payload_cap("list_keys", encode_rpc_bounded(&KvListKeysResponse { keys }, max_bytes)?, max_bytes)
          },
          "list_keys_prefix" (req: KvListKeysPrefixRequest) => {
            let keys = backend.list_keys(req.store, Some(req.prefix), max_bytes).await?;
            check_encoded_payload_cap("list_keys_prefix", encode_rpc_bounded(&KvListKeysResponse { keys }, max_bytes)?, max_bytes)
          },
          "list_keys_page" (req: KvListKeysPageRequest) => {
            let page = backend.list_keys_page(req.store, req.prefix, req.cursor, req.limit, max_bytes).await?;
            check_encoded_payload_cap("list_keys_page", encode_rpc_bounded(&page, max_bytes)?, max_bytes)
          },
          "increment" (req: KvIncrementRequest) => {
            validate_ttl_ms(req.ttl_ms)?;
            encode_rpc_bounded(&KvIncrementResponse { value: backend.increment(req.store, req.key, req.delta, req.ttl_ms).await? }, max_bytes)
          },
          "get_versioned" (req: KvGetVersionedRequest) => {
            let entry = backend.get_versioned(req.store, req.key).await?;
            let borrowed = entry.as_ref().map(|e| BorrowedKvVersionedValue { value: e.value.as_slice(), version: e.version });
            encode_rpc_bounded(&BorrowedKvGetVersionedResponse { entry: borrowed }, max_bytes)
          },
          "compare_and_swap" (req: KvCompareAndSwapRequest) => {
            check_kv_val_len(req.value.len(), max_bytes)?;
            validate_ttl_ms(req.ttl_ms)?;
            encode_rpc_bounded(&KvCompareAndSwapResponse { result: backend.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms).await? }, max_bytes)
          },
          "get_many" (req: KvGetManyRequest) => {
            check_batch_len_limit("get_many", req.keys.len(), max_batch)?;
            let vals = backend.get_many(req.store, req.keys, max_bytes).await?;
            let borrowed: Vec<Option<&[u8]>> = vals.iter().map(|v| v.as_deref()).collect();
            check_encoded_payload_cap("get_many", encode_rpc_bounded(&BorrowedKvGetManyResponse { values: borrowed }, max_bytes)?, max_bytes)
          },
          "set_many" (req: KvSetManyRequest) => {
            check_batch_len_limit("set_many", req.entries.len(), max_batch)?;
            for entry in &req.entries {
              check_kv_val_len(entry.value.len(), max_bytes)?;
              validate_ttl_ms(entry.ttl_ms)?;
            }
            backend.set_many(req.store, req.entries, Some(max_bytes)).await?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "delete_many" (req: KvDeleteManyRequest) => {
            check_batch_len_limit("delete_many", req.keys.len(), max_batch)?;
            encode_rpc_bounded(&KvDeleteManyResponse { deleted: backend.delete_many(req.store, req.keys).await? }, max_bytes)
          },
        }
      })
    })
  }

  pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    WasmRpcService::new_sync_borrowed_with_context(SERVICE_KV, move |caller, method, payload| {
      let max_bytes = caller.max_payload_bytes();
      kv_rpc_dispatch! {
        caller, method, payload, max_bytes;
        "get" (req: KvGetRequest) => encode_rpc_bounded(&BorrowedKvGetResponse { value: store.get_shared(&req.store, &req.key).as_deref() }, max_bytes),
        "exists" (req: KvExistsRequest) => encode_rpc_bounded(&KvExistsResponse { exists: store.exists(&req.store, &req.key) }, max_bytes),
        "set" (req: KvSetRequest) => {
          check_kv_val_len(req.value.len(), max_bytes)?;
          store.set(req.store, req.key, req.value, None)?;
          encode_rpc_bounded(&(), max_bytes)
        },
        "set_with_ttl" (req: KvSetWithTtlRequest) => {
          check_kv_val_len(req.value.len(), max_bytes)?;
          store.set(req.store, req.key, req.value, Some(req.ttl_ms))?;
          encode_rpc_bounded(&(), max_bytes)
        },
        "delete" (req: KvDeleteRequest) => encode_rpc_bounded(&KvDeleteResponse { deleted: store.delete(&req.store, &req.key) }, max_bytes),
        "list_keys" (req: KvListKeysRequest) => encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, None, max_bytes)? }, max_bytes),
        "list_keys_prefix" (req: KvListKeysPrefixRequest) => encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, Some(req.prefix.as_str()), max_bytes)? }, max_bytes),
        "list_keys_page" (req: KvListKeysPageRequest) => encode_rpc_bounded(&store.list_keys_page(&req.store, req.prefix.as_deref(), req.cursor.as_deref(), req.limit, max_bytes)?, max_bytes),
        "increment" (req: KvIncrementRequest) => encode_rpc_bounded(&KvIncrementResponse { value: store.increment(req.store, req.key, req.delta, req.ttl_ms)? }, max_bytes),
        "get_versioned" (req: KvGetVersionedRequest) => {
          let entry = store.get_versioned_shared(&req.store, &req.key);
          let borrowed = entry.as_ref().map(|(v, version)| BorrowedKvVersionedValue { value: v.as_ref(), version: *version });
          encode_rpc_bounded(&BorrowedKvGetVersionedResponse { entry: borrowed }, max_bytes)
        },
        "compare_and_swap" (req: KvCompareAndSwapRequest) => {
          check_kv_val_len(req.value.len(), max_bytes)?;
          encode_rpc_bounded(&KvCompareAndSwapResponse { result: store.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms)? }, max_bytes)
        },
        "get_many" (req: KvGetManyRequest) => {
          let shared = store.get_many_bounded(&req.store, &req.keys, max_bytes)?;
          encode_rpc_bounded(&BorrowedKvGetManyResponse { values: shared.iter().map(|v| v.as_deref()).collect() }, max_bytes)
        },
        "set_many" (req: KvSetManyRequest) => {
          store.set_many(req.store, req.entries, Some(max_bytes))?;
          encode_rpc_bounded(&(), max_bytes)
        },
        "delete_many" (req: KvDeleteManyRequest) => encode_rpc_bounded(&KvDeleteManyResponse { deleted: store.delete_many(&req.store, &req.keys)? }, max_bytes),
      }
    })
  }
}

pub mod fs {
  use crate::bridges::encode_rpc_bounded;
  use crate::wire::fs::{
    DirEntry as FsDirEntry, EntryType as FsEntryType, MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse,
    ReadFileRangeRequest as FsReadFileRangeRequest, ReadFileRangeResponse as FsReadFileRangeResponse, ReadFileRequest as FsReadFileRequest, ReadFileResponse as FsReadFileResponse,
    RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest, StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest, WriteStreamAbortRequest as FsWriteStreamAbortRequest,
    WriteStreamAbortResponse as FsWriteStreamAbortResponse, WriteStreamChunkRequest as FsWriteStreamChunkRequest, WriteStreamChunkResponse as FsWriteStreamChunkResponse,
    WriteStreamFinishRequest as FsWriteStreamFinishRequest, WriteStreamOpenRequest as FsWriteStreamOpenRequest, WriteStreamOpenResponse as FsWriteStreamOpenResponse,
  };
  use crate::wire::services::SERVICE_FS;
  use crate::{WasmHostError, WasmRpcService, format_capability_denial_with_source};
  use cordis_core::lock::{lock, read, write};
  use cordis_fs::{ConfineError, canonicalize_under_canon_root};
  use cordis_fs::{Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, MkdirOptions, ReaddirEntry, RemoveOptions, WriteOptions, WriteSource, assert_location, resolve_path};
  use futures_util::StreamExt;
  use std::collections::HashMap;
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex, RwLock};
  use tokio::sync::{OnceCell, mpsc};
  use url::Url;

  const MAX_CACHED_SUB_SCOPES: usize = 1_024;
  pub const DEFAULT_MAX_READ_DIR_ENTRIES: usize = 10_000;
  const DEFAULT_MAX_OPEN_FS_WRITE_STREAMS: usize = 16;
  const FS_WRITE_CHANNEL_CAPACITY: usize = 4;
  const MAX_FS_WRITE_STREAM_MULTIPLIER: usize = 64;
  const DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS: u64 = 30_000;

  fn postcard_varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
      n >>= 7;
      len += 1;
    }
    len
  }

  fn max_range_data_bytes(max_bytes: usize) -> usize {
    // FsReadFileRangeResponse encodes as: varint(data.len()) + data + 1-byte eof bool.
    if max_bytes <= 2 {
      return 0;
    }
    let mut cap = max_bytes - 2;
    while postcard_varint_len(cap).saturating_add(cap).saturating_add(1) > max_bytes {
      cap = cap.saturating_sub(1);
    }
    cap
  }

  struct FsTaskAbortGuard(Option<tokio::task::AbortHandle>);

  impl FsTaskAbortGuard {
    fn disarm(&mut self) {
      self.0 = None;
    }
  }

  impl Drop for FsTaskAbortGuard {
    fn drop(&mut self) {
      if let Some(abort) = self.0.take() {
        abort.abort();
      }
    }
  }

  struct FsWriteStreamState {
    tx: Option<mpsc::Sender<FsResult<Vec<u8>>>>,
    task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    bytes_written: usize,
    max_total_bytes: usize,
  }

  struct FsWriteStreamHandle {
    state: tokio::sync::Mutex<FsWriteStreamState>,
    cancel_tx: Mutex<Option<mpsc::Sender<FsResult<Vec<u8>>>>>,
    abort_handle: tokio::task::AbortHandle,
    deadline: tokio::time::Instant,
    timeout_ms: u64,
    finished: Arc<AtomicBool>,
  }

  impl FsWriteStreamHandle {
    fn cancel(&self) {
      drop(lock(&self.cancel_tx).take());
      if let Ok(mut guard) = self.state.try_lock() {
        drop(guard.tx.take());
      }
      self.abort_handle.abort();
    }
  }

  impl Drop for FsWriteStreamHandle {
    fn drop(&mut self) {
      drop(lock(&self.cancel_tx).take());
      if !self.finished.load(Ordering::Acquire) {
        self.abort_handle.abort();
      }
    }
  }

  #[derive(Default)]
  struct FsWriteStreamRegistry {
    streams: super::OwnedBridgeTable<Arc<FsWriteStreamHandle>>,
  }

  fn url_within(boundary: &Url, target: &Url) -> bool {
    let (r, t) = (boundary.as_str(), target.as_str());
    if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
  }

  fn ensure_dir_url(url: Url) -> Result<Url, WasmHostError> {
    assert_location(&url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    if url.as_str().ends_with('/') {
      return Ok(url);
    }
    let mut norm = url.as_str().to_owned();
    norm.push('/');
    Url::parse(&norm).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))
  }

  fn canonicalize_file_root_sync(root_url: &Url) -> Result<(Url, Option<Url>), WasmHostError> {
    if root_url.scheme() != "file" {
      return Ok((root_url.clone(), None));
    }
    let Ok(path) = root_url.to_file_path() else {
      return Ok((root_url.clone(), None));
    };
    if let Ok(canon) = std::fs::canonicalize(&path)
      && let Ok(url) = Url::from_directory_path(&canon)
    {
      return Ok((url.clone(), Some(url)));
    }
    let mut cur = path.as_path();
    let mut missing = Vec::new();
    while let Some(name) = cur.file_name() {
      missing.push(name.to_os_string());
      let Some(par) = cur.parent() else {
        break;
      };
      cur = par;
      if let Ok(mut canon) = std::fs::canonicalize(cur) {
        for seg in missing.into_iter().rev() {
          canon.push(seg);
        }
        if let Ok(url) = Url::from_directory_path(&canon) {
          return Ok((url, None));
        }
        break;
      }
    }
    Ok((root_url.clone(), None))
  }

  fn verify_child_path_confined(canon_parent: &Path, child_path: &Path) -> Result<Option<PathBuf>, ConfineError> {
    let Ok(rel) = child_path.strip_prefix(canon_parent) else {
      return Err(ConfineError::Escapes);
    };
    let mut cur = canon_parent.to_path_buf();
    let mut all_exist = true;
    for comp in rel.components() {
      cur.push(comp);
      match std::fs::symlink_metadata(&cur) {
        Ok(meta) => {
          if meta.file_type().is_symlink() {
            return Err(ConfineError::Escapes);
          }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
          all_exist = false;
          break;
        }
        Err(e) => return Err(ConfineError::TargetIo(e)),
      }
    }
    if all_exist { canonicalize_under_canon_root(canon_parent, child_path, true).map(Some) } else { Ok(None) }
  }

  fn map_confine_err(sub_root: &str, err: ConfineError) -> WasmHostError {
    match err {
      ConfineError::Escapes => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?} symlink escapes workspace root")),
      other => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?}: {other:?}")),
    }
  }

  fn split_url_parent_leaf(url: &Url) -> Option<(Url, String)> {
    let trimmed = url.as_str().trim_end_matches('/');
    let slash = trimmed.rfind('/')?;
    if slash <= url.scheme().len() + 2 {
      return None;
    }
    let leaf = trimmed[slash + 1..].to_owned();
    let parent = Url::parse(&trimmed[..slash]).ok()?;
    Some((parent, leaf))
  }

  fn append_url_segments(base: &Url, segments: &[String], trailing_slash: bool) -> Result<Url, String> {
    let mut out = base.as_str().trim_end_matches('/').to_owned();
    for seg in segments {
      out.push('/');
      out.push_str(seg);
    }
    if trailing_slash && !out.ends_with('/') {
      out.push('/');
    }
    Url::parse(&out).map_err(|e| format!("failed to construct canonical target url: {e}"))
  }

  #[derive(Clone)]
  pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
    parent_boundary: Option<Arc<Url>>,
  }

  impl WasmFsScope {
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
      Self::new_with_boundary(fs, root_url, None)
    }

    fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
      let root_url = ensure_dir_url(root_url)?;
      let mut confined = fs;
      if let Some(ref boundary) = parent_boundary {
        confined = confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
      }
      confined = confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
      let canonical_root = Arc::new(OnceCell::new_with(pre_canon));
      Ok(Self { fs: confined, root_url, canonical_root, parent_boundary })
    }

    fn new_with_boundary(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
      let root_url = ensure_dir_url(root_url)?;
      let (norm_root, pre_canon) = canonicalize_file_root_sync(&root_url)?;
      Self::new_confined(fs, norm_root, pre_canon, parent_boundary)
    }

    pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
      let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
      assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
      if !resolved.as_str().starts_with(self.root_url.as_str()) {
        return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
      }
      Ok(resolved)
    }

    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
      self
        .canonical_root
        .get_or_try_init(|| async {
          let resolved = if self.root_url.scheme() == "file" {
            let path = self.root_url.to_file_path().map_err(|()| "access denied: invalid sandbox root path".to_owned())?;
            let canon = tokio::task::spawn_blocking(move || std::fs::canonicalize(&path))
              .await
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
            Url::from_directory_path(&canon).map_err(|()| "access denied: invalid canonical sandbox root".to_owned())?
          } else {
            self.fs.realpath(self.root_url.clone()).await.map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
          };
          if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
            return Err("access denied: sandbox root escapes parent workspace boundary".to_owned());
          }
          Ok(resolved)
        })
        .await
    }

    pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
      let lexical = self.resolve_sandboxed(vp)?;
      let canon_root = self.canonical_root_url().await.map_err(|_| format!("access denied: virtual path {vp:?} escapes sandbox root"))?;
      let canon_target = self.fs.realpath(lexical).await.map_err(|e| format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code))?;
      if !url_within(canon_root, &canon_target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_target)) {
        return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
      }
      Ok(canon_target)
    }

    async fn resolve_parent_canonical_checked(&self, vp: &str, action: &str) -> Result<Url, (Option<FsErrorCode>, String)> {
      let lexical = self.resolve_sandboxed(vp).map_err(|e| (None, e))?;
      let root_trimmed = self.root_url.as_str().trim_end_matches('/');
      if lexical.as_str().trim_end_matches('/') == root_trimmed {
        return Err((None, format!("access denied: cannot {action} sandbox root")));
      }
      let Some((parent, leaf)) = split_url_parent_leaf(&lexical) else {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      };
      if leaf.is_empty() || !url_within(&self.root_url, &parent) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      let canon_root = self.canonical_root_url().await.map_err(|_| (None, format!("access denied: virtual path {vp:?} escapes sandbox root")))?;
      let canon_parent = self.fs.realpath(parent).await.map_err(|e| (Some(e.code), format!("access denied: failed to resolve parent of virtual path {vp:?}: {}", e.code)))?;
      if !url_within(canon_root, &canon_parent) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_parent)) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      let target = append_url_segments(&canon_parent, &[leaf], false).map_err(|e| (None, e))?;
      if !url_within(canon_root, &target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &target)) {
        return Err((None, format!("access denied: virtual path {vp:?} escapes sandbox root")));
      }
      if target.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
        return Err((None, format!("access denied: cannot {action} sandbox root")));
      }
      Ok(target)
    }

    pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
      let lexical = self.resolve_sandboxed(vp)?;
      if self.root_url.scheme() != "file" {
        if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
          return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
        }
        return Ok(lexical);
      }
      let target = match self.canonical_root_url().await {
        Ok(canon_root) => {
          let rel = lexical.as_str().strip_prefix(self.root_url.as_str()).unwrap_or("");
          let rewritten = if rel.is_empty() { canon_root.clone() } else { canon_root.join(rel).map_err(|e| format!("failed to construct canonical target url: {e}"))? };
          if !url_within(canon_root, &rewritten) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &rewritten)) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          rewritten
        }
        Err(_) => {
          let Some(ref boundary) = self.parent_boundary else {
            return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
          };
          if !url_within(boundary, &lexical) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          let (Ok(boundary_path), Ok(root_path)) = (boundary.to_file_path(), self.root_url.to_file_path()) else {
            return Err(format!("access denied: invalid sandbox root path for {vp:?}"));
          };
          let vp_owned = vp.to_owned();
          tokio::task::spawn_blocking(move || {
            let canon_boundary = std::fs::canonicalize(&boundary_path).map_err(|_| format!("access denied: uncanonicalized ancestor root for {vp_owned:?}"))?;
            if canon_boundary != boundary_path {
              return Err(format!("access denied: uncanonicalized ancestor root for {vp_owned:?}"));
            }
            verify_child_path_confined(&canon_boundary, &root_path).map_err(|_| format!("access denied: virtual path {vp_owned:?} escapes sandbox root"))?;
            Ok::<(), String>(())
          })
          .await
          .map_err(|_| format!("access denied: failed to verify sandbox root for {vp:?}"))??;
          lexical
        }
      };
      if self.fs.lstat(target.clone()).await.is_ok_and(|st| st.entry_type == cordis_fs::EntryType::Symlink) && self.fs.stat(target.clone()).await.is_err() {
        return Err(format!("access denied: dangling symlink leaf for {vp:?}"));
      }
      Ok(target)
    }

    fn validate_sub_root(&self, sub_root: &str) -> Result<(String, Url), WasmHostError> {
      let valid = crate::loader::validate_fs_root(sub_root)?;
      let deny = WasmHostError::CapabilityDenied;
      let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      if !resolved.as_str().starts_with(self.root_url.as_str()) {
        return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
      }
      Ok((valid, resolved))
    }

    pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
      let (valid, resolved) = self.validate_sub_root(sub_root)?;
      let deny = WasmHostError::CapabilityDenied;
      if self.root_url.scheme() != "file" {
        return Self::new_confined(self.fs.clone(), resolved, None, self.parent_boundary.clone());
      }
      let canon_parent_url = ensure_dir_url(self.canonical_root_url().await.map_err(deny)?.clone())?;
      let canon_parent = canon_parent_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
      let resolved_under_canon = ensure_dir_url(resolve_path(valid.as_str(), Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
      let child_path = resolved_under_canon.to_file_path().map_err(|()| deny(format!("invalid target file path for fs_root {sub_root:?}")))?;
      let canon_child = tokio::task::spawn_blocking(move || verify_child_path_confined(&canon_parent, &child_path))
        .await
        .map_err(|e| deny(format!("failed to resolve fs_root {sub_root:?}: {e}")))?
        .map_err(|e| map_confine_err(sub_root, e))?;
      let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
      if let Some(canon_child_path) = canon_child {
        let canon_child_url = Url::from_directory_path(&canon_child_path).map_err(|()| deny("failed to encode canonical fs_root".into()))?;
        Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
      } else {
        Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary)
      }
    }

    pub fn is_canonicalized(&self) -> bool {
      self.root_url.scheme() != "file" || self.canonical_root.initialized()
    }

    pub fn fs(&self) -> &Fs {
      &self.fs
    }
  }

  fn map_entry(e: ReaddirEntry) -> FsDirEntry {
    let entry_type = match e.entry_type() {
      cordis_fs::EntryType::File => FsEntryType::File,
      cordis_fs::EntryType::Directory => FsEntryType::Directory,
      cordis_fs::EntryType::Symlink => FsEntryType::Symlink,
      cordis_fs::EntryType::Other => FsEntryType::Other,
    };
    FsDirEntry { name: e.name(), entry_type }
  }

  pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
    fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
  }

  pub fn fs_rpc_service_with_max_dir_entries(base_scope: WasmFsScope, max_dir_entries: usize) -> WasmRpcService {
    let base_scope = Arc::new(base_scope);
    let scope_cache: Arc<RwLock<HashMap<String, Arc<WasmFsScope>>>> = Arc::new(RwLock::new(HashMap::new()));
    let write_streams: Arc<Mutex<FsWriteStreamRegistry>> = Arc::new(Mutex::new(FsWriteStreamRegistry::default()));
    let next_stream_id = Arc::new(AtomicU64::new(1));
    WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
      let is_host = caller.is_host();
      let denial = (caller.fs_root().is_none() && !is_host).then(|| format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source()));
      let max_bytes = caller.max_payload_bytes();
      let caller = caller.clone();
      let method = method.to_owned();
      let base_scope = Arc::clone(&base_scope);
      let scope_cache = Arc::clone(&scope_cache);
      let write_streams = Arc::clone(&write_streams);
      let next_stream_id = Arc::clone(&next_stream_id);
      Box::pin(async move {
        let scope: Arc<WasmFsScope> = match caller.fs_root() {
          Some(sub) => {
            if let Some(cached) = read(&scope_cache).get(sub).cloned() {
              cached
            } else {
              let valid = crate::loader::validate_fs_root(sub).map_err(|e| e.to_string())?;
              if let Some(cached) = read(&scope_cache).get(&valid).cloned() {
                cached
              } else {
                let resolved = Arc::new(base_scope.sub_scope_async(&valid).await.map_err(|e| e.to_string())?);
                if resolved.is_canonicalized() {
                  let mut guard = write(&scope_cache);
                  if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
                } else {
                  resolved
                }
              }
            }
          }
          None if is_host => base_scope,
          None => return Err(denial.unwrap_or_else(|| "access denied: missing fs_root capability".to_owned())),
        };
        rpc_dispatch! {
          "fs", method.as_str(), payload, max_bytes;
          "read_file" (req: FsReadFileRequest) => {
            let url = scope.resolve_canonical(&req.path).await?;
            let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.stream().map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            while let Some(chunk) = stream.next().await {
              let chunk = chunk.map_err(|e| e.to_string())?;
              if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
              }
              buf.extend_from_slice(&chunk);
            }
            encode_rpc_bounded(&FsReadFileResponse { data: buf }, max_bytes)
          },
          "read_file_range" (req: FsReadFileRangeRequest) => {
            let requested = usize::try_from(req.length).map_err(|_| "requested range length exceeds platform usize".to_owned())?;
            if requested > max_bytes {
              return Err(format!("requested range length ({requested} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
            }
            let url = scope.resolve_canonical(&req.path).await?;
            if requested == 0 {
              let st = scope.fs().stat(url).await.map_err(|e| e.to_string())?;
              return encode_rpc_bounded(&FsReadFileRangeResponse { data: Vec::new(), eof: req.offset >= st.size }, max_bytes);
            }
            let max_data = max_range_data_bytes(max_bytes);
            if max_data == 0 {
              return Err(format!("maximum allowed payload size ({max_bytes} bytes) is too small for range response framing"));
            }
            let effective_len = requested.min(max_data);
            let start = i64::try_from(req.offset).map_err(|_| "range offset exceeds i64::MAX".to_owned())?;
            let probe_end = req.offset.checked_add(effective_len as u64).and_then(|v| v.checked_add(1)).and_then(|v| i64::try_from(v).ok());
            let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.slice(Some(start), probe_end).stream().map_err(|e| e.to_string())?;
            let mut buf = Vec::with_capacity(effective_len.min(64 * 1024));
            let mut saw_extra = false;
            while let Some(chunk) = stream.next().await {
              let chunk = chunk.map_err(|e| e.to_string())?;
              if buf.len().saturating_add(chunk.len()) > effective_len {
                let take = effective_len.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..take]);
                saw_extra = true;
                break;
              }
              buf.extend_from_slice(&chunk);
            }
            encode_rpc_bounded(&FsReadFileRangeResponse { data: buf, eof: !saw_extra }, max_bytes)
          },
          "write_file" (req: FsWriteFileRequest) => {
            if req.data.len() > max_bytes {
              return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len()));
            }
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().write_file(url, WriteSource::Bytes(req.data)).await.map_err(|e| e.to_string())?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "write_stream_open" (req: FsWriteStreamOpenRequest) => {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            let max_open = caller.max_open_http_streams().clamp(1, DEFAULT_MAX_OPEN_FS_WRITE_STREAMS);
            if lock(&write_streams).streams.count(caller.owner_id()) >= max_open {
              return Err(format!("open fs write stream limit exceeded (max {max_open})"));
            }
            let max_total_bytes = max_bytes.saturating_mul(MAX_FS_WRITE_STREAM_MULTIPLIER);
            let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(FS_WRITE_CHANNEL_CAPACITY);
            let finished = Arc::new(AtomicBool::new(false));
            let finished_rx = Arc::clone(&finished);
            let err_url = url.clone();
            let byte_stream: cordis_fs::ByteStream = Box::pin(futures_util::stream::unfold((rx, false), move |(mut rx, done)| {
              let finished_rx = Arc::clone(&finished_rx);
              let err_url = err_url.clone();
              async move {
                if done {
                  return None;
                }
                match rx.recv().await {
                  Some(item) => Some((item, (rx, false))),
                  None if finished_rx.load(Ordering::Acquire) => None,
                  None => Some((Err(FsError::new(FsErrorCode::Unknown, Some(err_url), "fs write stream aborted before finish")), (rx, true))),
                }
              }
            }));
            let fs_clone = scope.fs().clone();
            let write_url = url.clone();
            let task = tokio::spawn(async move {
              let file = fs_clone.file(write_url).map_err(|e| e.to_string())?;
              file.write_with(WriteSource::Stream(byte_stream), WriteOptions { atomic: true, ..Default::default() }).await.map(|_| ()).map_err(|e| e.to_string())
            });
            let abort_handle = task.abort_handle();
            let timeout_ms = DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
            let handle = Arc::new(FsWriteStreamHandle {
              state: tokio::sync::Mutex::new(FsWriteStreamState { tx: Some(tx.clone()), task: Some(task), bytes_written: 0, max_total_bytes }),
              cancel_tx: Mutex::new(Some(tx)),
              abort_handle,
              deadline,
              timeout_ms,
              finished,
            });
            let stream_id = {
              let mut g = lock(&write_streams);
              if g.streams.count(caller.owner_id()) >= max_open {
                handle.cancel();
                return Err(format!("open fs write stream limit exceeded (max {max_open})"));
              }
              let id = next_stream_id.fetch_add(1, Ordering::Relaxed);
              g.streams.insert(id, caller.owner_id(), Arc::clone(&handle));
              id
            };
            if let Err(err) = super::register_bridge_cleanup(caller.ctx(), &write_streams, stream_id, "fs:write-stream", "fs write stream", |g| &mut g.streams, |g, id| g.streams.remove(id), |h| h.cancel()) {
              handle.cancel();
              return Err(err);
            }
            encode_rpc_bounded(&FsWriteStreamOpenResponse { stream_id }, max_bytes)
          },
          "write_stream_chunk" (req: FsWriteStreamChunkRequest) => {
            if req.chunk.len() > max_bytes {
              return Err(format!("write stream chunk ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.chunk.len()));
            }
            let handle = {
              let g = lock(&write_streams);
              match g.streams.get_entry(req.stream_id) {
                Some(entry) if caller.is_host() || entry.owner == caller.owner_id() => Arc::clone(&entry.value),
                _ => return Err(format!("fs write stream {} not found", req.stream_id)),
              }
            };
            let len = req.chunk.len();
            let mut state = handle.state.lock().await;
            let Some(next_total) = state.bytes_written.checked_add(len).filter(|&t| t <= state.max_total_bytes) else {
              let limit = state.max_total_bytes;
              drop(state.tx.take());
              drop(state);
              if let Some(entry) = lock(&write_streams).streams.remove(req.stream_id) {
                entry.into_value_and_detach().cancel();
              } else {
                handle.cancel();
              }
              return Err(format!("fs write stream {} exceeds maximum cumulative write size ({limit} bytes)", req.stream_id));
            };
            let Some(tx) = state.tx.as_ref() else {
              return Err(format!("fs write stream {} is already closed", req.stream_id));
            };
            if len > 0 {
              match tokio::time::timeout_at(handle.deadline, tx.send(Ok(req.chunk))).await {
                Ok(Ok(())) => state.bytes_written = next_total,
                Ok(Err(_)) => {
                  drop(state.tx.take());
                  drop(state);
                  if let Some(entry) = lock(&write_streams).streams.remove(req.stream_id) {
                    entry.into_value_and_detach().cancel();
                  } else {
                    handle.cancel();
                  }
                  return Err(format!("fs write stream {} writer closed unexpectedly", req.stream_id));
                }
                Err(_) => {
                  drop(state.tx.take());
                  drop(state);
                  if let Some(entry) = lock(&write_streams).streams.remove(req.stream_id) {
                    entry.into_value_and_detach().cancel();
                  } else {
                    handle.cancel();
                  }
                  return Err(format!("fs write stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
                }
              }
            }
            let written = u32::try_from(len).map_err(|_| format!("write stream chunk ({len} bytes) exceeds u32::MAX"))?;
            encode_rpc_bounded(&FsWriteStreamChunkResponse { written }, max_bytes)
          },
          "write_stream_finish" (req: FsWriteStreamFinishRequest) => {
            let handle = {
              let mut g = lock(&write_streams);
              match g.streams.get_entry(req.stream_id) {
                Some(entry) if caller.is_host() || entry.owner == caller.owner_id() => g.streams.remove(req.stream_id).map(super::OwnedBridgeEntry::into_value_and_detach),
                _ => None,
              }
            }
            .ok_or_else(|| format!("fs write stream {} not found", req.stream_id))?;
            let mut state = handle.state.lock().await;
            handle.finished.store(true, Ordering::Release);
            drop(lock(&handle.cancel_tx).take());
            drop(state.tx.take());
            let task = state.task.take().ok_or_else(|| format!("fs write stream {} already finished", req.stream_id))?;
            drop(state);
            let mut abort_guard = FsTaskAbortGuard(Some(task.abort_handle()));
            let res = tokio::time::timeout_at(handle.deadline, task)
              .await
              .map_err(|_| format!("fs write stream {} finish timed out after {}ms", req.stream_id, handle.timeout_ms))?
              .map_err(|e| format!("fs write stream task failed: {e}"))?;
            abort_guard.disarm();
            res?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "write_stream_abort" (req: FsWriteStreamAbortRequest) => {
            let handle = {
              let mut g = lock(&write_streams);
              match g.streams.get_entry(req.stream_id) {
                Some(entry) if caller.is_host() || entry.owner == caller.owner_id() => g.streams.remove(req.stream_id).map(super::OwnedBridgeEntry::into_value_and_detach),
                _ => None,
              }
            };
            let aborted = if let Some(handle) = handle {
              let mut state = handle.state.lock().await;
              drop(lock(&handle.cancel_tx).take());
              drop(state.tx.take());
              let task = state.task.take();
              drop(state);
              if let Some(task) = task {
                let mut abort_guard = FsTaskAbortGuard(Some(task.abort_handle()));
                if tokio::time::timeout_at(handle.deadline, task).await.is_ok() {
                  abort_guard.disarm();
                }
              }
              true
            } else {
              false
            };
            encode_rpc_bounded(&FsWriteStreamAbortResponse { aborted }, max_bytes)
          },
          "stat" (req: FsStatRequest) => {
            let url = scope.resolve_canonical(&req.path).await?;
            let st = scope.fs().stat(url).await.map_err(|e| e.to_string())?;
            encode_rpc_bounded(&st, max_bytes)
          },
          "read_dir" (req: FsReadDirRequest) => {
            let url = scope.resolve_canonical(&req.path).await?;
            let raw_entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
            if raw_entries.len() > max_dir_entries {
              return Err(format!("directory listing ({} entries) exceeds maximum allowed ({max_dir_entries} entries)", raw_entries.len()));
            }
            let mut entries = Vec::with_capacity(raw_entries.len());
            let mut used_bytes = 0usize;
            for entry in raw_entries {
              let mapped = map_entry(entry);
              let entry_bytes = mapped.name.len().saturating_add(4);
              used_bytes = used_bytes.checked_add(entry_bytes).ok_or_else(|| format!("directory listing payload exceeds maximum allowed ({max_bytes} bytes)"))?;
              if used_bytes > max_bytes {
                return Err(format!("directory listing payload ({used_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
              }
              entries.push(mapped);
            }
            encode_rpc_bounded(&FsReadDirResponse { entries }, max_bytes)
          },
          "mkdir" (req: FsMkdirRequest) => {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir_with(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())?;
            encode_rpc_bounded(&(), max_bytes)
          },
          "remove" (req: FsRemoveRequest) => {
            let url = match scope.resolve_parent_canonical_checked(&req.path, "remove").await {
              Ok(u) => u,
              Err((Some(FsErrorCode::NotFound | FsErrorCode::NotADirectory), _)) if req.force => return encode_rpc_bounded(&(), max_bytes),
              Err((_, e)) => return Err(e),
            };
            match scope.fs().remove_with(url, RemoveOptions { recursive: req.recursive, force: req.force }).await {
              Ok(()) => {}
              Err(e) if req.force && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {}
              Err(e) => return Err(e.to_string()),
            }
            encode_rpc_bounded(&(), max_bytes)
          },
          "rename" (req: FsRenameRequest) => {
            let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
            let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
            scope.fs().rename(from, to).await.map_err(|e| e.to_string())?;
            encode_rpc_bounded(&(), max_bytes)
          },
        }
      })
    })
  }
}

#[cfg(feature = "bridge-timer")]
pub mod timer {
  use super::encode_rpc_bounded;
  use crate::wire::services::SERVICE_TIMER;
  use crate::wire::services::timer::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse,
    ResumeNamedTimerResponse, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
  };
  use crate::{WasmEvent, WasmEventEnvelope, WasmRpcCallerContext, WasmRpcService};
  use cordis_core::Context;
  use cordis_core::lock::lock;
  use cordis_timer::{CronSchedule, TimerHandle, TimerService};
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant};

  const ANON_CRON_PREFIX: &str = "__anon_cron_";
  const MAX_TIMER_DELAY_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

  fn is_reserved_name_for_caller(caller: &WasmRpcCallerContext, name: &str) -> bool {
    !caller.is_host() && name.starts_with(ANON_CRON_PREFIX)
  }

  fn is_owned_by_caller(caller: &WasmRpcCallerContext, owner: Option<u64>) -> bool {
    caller.is_host() || owner == caller.owner_id()
  }

  fn check_timer_quota(state: &TimerBridgeState, caller: &WasmRpcCallerContext) -> Result<(), String> {
    if state.handles.count(caller.owner_id()) >= caller.max_active_timers() {
      return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
    }
    Ok(())
  }

  fn try_commit_timeout_phase(timeout_phase: Option<&Arc<AtomicU8>>) -> bool {
    timeout_phase.is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok())
  }

  fn now_utc_ms() -> i64 {
    cordis_core::now_epoch_ms() as i64
  }

  struct TimerEvent {
    root: Context,
    ev: String,
    data: Arc<[u8]>,
  }

  fn schedule_oneshot_timeout(
    svc: &TimerService, owner_ctx: &Context, delay: Duration, state: &Arc<Mutex<TimerBridgeState>>, id: u64, event: TimerEvent, paused: Option<Arc<AtomicBool>>,
  ) -> (TimerHandle, Option<Arc<AtomicU8>>) {
    let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
    let cleanup = TimeoutCleanupGuard { state: Arc::clone(state), id, phase: Arc::clone(&phase) };
    let h = svc.after_in(owner_ctx, delay, async move {
      drop(cleanup);
      if paused.as_ref().is_none_or(|p| !p.load(Ordering::Acquire)) {
        emit_wasm_event(&event.root, &event.ev, &event.data);
      }
    });
    (h, Some(phase))
  }

  async fn run_repeating_timer_tick(root: Context, ev: Arc<str>, data: Arc<[u8]>, paused: Arc<AtomicBool>, metrics: Arc<Mutex<NamedMetrics>>, next_run: impl Fn(i64) -> Option<i64>) {
    let now = now_utc_ms();
    if paused.load(Ordering::Acquire) {
      let mut m = lock(&metrics);
      m.skipped_count = m.skipped_count.saturating_add(1);
      m.next_run_utc_ms = next_run(now);
      return;
    }
    lock(&metrics).running = true;
    emit_wasm_event(&root, &ev, &data);
    let mut m = lock(&metrics);
    m.running = false;
    m.run_count = m.run_count.saturating_add(1);
    m.last_run_utc_ms = Some(now);
    m.next_run_utc_ms = next_run(now_utc_ms());
  }

  fn validate_delay_ms(delay_ms: u64, min_ms: u64) -> Result<Duration, String> {
    if delay_ms < min_ms {
      return Err(format!("timer delay {delay_ms}ms is below minimum allowed {min_ms}ms"));
    }
    let delay = Duration::from_millis(delay_ms);
    if delay_ms > MAX_TIMER_DELAY_MS || Instant::now().checked_add(delay).is_none() {
      return Err(format!("timer delay {delay_ms}ms exceeds maximum allowed {MAX_TIMER_DELAY_MS}ms"));
    }
    Ok(delay)
  }

  #[derive(Default)]
  struct NamedMetrics {
    next_run_utc_ms: Option<i64>,
    last_run_utc_ms: Option<i64>,
    run_count: u64,
    skipped_count: u64,
    running: bool,
  }

  struct NamedEntry {
    timer_id: u64,
    owner: Option<u64>,
    kind: NamedTimerKind,
    paused: Arc<AtomicBool>,
    metrics: Arc<Mutex<NamedMetrics>>,
  }

  impl NamedEntry {
    fn to_info(&self, name: &str) -> NamedTimerInfo {
      let m = lock(&self.metrics);
      NamedTimerInfo {
        name: name.to_owned(),
        timer_id: self.timer_id,
        kind: self.kind.clone(),
        next_run_utc_ms: m.next_run_utc_ms,
        paused: self.paused.load(Ordering::Acquire),
        last_run_utc_ms: m.last_run_utc_ms,
        run_count: m.run_count,
        skipped_count: m.skipped_count,
        running: m.running,
      }
    }
  }

  #[derive(Clone, PartialEq, Eq, Hash)]
  enum TimerDedupKey {
    Schedule { owner: Option<u64>, delay_ms: u64, repeat: bool, event_name: String },
    Cron { owner: Option<u64>, expression: String, utc_offset_secs: i32, event_name: String },
  }

  struct TimerEntry {
    name: Option<String>,
    dedup_key: Option<TimerDedupKey>,
    handle: TimerHandle,
    timeout_phase: Option<Arc<AtomicU8>>,
  }

  #[derive(Default)]
  struct TimerBridgeState {
    handles: super::OwnedBridgeTable<TimerEntry>,
    named: BTreeMap<String, NamedEntry>,
    dedup: std::collections::HashMap<TimerDedupKey, u64>,
  }

  impl TimerBridgeState {
    fn accessible_named(&self, name: &str, caller: &WasmRpcCallerContext) -> Option<&NamedEntry> {
      self.named.get(name).filter(|e| is_owned_by_caller(caller, e.owner))
    }

    fn insert_handle(&mut self, id: u64, owner: Option<u64>, name: Option<String>, dedup_key: Option<TimerDedupKey>, handle: TimerHandle, timeout_phase: Option<Arc<AtomicU8>>) {
      if let Some(ref key) = dedup_key {
        self.dedup.entry(key.clone()).or_insert(id);
      }
      self.handles.insert(id, owner, TimerEntry { name, dedup_key, handle, timeout_phase });
    }

    fn remove_handle(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<TimerEntry>> {
      let entry = self.handles.remove(id)?;
      if let Some(ref name) = entry.value.name
        && self.named.get(name).is_some_and(|n| n.timer_id == id)
      {
        self.named.remove(name);
      }
      if let Some(ref key) = entry.value.dedup_key
        && self.dedup.get(key) == Some(&id)
      {
        self.dedup.remove(key);
      }
      Some(entry)
    }
  }

  const PHASE_REGISTERING: u8 = 0;
  const PHASE_REGISTERED: u8 = 1;
  const PHASE_DROPPED_EARLY: u8 = 2;
  const PHASE_SUPPRESSED: u8 = 3;

  struct TimeoutCleanupGuard {
    state: Arc<Mutex<TimerBridgeState>>,
    id: u64,
    phase: Arc<AtomicU8>,
  }

  impl Drop for TimeoutCleanupGuard {
    fn drop(&mut self) {
      if self.phase.compare_exchange(PHASE_REGISTERING, PHASE_DROPPED_EARLY, Ordering::AcqRel, Ordering::Acquire).is_err() && self.phase.load(Ordering::Acquire) == PHASE_REGISTERED {
        let removed = lock(&self.state).remove_handle(self.id);
        if let Some(entry) = removed {
          let _ = entry.into_value_and_detach();
        }
      }
    }
  }

  fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<Mutex<TimerBridgeState>>, id: u64) -> Result<(), String> {
    super::register_bridge_cleanup(ctx, state, id, "timer:handle", "timer", |g| &mut g.handles, TimerBridgeState::remove_handle, |e| e.handle.dispose())
  }

  fn emit_wasm_event(root: &Context, ev: &str, data: &Arc<[u8]>) {
    let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.to_owned(), payload: Arc::clone(data), hops: 1 });
  }

  pub const MAX_NAMED_TIMER_NAME_BYTES: usize = 256;

  fn validate_timer_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
      return Err("timer name must not be empty".to_owned());
    }
    if name.len() > MAX_NAMED_TIMER_NAME_BYTES {
      return Err(format!("timer name ({} bytes) exceeds maximum allowed ({MAX_NAMED_TIMER_NAME_BYTES} bytes)", name.len()));
    }
    Ok(())
  }

  #[allow(clippy::too_many_arguments)]
  fn commit_timer_handle(
    mut g: std::sync::MutexGuard<'_, TimerBridgeState>, state: &Arc<Mutex<TimerBridgeState>>, caller: &WasmRpcCallerContext, id: u64, dedup_key: Option<TimerDedupKey>,
    named: Option<(String, NamedEntry)>, handle: TimerHandle, timeout_phase: Option<Arc<AtomicU8>>, old_removed: Option<super::OwnedBridgeEntry<TimerEntry>>, max_bytes: usize,
  ) -> Result<Vec<u8>, String> {
    let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
    if inserted {
      let name = named.as_ref().map(|(n, _)| n.clone());
      g.insert_handle(id, caller.owner_id(), name, dedup_key, handle, timeout_phase);
      if let Some((n, entry)) = named {
        g.named.insert(n, entry);
      }
    }
    drop(g);
    if let Some(old) = old_removed {
      old.into_value_and_detach().handle.dispose();
    }
    if inserted {
      register_timer_cleanup(caller.ctx(), state, id)?;
    }
    encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)
  }

  pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
    let svc = TimerService;
    let state: Arc<Mutex<TimerBridgeState>> = Arc::new(Mutex::new(TimerBridgeState::default()));
    let next_id = Arc::new(AtomicU64::new(1));

    WasmRpcService::new_sync_borrowed_with_context(SERVICE_TIMER, move |caller, method, payload| {
      let max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "timer", method, payload, max_bytes;
        "schedule" (req: ScheduleTimerRequest) => {
          caller.check_event_capability(&req.event_name)?;
          let dedup_key = TimerDedupKey::Schedule { owner: caller.owner_id(), delay_ms: req.delay_ms, repeat: req.repeat, event_name: req.event_name.clone() };
          if caller.is_secondary_apply() {
            return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: lock(&state).dedup.get(&dedup_key).copied().unwrap_or(0) }, max_bytes);
          }
          let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
          let g = lock(&state);
          check_timer_quota(&g, caller)?;
          let (id, root, owner_ctx, data) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), Arc::<[u8]>::from(req.payload));
          let (h, timeout_phase) = if req.repeat {
            let ev: Arc<str> = Arc::from(req.event_name);
            let h = svc.every_in(owner_ctx, delay, move || {
              let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
              async move { emit_wasm_event(&root, &ev, &data) }
            });
            (h, None)
          } else {
            schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev: req.event_name, data }, None)
          };
          commit_timer_handle(g, &state, caller, id, Some(dedup_key), None, h, timeout_phase, None, max_bytes)
        },
        "cancel" (req: CancelTimerRequest) => {
          let cancelled = super::remove_owned_entry(&state, req.timer_id, caller, |g| &g.handles, TimerBridgeState::remove_handle, |v| v.handle.dispose());
          encode_rpc_bounded(&CancelTimerResponse { cancelled }, max_bytes)
        },
        "schedule_cron" (req: ScheduleCronRequest) => {
          caller.check_event_capability(&req.event_name)?;
          let dedup_key = TimerDedupKey::Cron { owner: caller.owner_id(), expression: req.expression.clone(), utc_offset_secs: req.utc_offset_secs, event_name: req.event_name.clone() };
          if caller.is_secondary_apply() {
            return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: lock(&state).dedup.get(&dedup_key).copied().unwrap_or(0) }, max_bytes);
          }
          let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
          let g = lock(&state);
          check_timer_quota(&g, caller)?;
          let (id, root, owner_ctx, ev, data) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), Arc::<str>::from(req.event_name), Arc::<[u8]>::from(req.payload));
          let h = svc.cron_in(owner_ctx, sched, move || {
            let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
            async move { emit_wasm_event(&root, &ev, &data) }
          });
          commit_timer_handle(g, &state, caller, id, Some(dedup_key), None, h, None, None, max_bytes)
        },
        "schedule_named" (req: ScheduleNamedTimerRequest) => {
          caller.check_event_capability(&req.event_name)?;
          validate_timer_name(&req.name)?;
          if is_reserved_name_for_caller(caller, &req.name) {
            return Err(format!("access denied: timer name {:?} is reserved", req.name));
          }
          if caller.is_secondary_apply() {
            let existing = lock(&state).named.get(&req.name).filter(|e| e.owner == caller.owner_id()).map_or(0, |e| e.timer_id);
            return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing }, max_bytes);
          }
          let validated_kind = match &req.kind {
            NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, false),
            NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, true),
            NamedTimerKind::Cron { expression, utc_offset_secs } => (None, Some(CronSchedule::parse_with_offset(expression, *utc_offset_secs).map_err(|e| e.to_string())?), false),
          };
          let mut g = lock(&state);
          let existing = g.named.get(&req.name).map(|e| (e.owner, e.timer_id));
          if let Some((existing_owner, _)) = existing {
            if !is_owned_by_caller(caller, existing_owner) {
              return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
            }
            if matches!(req.policy, ConflictPolicy::Reject) {
              return Err(format!("named timer '{}' already exists", req.name));
            }
          }
          if !existing.is_some_and(|(o, _)| o == caller.owner_id()) {
            check_timer_quota(&g, caller)?;
          }
          if let Some((_, old_id)) = existing
            && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
          {
            p.store(PHASE_SUPPRESSED, Ordering::Release);
          }
          let (id, root, owner_ctx, ev, data, name) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), req.event_name, Arc::<[u8]>::from(req.payload), req.name);
          let paused = Arc::new(AtomicBool::new(false));
          let next_run = match &validated_kind {
            (Some(delay), None, _) => now_utc_ms().checked_add(delay.as_millis() as i64),
            (None, Some(sched), _) => sched.next_utc_millis_after(now_utc_ms()),
            _ => None,
          };
          let metrics = Arc::new(Mutex::new(NamedMetrics { next_run_utc_ms: next_run, ..NamedMetrics::default() }));
          let (handle, timeout_phase) = match validated_kind {
            (Some(delay), None, false) => schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev, data }, Some(Arc::clone(&paused))),
            (Some(delay), None, true) => {
              let (ev, paused_c, metrics_c, delay_ms) = (Arc::<str>::from(ev), Arc::clone(&paused), Arc::clone(&metrics), delay.as_millis() as i64);
              (svc.every_in(owner_ctx, delay, move || run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| t.checked_add(delay_ms))), None)
            }
            (None, Some(sched), _) => {
              let (ev, paused_c, metrics_c, sched_c) = (Arc::<str>::from(ev), Arc::clone(&paused), Arc::clone(&metrics), sched.clone());
              (
                svc.cron_in(owner_ctx, sched, move || {
                  let sched_c = sched_c.clone();
                  run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| sched_c.next_utc_millis_after(t))
                }),
                None,
              )
            }
            _ => unreachable!(),
          };
          let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
          let named = Some((name, NamedEntry { timer_id: id, owner: caller.owner_id(), kind: req.kind, paused, metrics }));
          commit_timer_handle(g, &state, caller, id, None, named, handle, timeout_phase, old_removed, max_bytes)
        },
        "cancel_named" | "pause_named" | "resume_named" | "get_named" (req: NamedTimerRequest) => {
          validate_timer_name(&req.name)?;
          let reserved = is_reserved_name_for_caller(caller, &req.name);
          match method {
            "cancel_named" => {
              let removed = (!reserved)
                .then(|| {
                  let mut g = lock(&state);
                  g.accessible_named(&req.name, caller).map(|e| e.timer_id).and_then(|id| g.remove_handle(id))
                })
                .flatten();
              let cancelled = removed.is_some_and(|old| {
                old.into_value_and_detach().handle.dispose();
                true
              });
              encode_rpc_bounded(&CancelTimerResponse { cancelled }, max_bytes)
            }
            "pause_named" => encode_rpc_bounded(&PauseNamedTimerResponse { paused: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| !e.paused.swap(true, Ordering::AcqRel)) }, max_bytes),
            "resume_named" => encode_rpc_bounded(&ResumeNamedTimerResponse { resumed: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| e.paused.swap(false, Ordering::AcqRel)) }, max_bytes),
            _ => encode_rpc_bounded(&GetNamedTimerResponse { info: (!reserved).then(|| lock(&state).accessible_named(&req.name, caller).map(|e| e.to_info(&req.name))).flatten() }, max_bytes),
          }
        },
        "list_named" (_req: ()) => {
          let g = lock(&state);
          let timers = g.named.iter().filter(|(_, e)| is_owned_by_caller(caller, e.owner)).map(|(name, e)| e.to_info(name)).collect();
          encode_rpc_bounded(&ListNamedTimersResponse { timers }, max_bytes)
        },
      }
    })
  }
}

#[cfg(feature = "bridge-ssr")]
pub mod ssr {
  use crate::bridges::encode_rpc_bounded;
  use crate::wire::services::SERVICE_SSR;
  #[cfg(feature = "bridge-template")]
  use crate::wire::services::ssr::RenderTemplateResponse;
  use crate::wire::services::ssr::{
    FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
  };
  use crate::{WasmPluginHandleSlot, WasmRpcService};
  use arc_swap::ArcSwap;
  use cordis_core::lock::lock;
  use cordis_ssr::escape_text;
  use std::collections::{BTreeSet, HashMap};
  use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  pub const MAX_GLOBAL_HEAD_HOOKS: usize = 512;
  pub const MAX_GLOBAL_SLOT_PROVIDERS: usize = 512;
  pub const MAX_COLLECTED_HEAD_ELEMENTS: usize = 256;
  pub const MAX_COLLECTED_HEAD_BYTES: usize = 256 * 1024;
  pub const MAX_RENDERED_SLOT_BYTES: usize = 256 * 1024;

  tokio::task_local! {
    static IN_SSR_RENDER: bool;
  }

  fn in_ssr_render() -> bool {
    IN_SSR_RENDER.try_with(|&active| active).unwrap_or(false)
  }

  fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes { s } else { &s[..s.floor_char_boundary(max_bytes)] }
  }

  fn escape_text_bounded(raw: &str, max_bytes: usize) -> String {
    let escaped = escape_text(raw);
    if escaped.len() <= max_bytes {
      return escaped.into_owned();
    }
    let mut out = String::with_capacity(max_bytes);
    let mut buf = [0u8; 4];
    for ch in raw.chars() {
      let piece = escape_text(ch.encode_utf8(&mut buf));
      if out.len().saturating_add(piece.len()) > max_bytes {
        break;
      }
      out.push_str(&piece);
    }
    out
  }

  type HeadDedupKey = (Option<u64>, i32, String);
  type SlotDedupKey = (Option<u64>, String, i32, (u8, String));

  fn slot_source_key(src: &SlotProviderSource) -> (u8, String) {
    match src {
      SlotProviderSource::Text(s) => (0, s.clone()),
      SlotProviderSource::Event(s) => (1, s.clone()),
    }
  }

  fn head_element_bytes(el: &SsrHeadElement) -> usize {
    el.byte_len()
  }

  fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
  }

  fn has_dangerous_url_scheme(s: &str) -> bool {
    let trimmed = s.trim_start();
    let prefix = trimmed.as_bytes();
    let starts_ci = |lit: &[u8]| prefix.len() >= lit.len() && prefix[..lit.len()].eq_ignore_ascii_case(lit);
    starts_ci(b"javascript:") || starts_ci(b"data:") || starts_ci(b"vbscript:")
  }

  fn is_same_origin_relative_href(href: &str) -> bool {
    let h = href.trim();
    h.starts_with('/') && !h.starts_with("//") && !h.contains("://") && !h.contains('\\') && !has_control_chars(h) && !has_dangerous_url_scheme(h)
  }

  fn is_safe_untrusted_head_element(el: &SsrHeadElement) -> bool {
    match el {
      SsrHeadElement::Style(_) | SsrHeadElement::HttpEquiv { .. } | SsrHeadElement::Charset(_) => false,
      SsrHeadElement::Meta { name, content } => {
        if has_control_chars(name) || has_control_chars(content) || has_dangerous_url_scheme(content) {
          return false;
        }
        let n = name.trim();
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')) {
          return false;
        }
        !["referrer", "content-security-policy", "csp", "refresh", "x-ua-compatible", "http-equiv"].iter().any(|blocked| n.eq_ignore_ascii_case(blocked))
      }
      SsrHeadElement::PropertyMeta { property, content } => {
        if has_control_chars(property) || has_control_chars(content) || has_dangerous_url_scheme(content) {
          return false;
        }
        let p = property.trim();
        let allowed_prefix = ["og:", "article:", "music:", "video:", "book:", "profile:"].iter().any(|pre| p.len() > pre.len() && p.as_bytes()[..pre.len()].eq_ignore_ascii_case(pre.as_bytes()));
        allowed_prefix && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
      }
      SsrHeadElement::Link { rel, href } => {
        if has_control_chars(rel) || !is_same_origin_relative_href(href) {
          return false;
        }
        let r = rel.trim();
        ["stylesheet", "icon", "canonical", "manifest", "alternate", "prev", "next", "author"].iter().any(|allowed| r.eq_ignore_ascii_case(allowed))
      }
      SsrHeadElement::Preload { href, as_type, crossorigin } => {
        let a = as_type.trim();
        crossorigin.is_none() && is_same_origin_relative_href(href) && !has_control_chars(as_type) && ["style", "image", "font", "audio", "video"].iter().any(|allowed| a.eq_ignore_ascii_case(allowed))
      }
    }
  }

  struct HeadHookEntry {
    priority: i32,
    event_name: String,
    handle_slot: Option<WasmPluginHandleSlot>,
    trusted: bool,
  }

  struct SlotProviderEntry {
    priority: i32,
    slot_name: String,
    source: SlotProviderSource,
    handle_slot: Option<WasmPluginHandleSlot>,
  }

  pub const DEFAULT_HEAD_HOOK_CONCURRENCY: usize = 16;

  struct SsrSnapshot {
    head_hooks: Vec<(Arc<str>, WasmPluginHandleSlot, bool)>,
    slots_by_name: HashMap<String, Vec<(SlotProviderSource, Option<WasmPluginHandleSlot>)>>,
    max_collected_head_elements: usize,
    max_collected_head_bytes: usize,
    max_rendered_slot_bytes: usize,
    head_hook_concurrency: usize,
  }

  impl Default for SsrSnapshot {
    fn default() -> Self {
      Self {
        head_hooks: Vec::new(),
        slots_by_name: HashMap::new(),
        max_collected_head_elements: MAX_COLLECTED_HEAD_ELEMENTS,
        max_collected_head_bytes: MAX_COLLECTED_HEAD_BYTES,
        max_rendered_slot_bytes: MAX_RENDERED_SLOT_BYTES,
        head_hook_concurrency: DEFAULT_HEAD_HOOK_CONCURRENCY,
      }
    }
  }

  struct SsrInner {
    head_hooks: super::OwnedBridgeTable<HeadHookEntry>,
    head_order: BTreeSet<(i32, u64)>,
    head_dedup: HashMap<HeadDedupKey, u64>,
    slot_providers: super::OwnedBridgeTable<SlotProviderEntry>,
    slots_by_name: HashMap<String, BTreeSet<(i32, u64)>>,
    slot_dedup: HashMap<SlotDedupKey, u64>,
    max_global_head_hooks: usize,
    max_global_slot_providers: usize,
    max_collected_head_elements: usize,
    max_collected_head_bytes: usize,
    max_rendered_slot_bytes: usize,
    head_hook_concurrency: usize,
    snapshot: Arc<ArcSwap<SsrSnapshot>>,
    dirty: Arc<AtomicBool>,
  }

  impl SsrInner {
    fn new(snapshot: Arc<ArcSwap<SsrSnapshot>>, dirty: Arc<AtomicBool>) -> Self {
      Self {
        head_hooks: super::OwnedBridgeTable::default(),
        head_order: BTreeSet::new(),
        head_dedup: HashMap::new(),
        slot_providers: super::OwnedBridgeTable::default(),
        slots_by_name: HashMap::new(),
        slot_dedup: HashMap::new(),
        max_global_head_hooks: MAX_GLOBAL_HEAD_HOOKS,
        max_global_slot_providers: MAX_GLOBAL_SLOT_PROVIDERS,
        max_collected_head_elements: MAX_COLLECTED_HEAD_ELEMENTS,
        max_collected_head_bytes: MAX_COLLECTED_HEAD_BYTES,
        max_rendered_slot_bytes: MAX_RENDERED_SLOT_BYTES,
        head_hook_concurrency: DEFAULT_HEAD_HOOK_CONCURRENCY,
        snapshot,
        dirty,
      }
    }

    fn mark_dirty(&self) {
      self.dirty.store(true, Ordering::Release);
    }

    fn publish_snapshot(&self) -> Arc<SsrSnapshot> {
      let head_hooks = self
        .head_order
        .iter()
        .filter_map(|&(_, id)| {
          let h = self.head_hooks.get(id)?;
          h.handle_slot.clone().map(|s| (Arc::<str>::from(h.event_name.as_str()), s, h.trusted))
        })
        .collect();
      let slots_by_name = self
        .slots_by_name
        .iter()
        .map(|(name, order)| {
          let providers = order
            .iter()
            .filter_map(|&(_, id)| {
              let p = self.slot_providers.get(id)?;
              Some((p.source.clone(), p.handle_slot.clone()))
            })
            .collect();
          (name.clone(), providers)
        })
        .collect();
      let next = Arc::new(SsrSnapshot {
        head_hooks,
        slots_by_name,
        max_collected_head_elements: self.max_collected_head_elements,
        max_collected_head_bytes: self.max_collected_head_bytes,
        max_rendered_slot_bytes: self.max_rendered_slot_bytes,
        head_hook_concurrency: self.head_hook_concurrency,
      });
      self.snapshot.store(Arc::clone(&next));
      self.dirty.store(false, Ordering::Release);
      next
    }

    fn insert_head_hook(&mut self, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
      self.head_dedup.entry((owner, entry.priority, entry.event_name.clone())).or_insert(id);
      self.head_order.insert((entry.priority, id));
      self.head_hooks.insert(id, owner, entry);
      self.mark_dirty();
    }

    fn remove_head_hook(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
      let entry = self.head_hooks.remove(id)?;
      self.head_order.remove(&(entry.value.priority, id));
      let key = (entry.owner, entry.value.priority, entry.value.event_name.clone());
      if self.head_dedup.get(&key) == Some(&id) {
        self.head_dedup.remove(&key);
      }
      self.mark_dirty();
      Some(entry)
    }

    fn insert_slot_provider(&mut self, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
      self.slot_dedup.entry((owner, entry.slot_name.clone(), entry.priority, slot_source_key(&entry.source))).or_insert(id);
      self.slots_by_name.entry(entry.slot_name.clone()).or_default().insert((entry.priority, id));
      self.slot_providers.insert(id, owner, entry);
      self.mark_dirty();
    }

    fn remove_slot_provider(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<SlotProviderEntry>> {
      let entry = self.slot_providers.remove(id)?;
      if let Some(set) = self.slots_by_name.get_mut(&entry.value.slot_name) {
        set.remove(&(entry.value.priority, id));
        if set.is_empty() {
          self.slots_by_name.remove(&entry.value.slot_name);
        }
      }
      let key = (entry.owner, entry.value.slot_name.clone(), entry.value.priority, slot_source_key(&entry.value.source));
      if self.slot_dedup.get(&key) == Some(&id) {
        self.slot_dedup.remove(&key);
      }
      self.mark_dirty();
      Some(entry)
    }
  }

  #[derive(Clone)]
  pub struct SsrBridge {
    inner: Arc<Mutex<SsrInner>>,
    snapshot: Arc<ArcSwap<SsrSnapshot>>,
    dirty: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
  }

  impl Default for SsrBridge {
    fn default() -> Self {
      Self::new()
    }
  }

  impl SsrBridge {
    pub fn new() -> Self {
      let snapshot = Arc::new(ArcSwap::from_pointee(SsrSnapshot::default()));
      let dirty = Arc::new(AtomicBool::new(false));
      Self { inner: Arc::new(Mutex::new(SsrInner::new(Arc::clone(&snapshot), Arc::clone(&dirty)))), snapshot, dirty, next_id: Arc::new(AtomicU64::new(1)) }
    }

    fn load_snapshot(&self) -> Arc<SsrSnapshot> {
      if !self.dirty.load(Ordering::Acquire) {
        return self.snapshot.load_full();
      }
      let g = lock(&self.inner);
      if self.dirty.load(Ordering::Acquire) { g.publish_snapshot() } else { self.snapshot.load_full() }
    }

    pub fn with_max_global_head_hooks(self, max: usize) -> Self {
      lock(&self.inner).max_global_head_hooks = max;
      self
    }

    pub fn with_max_global_slot_providers(self, max: usize) -> Self {
      lock(&self.inner).max_global_slot_providers = max;
      self
    }

    pub fn with_max_rendered_slot_bytes(self, max: usize) -> Self {
      let mut g = lock(&self.inner);
      g.max_rendered_slot_bytes = max;
      g.mark_dirty();
      drop(g);
      self
    }

    pub fn with_head_hook_concurrency(self, concurrency: usize) -> Self {
      let mut g = lock(&self.inner);
      g.head_hook_concurrency = concurrency.max(1);
      g.mark_dirty();
      drop(g);
      self
    }

    pub fn head_hook_count(&self) -> usize {
      lock(&self.inner).head_hooks.len()
    }

    pub fn slot_provider_count(&self) -> usize {
      lock(&self.inner).slot_providers.len()
    }

    pub fn to_ssr_head_element(el: &SsrHeadElement) -> cordis_ssr::HeadElement {
      el.clone()
    }

    pub fn render_head_elements(elements: &[SsrHeadElement]) -> String {
      cordis_ssr::render_head_elements(elements)
    }

    pub async fn collect_head_elements(&self, path: &str, title: &str) -> Vec<SsrHeadElement> {
      use futures_util::StreamExt as _;
      if in_ssr_render() {
        return Vec::new();
      }
      let snap = self.load_snapshot();
      if snap.head_hooks.is_empty() {
        return Vec::new();
      }
      let Ok(payload) = crate::encode_postcard(&(path, title)) else {
        return Vec::new();
      };
      let (max_elements, max_bytes, concurrency) = (snap.max_collected_head_elements, snap.max_collected_head_bytes, snap.head_hook_concurrency.max(1));
      let mut out = Vec::new();
      let mut total_bytes = 0usize;
      let payload: Arc<[u8]> = payload.into();
      let active: Vec<(Arc<str>, crate::WasmPluginHandle, bool)> = snap.head_hooks.iter().filter_map(|(ev, slot, trusted)| slot.get().map(|handle| (Arc::clone(ev), handle, *trusted))).collect();
      IN_SSR_RENDER
        .scope(true, async {
          let mut stream = futures_util::stream::iter(active)
            .map(|(ev, handle, trusted)| {
              let payload = Arc::clone(&payload);
              async move {
                let res = handle.call_service_bytes(SERVICE_SSR, &ev, &payload).await.and_then(|bytes| crate::decode_postcard::<Vec<SsrHeadElement>>(&bytes));
                (trusted, res)
              }
            })
            .buffered(concurrency);
          'outer: while let Some((trusted, res)) = stream.next().await {
            if out.len() >= max_elements || total_bytes >= max_bytes {
              break;
            }
            if let Ok(els) = res {
              for el in els {
                if !trusted && !is_safe_untrusted_head_element(&el) {
                  continue;
                }
                if out.len() >= max_elements {
                  break 'outer;
                }
                let next_bytes = total_bytes.saturating_add(head_element_bytes(&el));
                if next_bytes > max_bytes {
                  break 'outer;
                }
                total_bytes = next_bytes;
                out.push(el);
              }
            }
          }
        })
        .await;
      out
    }

    async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<(String, usize)> {
      if in_ssr_render() {
        return None;
      }
      let snap = self.load_snapshot();
      let providers = snap.slots_by_name.get(slot_name)?;
      let max_slot_bytes = snap.max_rendered_slot_bytes;
      for (source, slot) in providers {
        match source {
          SlotProviderSource::Text(text) => return Some((truncate_utf8(text, max_slot_bytes).to_owned(), max_slot_bytes)),
          SlotProviderSource::Event(event_name) => {
            let Some(handle) = slot.as_ref().and_then(|s| s.get()) else {
              continue;
            };
            if let Ok(mut text) = IN_SSR_RENDER.scope(true, handle.call_service_typed::<(&str, &[u8]), String>(SERVICE_SSR, event_name, &(slot_name, props))).await {
              if text.len() > max_slot_bytes {
                let end = text.floor_char_boundary(max_slot_bytes);
                text.truncate(end);
              }
              return Some((text, max_slot_bytes));
            }
          }
        }
      }
      None
    }

    pub async fn render_slot(&self, slot_name: &str, props: &[u8]) -> Option<String> {
      self.render_slot_raw(slot_name, props).await.map(|(text, max_bytes)| escape_text_bounded(&text, max_bytes))
    }
  }

  fn check_ssr_quota<T>(table: &super::OwnedBridgeTable<T>, owner: Option<u64>, global_max: usize, plugin_max: usize, kind: &str) -> Result<(), String> {
    if table.len() >= global_max {
      return Err(format!("global {kind} limit exceeded (max {global_max})"));
    }
    if table.count(owner) >= plugin_max {
      return Err(format!("{kind} limit exceeded (max {plugin_max})"));
    }
    Ok(())
  }

  #[cfg(feature = "bridge-template")]
  const MAX_CONCURRENT_TEMPLATE_RENDERS: usize = 32;
  #[cfg(feature = "bridge-template")]
  const TEMPLATE_RENDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

  #[cfg(feature = "bridge-template")]
  fn redact_template_err(err: cordis_template::TemplateError) -> &'static str {
    err.redacted_message()
  }

  #[cfg(feature = "bridge-template")]
  fn redact_props_decode_err(err: cordis_integrity::codec::PostcardDecodeError) -> &'static str {
    use cordis_integrity::codec::PostcardDecodeError;
    match err {
      PostcardDecodeError::Postcard(_) => "template props decode error",
      PostcardDecodeError::TrailingBytes { .. } => "template props trailing bytes rejected",
      PostcardDecodeError::PayloadTooLarge { .. } => "template props payload too large",
      PostcardDecodeError::DepthExceeded { .. } => "template props nesting depth exceeded",
    }
  }

  pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    #[cfg(feature = "bridge-template")]
    let render_permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TEMPLATE_RENDERS));
    WasmRpcService::new_with_context(SERVICE_SSR, move |caller, method, payload| {
      let bridge = bridge.clone();
      let caller = caller.clone();
      let method = method.to_owned();
      #[cfg(feature = "bridge-template")]
      let render_permits = Arc::clone(&render_permits);
      Box::pin(async move {
        let max_bytes = caller.max_payload_bytes();
        rpc_dispatch! {
          "ssr", method.as_str(), payload, max_bytes;
          "register_head_hook" (req: RegisterHeadHookRequest) => {
            if caller.is_secondary_apply() {
              let key = (caller.owner_id(), req.priority, req.event_name);
              return encode_rpc_bounded(&RegisterHeadHookResponse { hook_id: lock(&bridge.inner).head_dedup.get(&key).copied().unwrap_or(0) }, max_bytes);
            }
            let id = {
              let mut g = lock(&bridge.inner);
              let global_max = g.max_global_head_hooks;
              check_ssr_quota(&g.head_hooks, caller.owner_id(), global_max, caller.max_head_hooks_per_plugin(), "head hook")?;
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.insert_head_hook(id, caller.owner_id(), HeadHookEntry { priority: req.priority, event_name: req.event_name, handle_slot: caller.plugin_handle().cloned(), trusted: caller.is_trusted() });
              id
            };
            super::register_bridge_cleanup(caller.ctx(), &bridge.inner, id, "ssr:head-hook", "head hook", |g| &mut g.head_hooks, SsrInner::remove_head_hook, |_| {})?;
            encode_rpc_bounded(&RegisterHeadHookResponse { hook_id: id }, max_bytes)
          },
          "unregister_head_hook" (req: UnregisterHeadHookRequest) => {
            let removed = super::remove_owned_entry(&bridge.inner, req.hook_id, &caller, |g| &g.head_hooks, SsrInner::remove_head_hook, |_| {});
            encode_rpc_bounded(&UnregisterHeadHookResponse { removed }, max_bytes)
          },
          "register_slot_provider" (req: RegisterSlotProviderRequest) => {
            if caller.is_secondary_apply() {
              let key = (caller.owner_id(), req.slot_name, req.priority, slot_source_key(&req.source));
              return encode_rpc_bounded(&RegisterSlotProviderResponse { slot_id: lock(&bridge.inner).slot_dedup.get(&key).copied().unwrap_or(0) }, max_bytes);
            }
            let id = {
              let mut g = lock(&bridge.inner);
              let global_max = g.max_global_slot_providers;
              check_ssr_quota(&g.slot_providers, caller.owner_id(), global_max, caller.max_head_hooks_per_plugin(), "slot provider")?;
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.insert_slot_provider(id, caller.owner_id(), SlotProviderEntry { priority: req.priority, slot_name: req.slot_name, source: req.source, handle_slot: caller.plugin_handle().cloned() });
              id
            };
            super::register_bridge_cleanup(caller.ctx(), &bridge.inner, id, "ssr:slot-provider", "slot provider", |g| &mut g.slot_providers, SsrInner::remove_slot_provider, |_| {})?;
            encode_rpc_bounded(&RegisterSlotProviderResponse { slot_id: id }, max_bytes)
          },
          "unregister_slot_provider" (req: UnregisterSlotProviderRequest) => {
            let removed = super::remove_owned_entry(&bridge.inner, req.slot_id, &caller, |g| &g.slot_providers, SsrInner::remove_slot_provider, |_| {});
            encode_rpc_bounded(&UnregisterSlotProviderResponse { removed }, max_bytes)
          },
          "render_fragment" (req: RenderFragmentRequest) => {
            if in_ssr_render() {
              return Err("re-entrant SSR render_fragment call is forbidden".to_owned());
            }
            let (slot_res, head) = futures_util::future::join(bridge.render_slot_raw(&req.fragment, &req.props), bridge.collect_head_elements(&req.path, &req.fragment)).await;
            let body = match slot_res {
              Some((text, _)) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
              None => SsrFragmentBody::Text(req.path.clone()),
            };
            encode_rpc_bounded(&RenderFragmentResponse { head, body }, max_bytes)
          },
          "render_template" (req: RenderTemplateRequest) => {
            #[cfg(feature = "bridge-template")]
            {
              caller.check_inject_capability(cordis_template::TEMPLATE_SERVICE_NAME)?;
              let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
              if !caller.is_host() && svc.resolve_intercept().namespace.is_none() {
                return Err("TEMPLATE_NOT_FOUND".to_owned());
              }
              struct CancelOnDrop(Arc<AtomicBool>);
              impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                  self.0.store(true, Ordering::Release);
                }
              }
              let permit = render_permits.acquire_owned().await.map_err(|_| "template renderer unavailable".to_owned())?;
              let cancel = Arc::new(AtomicBool::new(false));
              let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
              let html = tokio::time::timeout(
                TEMPLATE_RENDER_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                  let _permit = permit;
                  let props = if req.props.is_empty() {
                    HashMap::new()
                  } else {
                    cordis_integrity::codec::decode_postcard_bounded::<HashMap<String, cordis_template::TemplateValue>>(&req.props).map_err(|e| redact_props_decode_err(e).to_owned())?
                  };
                  cordis_template::TemplateService::call_with_cancel(&svc, cordis_template::TemplateRequest { path: req.template_id, props }, Arc::clone(&cancel))
                    .map(|resp| resp.html)
                    .map_err(|e| redact_template_err(e).to_owned())
                }),
              )
              .await
              .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?
              .map_err(|_| "template render task failed".to_owned())??;
              encode_rpc_bounded(&RenderTemplateResponse { html }, max_bytes)
            }
            #[cfg(not(feature = "bridge-template"))]
            {
              let _ = req;
              Err("template rendering is not enabled in this build".into())
            }
          },
        }
      })
    })
  }
}

#[cfg(feature = "bridge-http")]
mod late_http {
  use cordis_core::lock::{read, write};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, RwLock};

  #[cfg(feature = "bridge-http")]
  type BridgeSlot = (Option<(u64, Arc<crate::WasmRpcService>)>, Option<Arc<crate::WasmRpcService>>);

  #[cfg(feature = "bridge-http")]
  #[derive(Clone, Default)]
  pub struct LateBindingHttpBridge {
    inner: Arc<RwLock<BridgeSlot>>,
    next_id: Arc<AtomicU64>,
  }

  #[cfg(feature = "bridge-http")]
  impl LateBindingHttpBridge {
    pub fn new() -> Self {
      Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
    }
    fn w(&self) -> std::sync::RwLockWriteGuard<'_, BridgeSlot> {
      write(&self.inner)
    }
    pub fn set_fallback(&self, s: Arc<crate::WasmRpcService>) {
      self.w().1 = Some(s);
    }
    pub fn set_active(&self, s: Arc<crate::WasmRpcService>) -> u64 {
      let g = self.next_id.fetch_add(1, Ordering::Relaxed);
      self.w().0 = Some((g, s));
      g
    }
    pub fn clear_active_if(&self, id: u64) -> bool {
      let mut g = self.w();
      let hit = g.0.as_ref().is_some_and(|(x, _)| *x == id);
      if hit {
        g.0 = None;
      }
      hit
    }
    pub fn clear_all(&self) {
      *self.w() = (None, None);
    }
    pub fn as_rpc_service(&self) -> crate::WasmRpcService {
      let inner = Arc::clone(&self.inner);
      crate::WasmRpcService::new_with_context(crate::wire::services::SERVICE_HTTP, move |caller, method, payload| {
        let target = {
          let g = read(&inner);
          g.0.as_ref().map(|(_, s)| Arc::clone(s)).or_else(|| g.1.clone())
        };
        let (caller, method) = (caller.clone(), method.to_owned());
        Box::pin(async move {
          match target {
            Some(s) => s.call_with_context(&caller, &method, payload).await,
            None => Err("http service is not currently active".into()),
          }
        })
      })
    }
  }
}

#[cfg(feature = "bridge-http")]
pub use late_http::LateBindingHttpBridge;
