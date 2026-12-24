//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).

#[cfg(any(feature = "bridge-server", feature = "bridge-http"))]
mod net {
  //! Network WASM RPC adapters: HTTP server route registration (`cordis-server`)
  //! and outbound HTTP client / streaming (`cordis-http`).

  #[cfg(feature = "bridge-server")]
  pub mod server {
    use crate::bridges::{decode_rpc, encode_rpc};
    use crate::wire::services::SERVICE_SERVER;
    use crate::wire::services::server::{
      HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
      RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    };
    use crate::{WasmInstanceAffinity, WasmPluginHandle, WasmPluginHandleSlot, WasmRpcService};
    use cordis_core::lock::lock;
    use cordis_core::{Context, FiberState};
    use cordis_server::{BodyLimit, BoxByteStream, HttpError, HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError};
    use futures_util::stream;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    pub use crate::DEFAULT_MAX_GLOBAL_ROUTES;
    const STREAM_CHUNK_ENVELOPE_OVERHEAD: usize = 16;
    const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
    const DEFAULT_RESERVED_ROUTE_PREFIXES: &[&str] = &["/hmr"];

    fn normalize_route_segments(raw: &str) -> Vec<&str> {
      raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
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
      if reserved_prefixes.iter().any(|pfx| {
        let trimmed = pfx.trim();
        !trimmed.is_empty() && route_can_shadow_reserved_prefix(&norm_segs, &normalize_route_segments(trimmed))
      }) {
        return Err(format!("access denied: route path {path:?} targets or shadows a reserved host prefix"));
      }
      if !allowed_prefixes.is_empty()
        && !allowed_prefixes.iter().any(|pfx| {
          let trimmed = pfx.trim();
          !trimmed.is_empty() && segments_match_prefix(&norm_segs, &normalize_route_segments(trimmed), false)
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

    #[derive(Clone)]
    struct RouteMountSpec {
      method: String,
      path: String,
      event_name: String,
      streaming: bool,
      max_payload_bytes: usize,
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

    struct InboundStreamState {
      handle: WasmPluginHandle,
      affinity: WasmInstanceAffinity,
      stream_id: u64,
      pending_initial: Option<Vec<u8>>,
      max_payload_bytes: usize,
      terminated: bool,
      guest_eof: bool,
    }

    impl Drop for InboundStreamState {
      fn drop(&mut self) {
        if !self.guest_eof
          && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
          let handle = self.handle.clone();
          let affinity = self.affinity;
          let stream_id = self.stream_id;
          rt.spawn(async move {
            let _ = handle
              .call_service_typed_on_instance::<HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse>(affinity, SERVICE_SERVER, "stream_close", &HttpStreamRouteCloseRequest { stream_id })
              .await;
          });
        }
      }
    }

    fn build_streaming_body(handle: WasmPluginHandle, affinity: WasmInstanceAffinity, stream_id: u64, initial_chunk: Vec<u8>, max_payload_bytes: usize) -> BoxByteStream {
      let state = InboundStreamState { handle, affinity, stream_id, pending_initial: (!initial_chunk.is_empty()).then_some(initial_chunk), max_payload_bytes, terminated: false, guest_eof: false };
      Box::pin(stream::unfold(state, |mut st| async move {
        if let Some(init) = st.pending_initial.take() {
          return Some((Ok(init.into()), st));
        }
        if st.terminated {
          return None;
        }
        let chunk_budget = st.max_payload_bytes.saturating_sub(STREAM_CHUNK_ENVELOPE_OVERHEAD).max(1);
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

    type RouteDedupKey = (Option<u64>, String, String, String, bool);

    fn route_dedup_key(owner: Option<u64>, spec: &RouteMountSpec) -> RouteDedupKey {
      (owner, spec.method.clone(), spec.path.clone(), spec.event_name.clone(), spec.streaming)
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
      route_dedup: std::collections::HashMap<RouteDedupKey, u64>,
      max_global_routes: usize,
      reserved_prefixes: Vec<String>,
      allowed_prefixes: Vec<String>,
    }

    impl Default for RegistryInner {
      fn default() -> Self {
        Self {
          bridge: None,
          routes: super::super::OwnedBridgeTable::default(),
          route_dedup: std::collections::HashMap::new(),
          max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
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
    }

    #[derive(Clone, Default)]
    pub struct ServerRouteRegistry {
      inner: Arc<Mutex<RegistryInner>>,
      next_id: Arc<AtomicU64>,
    }

    impl ServerRouteRegistry {
      pub fn new() -> Self {
        Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
      }

      pub fn with_max_global_routes(self, max: usize) -> Self {
        lock(&self.inner).max_global_routes = max;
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

      fn mount_route(bridge: &WasmHttpBridge, spec: &RouteMountSpec) -> Result<Option<Arc<HttpRoute>>, String> {
        let (Some(ctx), Some(slot)) = (spec.ctx.as_ref(), spec.handle_slot.clone()) else {
          return Ok(None);
        };
        let event_name: Arc<str> = Arc::from(spec.event_name.as_str());
        let streaming = spec.streaming;
        let max_payload_bytes = spec.max_payload_bytes;
        let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
          let (slot, ev) = (slot.clone(), Arc::clone(&event_name));
          Box::pin(async move {
            let Some(handle) = slot.get() else {
              res.status(503).text("wasm route handler unavailable");
              return Ok(None);
            };
            let envelope = HttpRequestEnvelope {
              method: req.method().to_owned(),
              url: req.url().to_owned(),
              path: req.path().to_owned(),
              query: req.query().to_vec(),
              headers: req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
              params: req.params().named.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
              body: {
                let b = req.bytes().await?;
                if b.len() > max_payload_bytes {
                  return Err(HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into());
                }
                b
              },
            };
            if streaming {
              let (resp, affinity) =
                handle.call_service_typed_with_affinity::<HttpRequestEnvelope, HttpStreamRouteResponse>(SERVICE_SERVER, &ev, &envelope).await.map_err(|e| ServerError::internal(e.to_string()))?;
              if resp.initial_chunk.len() > max_payload_bytes {
                return Err(ServerError::internal(format!("streaming response initial chunk ({} bytes) exceeds maximum allowed ({max_payload_bytes} bytes)", resp.initial_chunk.len())));
              }
              apply_response_head(&res, resp.status, resp.status_text, resp.headers);
              if resp.eof {
                res.bytes(resp.initial_chunk);
              } else {
                res.stream(build_streaming_body(handle, affinity, resp.stream_id, resp.initial_chunk, max_payload_bytes));
              }
            } else {
              let resp = handle.call_service_typed::<HttpRequestEnvelope, HttpResponseEnvelope>(SERVICE_SERVER, &ev, &envelope).await.map_err(|e| ServerError::internal(e.to_string()))?;
              apply_response_head(&res, resp.status, resp.status_text, resp.headers);
              res.bytes(resp.body);
            }
            Ok(None)
          })
        });
        let opts = if max_payload_bytes > 0 { RouteOptions::default().with_body_limit(BodyLimit::Bytes(max_payload_bytes)) } else { RouteOptions::default() };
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
          match Self::mount_route(&bridge, &spec) {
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
      WasmRpcService::new_sync_with_context(SERVICE_SERVER, move |caller, method, payload| match method {
        "register_route" | "register_streaming_route" => {
          let streaming = method == "register_streaming_route";
          let req: RegisterRouteRequest = decode_rpc(&payload)?;
          if caller.is_secondary_apply() {
            let key = (caller.owner_id(), req.method, req.path, req.event_name, streaming);
            let existing = lock(&registry.inner).route_dedup.get(&key).copied().unwrap_or(0);
            return encode_rpc(&RegisterRouteResponse { route_id: existing });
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
                streaming,
                max_payload_bytes: caller.max_payload_bytes(),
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
            match ServerRouteRegistry::mount_route(&bridge, &spec) {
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
          encode_rpc(&RegisterRouteResponse { route_id: id })
        }
        "unregister_route" => {
          let req: UnregisterRouteRequest = decode_rpc(&payload)?;
          let removed = super::super::remove_owned_entry(&registry.inner, req.route_id, caller, |g| &g.routes, RegistryInner::remove_route, dispose_live_route);
          encode_rpc(&UnregisterRouteResponse { removed })
        }
        other => Err(format!("unknown server method \"{other}\"")),
      })
    }
  }

  #[cfg(feature = "bridge-http")]
  pub mod http {
    use crate::bridges::{decode_rpc, encode_rpc};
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

    const STREAM_READ_ENVELOPE_OVERHEAD: usize = 16;
    const UPLOAD_CHANNEL_CAPACITY: usize = 4;
    pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
    const MAX_UPLOAD_PAYLOAD_MULTIPLIER: usize = 64;
    const MAX_DOWNLOAD_PAYLOAD_MULTIPLIER: usize = 64;

    #[derive(serde::Serialize)]
    struct BorrowedHttpStreamReadResponse<'a> {
      chunk: &'a [u8],
      eof: bool,
    }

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

    #[derive(Default)]
    struct HttpStreamRegistry {
      streams: super::super::OwnedBridgeTable<Arc<HttpStreamHandle>>,
    }

    impl HttpStreamRegistry {
      fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<HttpStreamHandle>, String> {
        let Some(entry) = self.streams.get_entry(id) else {
          return Err(format!("HTTP stream {id} not found or already closed"));
        };
        if !caller.is_host() && entry.owner != caller.owner_id() {
          return Err(format!("HTTP stream {id} does not belong to caller"));
        }
        Ok(Arc::clone(&entry.value))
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

    pub fn http_client_rpc_service_with_limits(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize, max_download_bytes_cap: usize) -> WasmRpcService {
      let registry: Arc<Mutex<HttpStreamRegistry>> = Arc::new(Mutex::new(HttpStreamRegistry::default()));
      let next_id = Arc::new(AtomicU64::new(1));

      WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
        let http = Arc::clone(&http);
        let policy = policy.clone();
        let caller = caller.clone();
        let registry = Arc::clone(&registry);
        let next_id = Arc::clone(&next_id);
        let method = method.to_owned();
        Box::pin(async move {
          match method.as_str() {
            "request" => {
              let req: HttpRpcRequest = decode_rpc(&payload)?;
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
              encode_rpc(&HttpRpcResponse { status, headers, body })
            }
            "stream_open" => {
              let req: HttpStreamOpenRequest = decode_rpc(&payload)?;
              let (cfg, timeout_ms, _) = prepare_buffered_request(&req.url, req.method, req.headers, req.body, req.timeout_ms, &policy, &caller)?;

              let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
              let deadline = Instant::now() + Duration::from_millis(timeout_ms);
              let resp = tokio::time::timeout_at(deadline, http.request(&req.url, cfg)).await.map_err(|_| format!("HTTP stream open timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())?;

              let status = resp.status;
              let headers = extract_response_headers(&resp);
              let cancel_body = resp.body.clone();
              let stream = resp.stream();
              let max_download_bytes = caller.max_payload_bytes().saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
              let stream_id = reservation.commit_handle(
                &next_id,
                &caller,
                timeout_ms,
                deadline,
                CancelHandle::Download(cancel_body),
                StreamState::Download { stream, pending: Bytes::new(), bytes_read: 0, max_download_bytes },
              )?;
              encode_rpc(&HttpStreamOpenResponse { stream_id, status, headers })
            }
            "stream_read" => {
              let req: HttpStreamReadRequest = decode_rpc(&payload)?;
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let max_chunk = caller.max_payload_bytes().saturating_sub(STREAM_READ_ENVELOPE_OVERHEAD).max(1);
              let limit = req.max_bytes.map(|b| usize::try_from(b).unwrap_or(usize::MAX)).unwrap_or(max_chunk).clamp(1, max_chunk);

              let mut state = handle.state.lock().await;
              let StreamState::Download { stream, pending, bytes_read, max_download_bytes } = &mut *state else {
                return Err(format!("HTTP stream {} is not in readable download state", req.stream_id));
              };

              if !pending.is_empty() {
                let take = pending.len().min(limit);
                let dl_limit = *max_download_bytes;
                let Some(next_total) = bytes_read.checked_add(take).filter(|&t| t <= dl_limit) else {
                  return fail_stream(state, &registry, req.stream_id, format!("HTTP download stream {} exceeds maximum cumulative download size ({dl_limit} bytes)", req.stream_id));
                };
                *bytes_read = next_total;
                let head = pending.split_to(take);
                return encode_rpc(&BorrowedHttpStreamReadResponse { chunk: head.as_ref(), eof: false });
              }

              loop {
                match tokio::time::timeout_at(handle.deadline, stream.next()).await {
                  Err(_) => return fail_stream(state, &registry, req.stream_id, format!("HTTP stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
                  Ok(None) => {
                    close_stream_state(state, &registry, req.stream_id);
                    return encode_rpc(&BorrowedHttpStreamReadResponse { chunk: &[], eof: true });
                  }
                  Ok(Some(Err(err))) => return fail_stream(state, &registry, req.stream_id, err.to_string()),
                  Ok(Some(Ok(mut bytes))) if !bytes.is_empty() => {
                    let take = bytes.len().min(limit);
                    let dl_limit = *max_download_bytes;
                    let Some(next_total) = bytes_read.checked_add(take).filter(|&t| t <= dl_limit) else {
                      return fail_stream(state, &registry, req.stream_id, format!("HTTP download stream {} exceeds maximum cumulative download size ({dl_limit} bytes)", req.stream_id));
                    };
                    *bytes_read = next_total;
                    let head = if bytes.len() > limit {
                      let h = bytes.split_to(limit);
                      *pending = bytes;
                      h
                    } else {
                      bytes
                    };
                    return encode_rpc(&BorrowedHttpStreamReadResponse { chunk: head.as_ref(), eof: false });
                  }
                  Ok(Some(Ok(_))) => {}
                }
              }
            }
            "stream_close" => {
              let req: HttpStreamCloseRequest = decode_rpc(&payload)?;
              let closed = super::super::remove_owned_entry(&registry, req.stream_id, &caller, |g| &g.streams, |g, id| g.streams.remove(id), |h| h.cancel());
              encode_rpc(&HttpStreamCloseResponse { closed })
            }
            "stream_request_open" => {
              let req: HttpStreamRequestOpenRequest = decode_rpc(&payload)?;
              let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
              let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?;
              let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
              let deadline = Instant::now() + Duration::from_millis(timeout_ms);
              let max_upload_bytes = caller.max_payload_bytes().saturating_mul(MAX_UPLOAD_PAYLOAD_MULTIPLIER).min(max_upload_bytes_cap);

              let (tx, rx) = mpsc::channel::<Result<Bytes, HttpError>>(UPLOAD_CHANNEL_CAPACITY);
              let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
              cfg.body = RequestBody::stream(body_stream, None);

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
              encode_rpc(&HttpStreamRequestOpenResponse { stream_id })
            }
            "stream_write" => {
              let req: HttpStreamWriteRequest = decode_rpc(&payload)?;
              let max_bytes = caller.max_payload_bytes();
              if req.chunk.len() > max_bytes {
                return Err(format!("HTTP upload chunk ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.chunk.len()));
              }
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let mut state = handle.state.lock().await;
              let StreamState::Upload { tx: Some(tx), bytes_written, max_upload_bytes, .. } = &mut *state else {
                return Err(format!("HTTP stream {} is not in writable upload state", req.stream_id));
              };
              let len = req.chunk.len();
              let limit = *max_upload_bytes;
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
              encode_rpc(&HttpStreamWriteResponse { written })
            }
            "stream_finish" => {
              let req: HttpStreamFinishRequest = decode_rpc(&payload)?;
              let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
              let mut state = handle.state.lock().await;
              let task = match &mut *state {
                StreamState::Upload { tx, response_task, .. } => {
                  tx.take();
                  response_task.take().ok_or_else(|| format!("HTTP upload stream {} already finished", req.stream_id))?
                }
                _ => return Err(format!("HTTP stream {} is not an active upload stream", req.stream_id)),
              };

              let resp = match tokio::time::timeout_at(handle.deadline, task).await {
                Ok(Ok(Ok(r))) => r,
                Ok(Ok(Err(err))) => return fail_stream(state, &registry, req.stream_id, err),
                Ok(Err(join_err)) => return fail_stream(state, &registry, req.stream_id, format!("HTTP upload task failed: {join_err}")),
                Err(_) => return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
              };

              let status = resp.status;
              let headers = extract_response_headers(&resp);
              let cancel_body = resp.body.clone();
              let stream = resp.stream();
              let max_download_bytes = caller.max_payload_bytes().saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
              *lock(&handle.cancel) = Some(CancelHandle::Download(cancel_body));
              *state = StreamState::Download { stream, pending: Bytes::new(), bytes_read: 0, max_download_bytes };
              encode_rpc(&HttpStreamOpenResponse { stream_id: req.stream_id, status, headers })
            }
            other => Err(format!("unknown http method \"{other}\"")),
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
pub use net::server::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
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
pub use kv::{KvStore, kv_rpc_service};
#[cfg(feature = "bridge-ssr")]
pub use ssr::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "bridge-timer")]
pub use timer::timer_rpc_service;

use crate::wire::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
use crate::wire::services::logger::LogEntry as LogRpcRequest;
use crate::wire::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
use crate::wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES};
use crate::{WasmRpcCallerContext, WasmRpcService, decode_postcard, encode_postcard};
use cordis_core::lock::{read, write};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

pub fn encode_rpc<T: serde::Serialize + ?Sized>(val: &T) -> Result<Vec<u8>, String> {
  encode_postcard(val).map_err(|e| e.to_string())
}

pub fn decode_rpc<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode_postcard(bytes).map_err(|e| e.to_string())
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
#[derive(Default)]
struct OwnerCounts(HashMap<Option<u64>, usize>);

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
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

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
fn dispose_cleanup(slot: &mut Option<cordis_core::Disposable>) {
  if let Some(d) = slot.take() {
    let _ = d.dispose_sync();
  }
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
struct OwnedBridgeEntry<T> {
  owner: Option<u64>,
  value: T,
  disposer: Option<cordis_core::Disposable>,
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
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

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
struct OwnedBridgeTable<T> {
  entries: HashMap<u64, OwnedBridgeEntry<T>>,
  counts: OwnerCounts,
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
impl<T> Default for OwnedBridgeTable<T> {
  fn default() -> Self {
    Self { entries: HashMap::new(), counts: OwnerCounts::default() }
  }
}

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
impl<T> OwnedBridgeTable<T> {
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

  fn get(&self, id: u64) -> Option<&T> {
    self.entries.get(&id).map(|e| &e.value)
  }

  #[cfg(feature = "bridge-server")]
  fn get_mut(&mut self, id: u64) -> Option<&mut T> {
    self.entries.get_mut(&id).map(|e| &mut e.value)
  }

  fn is_accessible_by(&self, id: u64, is_host: bool, caller_owner: Option<u64>) -> bool {
    self.entries.get(&id).is_some_and(|e| is_host || e.owner == caller_owner)
  }

  #[cfg(feature = "bridge-http")]
  fn get_entry(&self, id: u64) -> Option<&OwnedBridgeEntry<T>> {
    self.entries.get(&id)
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

#[cfg(any(feature = "bridge-server", feature = "bridge-http", feature = "bridge-timer", feature = "bridge-ssr"))]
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
  WasmRpcService::new_sync(SERVICE_LOGGER, move |method, payload| {
    if method != "log" {
      return Err(format!("unknown logger method \"{method}\""));
    }
    let entry: LogRpcRequest = decode_rpc(&payload)?;
    sink(entry);
    encode_rpc(&())
  })
}

pub fn env_rpc_service_with_keys<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  WasmRpcService::new_sync_with_context(SERVICE_ENV, move |caller, method, payload| match method {
    "get" => {
      let req: EnvGetRequest = decode_rpc(&payload)?;
      caller.check_env_key(&req.key)?;
      if !allow.contains(&req.key) {
        return Err(format!("env key {:?} is not in host allowlist", req.key));
      }
      encode_rpc(&EnvGetResponse { value: reader(&req.key) })
    }
    "list_keys" => {
      let mut keys: Vec<String> = allow.iter().filter(|k| caller.is_env_key_allowed(k)).cloned().collect();
      keys.sort();
      keys.dedup();
      encode_rpc(&EnvListResponse { keys })
    }
    other => Err(format!("unknown env method \"{other}\"")),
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
  WasmRpcService::new_sync_with_context(SERVICE_VARIABLES, move |caller, method, payload| match method {
    "get" => {
      let req: VariableGetRequest = decode_rpc(&payload)?;
      caller.check_variable(&req.key)?;
      encode_rpc(&VariableGetResponse { value: store.get(caller, &req.key) })
    }
    "list_keys" => encode_rpc(&VariableListKeysResponse { keys: store.list_keys(caller) }),
    other => Err(format!("unknown variables method \"{other}\"")),
  })
}

pub mod kv {
  use crate::WasmRpcService;
  use crate::bridges::{decode_rpc, encode_rpc};
  use crate::wire::services::SERVICE_KV;
  use crate::wire::services::kv::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse,
    KvSetRequest, KvSetWithTtlRequest,
  };
  use cordis_core::lock::{read, write};
  use std::cmp::Reverse;
  use std::collections::{BTreeSet, BinaryHeap, HashMap};
  use std::ops::Bound;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, RwLock};
  use std::time::{Duration, Instant};

  const MAX_TTL_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
  const EXPIRY_HEAP_COMPACT_MIN: usize = 64;

  pub const DEFAULT_MAX_KEYS_PER_STORE: usize = 10_000;
  pub const DEFAULT_MAX_TOTAL_KEYS: usize = 100_000;
  pub const DEFAULT_MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;
  pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

  #[derive(serde::Serialize)]
  struct BorrowedKvGetResponse<'a> {
    value: Option<&'a [u8]>,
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

  type PutBucketResult = Result<Option<KvEntry>, Result<(GlobalReserveErr, Arc<[u8]>), String>>;

  impl KvInner {
    fn now(&self) -> Instant {
      let offset_ms = self.clock_offset_ms.load(Ordering::Acquire);
      let now = Instant::now();
      if offset_ms == 0 { now } else { now.checked_add(Duration::from_millis(offset_ms)).unwrap_or(now) }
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

    fn put_into_bucket(&self, store: &str, bucket: &mut StoreBucket, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>) -> PutBucketResult {
      let new_bytes = key.len().checked_add(value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
      let (old_bytes, is_new_key, old_had_ttl) = match bucket.entries.get(key) {
        Some(e) => (key.len().saturating_add(e.value.len()), false, e.expires_at.is_some()),
        None => (0, true, false),
      };
      let max_keys_per_store = self.max_keys_per_store.load(Ordering::Acquire);
      let next_store_keys = bucket.entries.len().checked_add(usize::from(is_new_key)).ok_or_else(|| Err("kv store key count overflow".to_owned()))?;
      if next_store_keys > max_keys_per_store {
        return Err(Err(format!("kv store {store:?} key limit exceeded (max {max_keys_per_store} keys per store)")));
      }
      let max_bytes_per_store = self.max_bytes_per_store.load(Ordering::Acquire);
      let next_store_bytes = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
      if next_store_bytes > max_bytes_per_store {
        return Err(Err(format!("kv store {store:?} byte limit exceeded ({next_store_bytes} > {max_bytes_per_store} bytes)")));
      }

      if let Err(err) = self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes) {
        return Err(Ok((err, value)));
      }

      bucket.next_version = bucket.next_version.wrapping_add(1);
      let version = bucket.next_version;
      let shared_key: Arc<str> = if let Some(existing_key) = bucket.sorted_keys.get(key) {
        Arc::clone(existing_key)
      } else {
        let k: Arc<str> = Arc::from(key);
        bucket.sorted_keys.insert(Arc::clone(&k));
        k
      };
      if let Some(exp) = expires_at {
        bucket.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
      }
      let displaced = bucket.entries.insert(shared_key, KvEntry { value, expires_at, version });
      bucket.bytes = next_store_bytes;
      if old_had_ttl {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_sub(1);
      }
      if expires_at.is_some() {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_add(1);
      }
      if old_had_ttl || expires_at.is_some() {
        bucket.maybe_compact_expiry_heap();
      }
      Ok(displaced)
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
      let mut value: Arc<[u8]> = Arc::from(value);
      let now = self.inner.now();
      let expires_at = ttl_ms.and_then(|ms| now.checked_add(Duration::from_millis(ms)));
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut retried = false;
      loop {
        let put_result = {
          let mut g = write(&bucket);
          let (rk, rb) = g.purge_expired(now);
          self.inner.apply_purged(rk, rb);
          self.inner.put_into_bucket(&store, &mut g, &key, value, expires_at)
        };
        let old = match put_result {
          Ok(old) => old,
          Err(Err(fatal)) => return Err(fatal),
          Err(Ok((global_err, returned_val))) => {
            if retried {
              return Err(KvInner::format_reserve_err(global_err));
            }
            value = returned_val;
            self.inner.purge_all_expired(now);
            retried = true;
            continue;
          }
        };
        drop(old);
        return Ok(());
      }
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
      let bucket = self.inner.get_or_create_bucket(&store);
      let mut retried = false;
      loop {
        let outcome = {
          let mut g = write(&bucket);
          let (rk, rb) = g.purge_expired(now);
          self.inner.apply_purged(rk, rb);
          let (current, existing_exp) = Self::parse_i64_entry(g.entries.get(key.as_str()).filter(|e| e.expires_at.is_none_or(|t| t > now)))?;
          let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
          let expires_at = match ttl_ms {
            Some(ms) => now.checked_add(Duration::from_millis(ms)),
            None => existing_exp,
          };
          match self.inner.put_into_bucket(&store, &mut g, &key, Arc::from(next.to_string().into_bytes()), expires_at) {
            Ok(old) => Ok((next, old)),
            Err(Err(fatal)) => return Err(fatal),
            Err(Ok((global_err, _))) => {
              if retried {
                return Err(KvInner::format_reserve_err(global_err));
              }
              Err(())
            }
          }
        };
        if let Ok((next, old)) = outcome {
          drop(old);
          return Ok(next);
        }
        self.inner.purge_all_expired(now);
        retried = true;
      }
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

    fn list_keys_impl(&self, store: &str, prefix: Option<&str>, max_bytes: Option<usize>) -> Result<Vec<String>, String> {
      let now = self.inner.now();
      let Some(bucket) = self.inner.get_bucket(store) else {
        if let Some(limit) = max_bytes
          && Self::postcard_varint_len(0) > limit
        {
          return Err(format!("kv list_keys payload ({} bytes) exceeds maximum allowed ({limit} bytes)", Self::postcard_varint_len(0)));
        }
        return Ok(Vec::new());
      };
      let g = read(&bucket);
      let mut keys_encoded_bytes = 0usize;
      let mut keys = Vec::new();
      let mut push_if_live = |k: &Arc<str>| -> Result<(), String> {
        if !g.entries.get(k).is_some_and(|e| e.expires_at.is_none_or(|t| t > now)) {
          return Ok(());
        }
        if let Some(limit) = max_bytes {
          let key_frame = Self::postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({limit} bytes)"))?;
          let next_keys_bytes = keys_encoded_bytes.checked_add(key_frame).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({limit} bytes)"))?;
          let total_encoded = Self::postcard_varint_len(keys.len() + 1).checked_add(next_keys_bytes).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({limit} bytes)"))?;
          if total_encoded > limit {
            return Err(format!("kv list_keys payload ({total_encoded} bytes) exceeds maximum allowed ({limit} bytes)"));
          }
          keys_encoded_bytes = next_keys_bytes;
        }
        keys.push(k.as_ref().to_owned());
        Ok(())
      };
      match prefix.filter(|p| !p.is_empty()) {
        Some(p) => {
          for k in g.sorted_keys.range::<str, _>((Bound::Included(p), Bound::Unbounded)) {
            if !k.starts_with(p) {
              break;
            }
            push_if_live(k)?;
          }
        }
        None => {
          for k in &g.sorted_keys {
            push_if_live(k)?;
          }
        }
      }
      if let Some(limit) = max_bytes {
        let final_encoded = Self::postcard_varint_len(keys.len()).checked_add(keys_encoded_bytes).ok_or_else(|| format!("kv list_keys payload exceeds maximum allowed ({limit} bytes)"))?;
        if final_encoded > limit {
          return Err(format!("kv list_keys payload ({final_encoded} bytes) exceeds maximum allowed ({limit} bytes)"));
        }
      }
      Ok(keys)
    }

    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
      self.list_keys_impl(store, prefix, None).unwrap_or_default()
    }

    pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
      self.list_keys_impl(store, prefix, Some(max_bytes))
    }
  }

  fn check_kv_val_len(len: usize, max: usize) -> Result<(), String> {
    if len > max { Err(format!("kv value ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
  }

  fn validate_kv_ttl_ms(ttl_ms: u64) -> Result<(), String> {
    if ttl_ms > MAX_TTL_MS || Instant::now().checked_add(Duration::from_millis(ttl_ms)).is_none() { Err(format!("kv ttl_ms ({ttl_ms}) exceeds maximum allowed ({MAX_TTL_MS}ms)")) } else { Ok(()) }
  }

  pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    WasmRpcService::new_sync_with_context(SERVICE_KV, move |caller, method, payload| match method {
      "get" => {
        let req: KvGetRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        let value = store.get_shared(&req.store, &req.key);
        encode_rpc(&BorrowedKvGetResponse { value: value.as_deref() })
      }
      "exists" => {
        let req: KvExistsRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        encode_rpc(&KvExistsResponse { exists: store.exists(&req.store, &req.key) })
      }
      "set" => {
        let req: KvSetRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        check_kv_val_len(req.value.len(), caller.max_payload_bytes())?;
        store.set(req.store, req.key, req.value, None)?;
        encode_rpc(&())
      }
      "set_with_ttl" => {
        let req: KvSetWithTtlRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        check_kv_val_len(req.value.len(), caller.max_payload_bytes())?;
        validate_kv_ttl_ms(req.ttl_ms)?;
        store.set(req.store, req.key, req.value, Some(req.ttl_ms))?;
        encode_rpc(&())
      }
      "delete" => {
        let req: KvDeleteRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        encode_rpc(&KvDeleteResponse { deleted: store.delete(&req.store, &req.key) })
      }
      "list_keys" => {
        let req: KvListKeysRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        encode_rpc(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, None, caller.max_payload_bytes())? })
      }
      "list_keys_prefix" => {
        let req: KvListKeysPrefixRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        encode_rpc(&KvListKeysResponse { keys: store.list_keys_bounded(&req.store, Some(req.prefix.as_str()), caller.max_payload_bytes())? })
      }
      "increment" => {
        let req: KvIncrementRequest = decode_rpc(&payload)?;
        caller.check_kv_store(&req.store)?;
        if let Some(ttl_ms) = req.ttl_ms {
          validate_kv_ttl_ms(ttl_ms)?;
        }
        let value = store.increment(req.store, req.key, req.delta, req.ttl_ms)?;
        encode_rpc(&KvIncrementResponse { value })
      }
      other => Err(format!("unknown kv method \"{other}\"")),
    })
  }
}

pub mod fs {
  use crate::bridges::{decode_rpc, encode_rpc};
  use crate::wire::fs::{
    DirEntry as FsDirEntry, EntryType as FsEntryType, MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRequest as FsReadFileRequest,
    ReadFileResponse as FsReadFileResponse, RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest, StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest,
  };
  use crate::wire::services::SERVICE_FS;
  use crate::{WasmHostError, WasmRpcService, format_capability_denial_with_source};
  use cordis_core::lock::{read, write};
  use cordis_fs::{ConfineError, canonicalize_under_canon_root};
  use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, MkdirOptions, ReaddirEntry, RemoveOptions, StatOptions, WriteOptions, WriteSource, assert_location, resolve_path};
  use futures_util::StreamExt;
  use std::collections::HashMap;
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, RwLock};
  use tokio::sync::OnceCell;
  use url::Url;

  const MAX_CACHED_SUB_SCOPES: usize = 1_024;
  pub const DEFAULT_MAX_READ_DIR_ENTRIES: usize = 10_000;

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
      if let Ok(target_path) = target.to_file_path() {
        let is_dangling = tokio::task::spawn_blocking(move || std::fs::symlink_metadata(&target_path).is_ok_and(|meta| meta.file_type().is_symlink() && std::fs::metadata(&target_path).is_err()))
          .await
          .map_err(|_| format!("access denied: failed to inspect target path for {vp:?}"))?;
        if is_dangling {
          return Err(format!("access denied: dangling symlink leaf for {vp:?}"));
        }
      }
      Ok(target)
    }

    fn validate_sub_root(&self, sub_root: &str) -> Result<Option<(String, Url)>, WasmHostError> {
      let valid = crate::loader::validate_fs_root(sub_root)?;
      if valid == "." || valid == "./" {
        return Ok(None);
      }
      let deny = WasmHostError::CapabilityDenied;
      let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
      if !resolved.as_str().starts_with(self.root_url.as_str()) {
        return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
      }
      Ok(Some((valid, resolved)))
    }

    pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
      let Some((valid, resolved)) = self.validate_sub_root(sub_root)? else {
        return Ok(self.clone());
      };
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
    WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
      let fs_root = caller.fs_root().map(str::to_owned);
      let is_host = caller.is_host();
      let denial = (fs_root.is_none() && !is_host).then(|| format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source()));
      let max_bytes = caller.max_payload_bytes();
      let method = method.to_owned();
      let base_scope = Arc::clone(&base_scope);
      let scope_cache = Arc::clone(&scope_cache);
      Box::pin(async move {
        let scope: Arc<WasmFsScope> = match fs_root {
          Some(sub) => {
            let valid = crate::loader::validate_fs_root(&sub).map_err(|e| e.to_string())?;
            if valid == "." || valid == "./" {
              base_scope
            } else if let Some(cached) = read(&scope_cache).get(&valid).cloned() {
              cached
            } else {
              let resolved = Arc::new(base_scope.sub_scope_async(&sub).await.map_err(|e| e.to_string())?);
              if resolved.is_canonicalized() {
                let mut guard = write(&scope_cache);
                if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
              } else {
                resolved
              }
            }
          }
          None if is_host => base_scope,
          None => return Err(denial.unwrap_or_else(|| "access denied: missing fs_root capability".to_owned())),
        };
        match method.as_str() {
          "read_file" => {
            let req: FsReadFileRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.stream(None).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            while let Some(chunk) = stream.next().await {
              let chunk = chunk.map_err(|e| e.to_string())?;
              if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
              }
              buf.extend_from_slice(&chunk);
            }
            encode_rpc(&FsReadFileResponse { data: buf })
          }
          "write_file" => {
            let req: FsWriteFileRequest = decode_rpc(&payload)?;
            if req.data.len() > max_bytes {
              return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len()));
            }
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().write_file(url, WriteSource::Bytes(req.data), WriteOptions::default()).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "stat" => {
            let req: FsStatRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical(&req.path).await?;
            let st = scope.fs().stat(url, StatOptions::default()).await.map_err(|e| e.to_string())?;
            encode_rpc(&st)
          }
          "read_dir" => {
            let req: FsReadDirRequest = decode_rpc(&payload)?;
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
            let encoded = encode_rpc(&FsReadDirResponse { entries })?;
            if encoded.len() > max_bytes {
              return Err(format!("directory listing payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", encoded.len()));
            }
            Ok(encoded)
          }
          "mkdir" => {
            let req: FsMkdirRequest = decode_rpc(&payload)?;
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          "remove" => {
            let req: FsRemoveRequest = decode_rpc(&payload)?;
            let url = match scope.resolve_parent_canonical_checked(&req.path, "remove").await {
              Ok(u) => u,
              Err((Some(FsErrorCode::NotFound | FsErrorCode::NotADirectory), _)) if req.force => return encode_rpc(&()),
              Err((_, e)) => return Err(e),
            };
            match scope.fs().remove(url, RemoveOptions { recursive: req.recursive, force: req.force }).await {
              Ok(()) => {}
              Err(e) if req.force && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {}
              Err(e) => return Err(e.to_string()),
            }
            encode_rpc(&())
          }
          "rename" => {
            let req: FsRenameRequest = decode_rpc(&payload)?;
            let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
            let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
            scope.fs().rename(from, to).await.map_err(|e| e.to_string())?;
            encode_rpc(&())
          }
          other => Err(format!("unknown fs method \"{other}\"")),
        }
      })
    })
  }
}

#[cfg(feature = "bridge-timer")]
pub mod timer {
  use crate::bridges::{decode_rpc, encode_rpc};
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

  pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
    let svc = TimerService;
    let state: Arc<Mutex<TimerBridgeState>> = Arc::new(Mutex::new(TimerBridgeState::default()));
    let next_id = Arc::new(AtomicU64::new(1));

    WasmRpcService::new_sync_with_context(SERVICE_TIMER, move |caller, method, payload| match method {
      "schedule" => {
        let req: ScheduleTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        let dedup_key = TimerDedupKey::Schedule { owner: caller.owner_id(), delay_ms: req.delay_ms, repeat: req.repeat, event_name: req.event_name.clone() };
        if caller.is_secondary_apply() {
          let existing = lock(&state).dedup.get(&dedup_key).copied().unwrap_or(0);
          return encode_rpc(&ScheduleTimerResponse { timer_id: existing });
        }
        let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
        let mut g = lock(&state);
        check_timer_quota(&g, caller)?;
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let owner_ctx = caller.ctx().unwrap_or(&root_ctx);
        let ev = req.event_name;
        let data: Arc<[u8]> = req.payload.into();
        let (h, timeout_phase) = if req.repeat {
          let ev: Arc<str> = Arc::from(ev);
          let h = svc.every_in(owner_ctx, delay, move || {
            let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
            async move { emit_wasm_event(&root, &ev, &data) }
          });
          (h, None)
        } else {
          schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev, data }, None)
        };
        let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
        if inserted {
          g.insert_handle(id, caller.owner_id(), None, Some(dedup_key), h, timeout_phase);
        }
        drop(g);
        if inserted {
          register_timer_cleanup(caller.ctx(), &state, id)?;
        }
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel" => {
        let req: CancelTimerRequest = decode_rpc(&payload)?;
        let cancelled = super::remove_owned_entry(&state, req.timer_id, caller, |g| &g.handles, TimerBridgeState::remove_handle, |v| v.handle.dispose());
        encode_rpc(&CancelTimerResponse { cancelled })
      }
      "schedule_cron" => {
        let req: ScheduleCronRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        let dedup_key = TimerDedupKey::Cron { owner: caller.owner_id(), expression: req.expression.clone(), utc_offset_secs: req.utc_offset_secs, event_name: req.event_name.clone() };
        if caller.is_secondary_apply() {
          let existing = lock(&state).dedup.get(&dedup_key).copied().unwrap_or(0);
          return encode_rpc(&ScheduleTimerResponse { timer_id: existing });
        }
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
        let mut g = lock(&state);
        check_timer_quota(&g, caller)?;
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let owner_ctx = caller.ctx().unwrap_or(&root_ctx);
        let ev: Arc<str> = Arc::from(req.event_name);
        let data: Arc<[u8]> = req.payload.into();
        let h = svc.cron_in(owner_ctx, sched, move || {
          let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
          async move { emit_wasm_event(&root, &ev, &data) }
        });
        g.insert_handle(id, caller.owner_id(), None, Some(dedup_key), h, None);
        drop(g);
        register_timer_cleanup(caller.ctx(), &state, id)?;
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "schedule_named" => {
        let req: ScheduleNamedTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        if req.name.is_empty() {
          return Err("timer name must not be empty".to_owned());
        }
        if is_reserved_name_for_caller(caller, &req.name) {
          return Err(format!("access denied: timer name {:?} is reserved", req.name));
        }
        if caller.is_secondary_apply() {
          let existing = lock(&state).named.get(&req.name).filter(|e| e.owner == caller.owner_id()).map_or(0, |e| e.timer_id);
          return encode_rpc(&ScheduleTimerResponse { timer_id: existing });
        }
        let policy = req.policy;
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
          if matches!(policy, ConflictPolicy::Reject) {
            return Err(format!("named timer '{}' already exists", req.name));
          }
        }
        let replacing_own = existing.is_some_and(|(o, _)| o == caller.owner_id());
        if !replacing_own {
          check_timer_quota(&g, caller)?;
        }
        if let Some((_, old_id)) = existing
          && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
        {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let owner_ctx = caller.ctx().unwrap_or(&root_ctx);
        let ev = req.event_name;
        let data: Arc<[u8]> = req.payload.into();
        let name = req.name;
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
            let h = svc.every_in(owner_ctx, delay, move || {
              run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| t.checked_add(delay_ms))
            });
            (h, None)
          }
          (None, Some(sched), _) => {
            let (ev, paused_c, metrics_c, sched_c) = (Arc::<str>::from(ev), Arc::clone(&paused), Arc::clone(&metrics), sched.clone());
            let h = svc.cron_in(owner_ctx, sched, move || {
              let sched_c = sched_c.clone();
              run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| sched_c.next_utc_millis_after(t))
            });
            (h, None)
          }
          _ => unreachable!(),
        };
        let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
        let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
        if inserted {
          g.insert_handle(id, caller.owner_id(), Some(name.clone()), None, handle, timeout_phase);
          g.named.insert(name, NamedEntry { timer_id: id, owner: caller.owner_id(), kind: req.kind, paused, metrics });
        }
        drop(g);
        if let Some(old) = old_removed {
          let val = old.into_value_and_detach();
          val.handle.dispose();
        }
        if inserted {
          register_timer_cleanup(caller.ctx(), &state, id)?;
        }
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel_named" | "pause_named" | "resume_named" | "get_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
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
            encode_rpc(&CancelTimerResponse { cancelled })
          }
          "pause_named" => {
            let paused = !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| !e.paused.swap(true, Ordering::AcqRel));
            encode_rpc(&PauseNamedTimerResponse { paused })
          }
          "resume_named" => {
            let resumed = !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| e.paused.swap(false, Ordering::AcqRel));
            encode_rpc(&ResumeNamedTimerResponse { resumed })
          }
          _ => {
            let info = (!reserved).then(|| lock(&state).accessible_named(&req.name, caller).map(|e| e.to_info(&req.name))).flatten();
            encode_rpc(&GetNamedTimerResponse { info })
          }
        }
      }
      "list_named" => {
        let g = lock(&state);
        let timers = g.named.iter().filter(|(_, e)| is_owned_by_caller(caller, e.owner)).map(|(name, e)| e.to_info(name)).collect();
        encode_rpc(&ListNamedTimersResponse { timers })
      }
      other => Err(format!("unknown timer method \"{other}\"")),
    })
  }
}

#[cfg(feature = "bridge-ssr")]
pub mod ssr {
  use crate::bridges::{decode_rpc, encode_rpc};
  use crate::wire::services::SERVICE_SSR;
  #[cfg(feature = "bridge-template")]
  use crate::wire::services::ssr::RenderTemplateResponse;
  use crate::wire::services::ssr::{
    FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
  };
  use crate::{WasmPluginHandleSlot, WasmRpcService};
  use cordis_core::lock::lock;
  use cordis_ssr::escape_text;
  use std::collections::{BTreeSet, HashMap};
  use std::sync::atomic::{AtomicU64, Ordering};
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
    match el {
      SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
      SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
      SsrHeadElement::Style(css) => css.len(),
    }
  }

  struct HeadHookEntry {
    priority: i32,
    event_name: String,
    handle_slot: Option<WasmPluginHandleSlot>,
  }

  struct SlotProviderEntry {
    priority: i32,
    slot_name: String,
    source: SlotProviderSource,
    handle_slot: Option<WasmPluginHandleSlot>,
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
  }

  impl Default for SsrInner {
    fn default() -> Self {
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
      }
    }
  }

  impl SsrInner {
    fn insert_head_hook(&mut self, id: u64, owner: Option<u64>, entry: HeadHookEntry) {
      self.head_dedup.entry((owner, entry.priority, entry.event_name.clone())).or_insert(id);
      self.head_order.insert((entry.priority, id));
      self.head_hooks.insert(id, owner, entry);
    }

    fn remove_head_hook(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<HeadHookEntry>> {
      let entry = self.head_hooks.remove(id)?;
      self.head_order.remove(&(entry.value.priority, id));
      let key = (entry.owner, entry.value.priority, entry.value.event_name.clone());
      if self.head_dedup.get(&key) == Some(&id) {
        self.head_dedup.remove(&key);
      }
      Some(entry)
    }

    fn insert_slot_provider(&mut self, id: u64, owner: Option<u64>, entry: SlotProviderEntry) {
      self.slot_dedup.entry((owner, entry.slot_name.clone(), entry.priority, slot_source_key(&entry.source))).or_insert(id);
      self.slots_by_name.entry(entry.slot_name.clone()).or_default().insert((entry.priority, id));
      self.slot_providers.insert(id, owner, entry);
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
      Some(entry)
    }
  }

  #[derive(Clone, Default)]
  pub struct SsrBridge {
    inner: Arc<Mutex<SsrInner>>,
    next_id: Arc<AtomicU64>,
  }

  impl SsrBridge {
    pub fn new() -> Self {
      Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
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
      lock(&self.inner).max_rendered_slot_bytes = max;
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
      if in_ssr_render() {
        return Vec::new();
      }
      let (hooks, max_elements, max_bytes): (Vec<(String, WasmPluginHandleSlot)>, usize, usize) = {
        let g = lock(&self.inner);
        let hooks = g
          .head_order
          .iter()
          .filter_map(|&(_, id)| {
            let h = g.head_hooks.get(id)?;
            h.handle_slot.clone().map(|s| (h.event_name.clone(), s))
          })
          .collect();
        (hooks, g.max_collected_head_elements, g.max_collected_head_bytes)
      };
      let mut out = Vec::new();
      let mut total_bytes = 0usize;
      'outer: for (ev, slot) in hooks {
        if out.len() >= max_elements || total_bytes >= max_bytes {
          break;
        }
        if let Some(handle) = slot.get()
          && let Ok(els) = IN_SSR_RENDER.scope(true, handle.call_service_typed::<(&str, &str), Vec<SsrHeadElement>>(SERVICE_SSR, &ev, &(path, title))).await
        {
          for el in els {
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
      out
    }

    async fn render_slot_raw(&self, slot_name: &str, props: &[u8]) -> Option<(String, usize)> {
      if in_ssr_render() {
        return None;
      }
      let (providers, max_slot_bytes): (Vec<(SlotProviderSource, Option<WasmPluginHandleSlot>)>, usize) = {
        let g = lock(&self.inner);
        let order = g.slots_by_name.get(slot_name)?;
        let providers = order
          .iter()
          .filter_map(|&(_, id)| {
            let p = g.slot_providers.get(id)?;
            Some((p.source.clone(), p.handle_slot.clone()))
          })
          .collect();
        (providers, g.max_rendered_slot_bytes)
      };
      for (source, slot) in providers {
        match source {
          SlotProviderSource::Text(text) => return Some((truncate_utf8(&text, max_slot_bytes).to_owned(), max_slot_bytes)),
          SlotProviderSource::Event(event_name) => {
            let Some(handle) = slot.and_then(|s| s.get()) else {
              continue;
            };
            if let Ok(text) = IN_SSR_RENDER.scope(true, handle.call_service_typed::<(&str, &[u8]), String>(SERVICE_SSR, &event_name, &(slot_name, props))).await {
              return Some((truncate_utf8(&text, max_slot_bytes).to_owned(), max_slot_bytes));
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
  struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);

  #[cfg(feature = "bridge-template")]
  impl Drop for CancelOnDrop {
    fn drop(&mut self) {
      self.0.store(true, Ordering::Relaxed);
    }
  }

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

  #[cfg(feature = "bridge-template")]
  fn normalize_template_namespace(raw: &str) -> Option<std::path::PathBuf> {
    let mut out = std::path::PathBuf::new();
    for seg in raw.split(['/', '\\']) {
      if seg.is_empty() || seg == "." {
        continue;
      }
      if seg == ".." {
        return None;
      }
      out.push(seg);
    }
    (!out.as_os_str().is_empty()).then_some(out)
  }

  #[cfg(feature = "bridge-template")]
  fn resolve_scoped_template_path(ns: &str, raw_path: &str) -> Result<(std::path::PathBuf, std::path::PathBuf), cordis_template::TemplateError> {
    use std::path::{Component, Path};
    let ns_path = normalize_template_namespace(ns).ok_or_else(|| cordis_template::TemplateError::Cache(format!("invalid template namespace `{ns}`")))?;
    if raw_path.starts_with(['/', '\\']) || raw_path.contains(['\\', '\0']) {
      return Err(cordis_template::TemplateError::Cache(format!("template path `{raw_path}` is not allowed within namespace `{ns}`")));
    }
    let (mut joined, mut has_normal) = (ns_path.clone(), false);
    for comp in Path::new(raw_path).components() {
      match comp {
        Component::CurDir => {}
        Component::Normal(seg) => {
          joined.push(seg);
          has_normal = true;
        }
        Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
          return Err(cordis_template::TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
        }
      }
    }
    if !has_normal || !joined.starts_with(&ns_path) || joined == ns_path {
      return Err(cordis_template::TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
    }
    Ok((ns_path, joined))
  }

  #[cfg(feature = "bridge-template")]
  fn resolve_relative_template_import(base_path: &std::path::Path, import_path: &str) -> Option<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};
    if import_path.starts_with(['/', '\\']) || import_path.contains(['\\', '\0']) {
      return None;
    }
    let mut parts: Vec<std::ffi::OsString> = base_path
      .parent()
      .into_iter()
      .flat_map(Path::components)
      .filter_map(|c| match c {
        Component::Normal(s) => Some(s.to_os_string()),
        _ => None,
      })
      .collect();
    for comp in Path::new(import_path).components() {
      match comp {
        Component::CurDir => {}
        Component::Normal(seg) => parts.push(seg.to_os_string()),
        Component::ParentDir => {
          parts.pop()?;
        }
        Component::RootDir | Component::Prefix(_) => return None,
      }
    }
    (!parts.is_empty()).then(|| parts.into_iter().collect::<PathBuf>())
  }

  #[cfg(feature = "bridge-template")]
  fn validate_namespace_imports(
    svc: &cordis_template::TemplateService, root_path: &std::path::Path, root_tpl: &Arc<cordis_template::CompiledTemplate>, ns_path: &std::path::Path,
  ) -> Result<(), cordis_template::TemplateError> {
    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![(root_path.to_path_buf(), Arc::clone(root_tpl))];
    visited.insert(root_path.to_path_buf());
    while let Some((cur_path, cur_tpl)) = stack.pop() {
      for imp in &cur_tpl.imports {
        let Some(target) = resolve_relative_template_import(&cur_path, &imp.path) else {
          return Err(cordis_template::TemplateError::Cache(format!("template import `{}` escapes namespace", imp.path)));
        };
        if !target.starts_with(ns_path) || target == ns_path {
          return Err(cordis_template::TemplateError::Cache(format!("template import `{}` escapes namespace", imp.path)));
        }
        if visited.insert(target.clone()) {
          let dep = svc.get_by_path(&target).ok_or_else(|| cordis_template::TemplateError::Cache(format!("template `{}` not found", target.display())))?;
          stack.push((target, dep));
        }
      }
    }
    Ok(())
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
        match method.as_str() {
          "register_head_hook" => {
            let req: RegisterHeadHookRequest = decode_rpc(&payload)?;
            if caller.is_secondary_apply() {
              let key = (caller.owner_id(), req.priority, req.event_name);
              let existing = lock(&bridge.inner).head_dedup.get(&key).copied().unwrap_or(0);
              return encode_rpc(&RegisterHeadHookResponse { hook_id: existing });
            }
            let id = {
              let mut g = lock(&bridge.inner);
              let global_max = g.max_global_head_hooks;
              check_ssr_quota(&g.head_hooks, caller.owner_id(), global_max, caller.max_head_hooks_per_plugin(), "head hook")?;
              let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
              g.insert_head_hook(id, caller.owner_id(), HeadHookEntry { priority: req.priority, event_name: req.event_name, handle_slot: caller.plugin_handle().cloned() });
              id
            };
            super::register_bridge_cleanup(caller.ctx(), &bridge.inner, id, "ssr:head-hook", "head hook", |g| &mut g.head_hooks, SsrInner::remove_head_hook, |_| {})?;
            encode_rpc(&RegisterHeadHookResponse { hook_id: id })
          }
          "unregister_head_hook" => {
            let req: UnregisterHeadHookRequest = decode_rpc(&payload)?;
            let removed = super::remove_owned_entry(&bridge.inner, req.hook_id, &caller, |g| &g.head_hooks, SsrInner::remove_head_hook, |_| {});
            encode_rpc(&UnregisterHeadHookResponse { removed })
          }
          "register_slot_provider" => {
            let req: RegisterSlotProviderRequest = decode_rpc(&payload)?;
            if caller.is_secondary_apply() {
              let key = (caller.owner_id(), req.slot_name, req.priority, slot_source_key(&req.source));
              let existing = lock(&bridge.inner).slot_dedup.get(&key).copied().unwrap_or(0);
              return encode_rpc(&RegisterSlotProviderResponse { slot_id: existing });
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
            encode_rpc(&RegisterSlotProviderResponse { slot_id: id })
          }
          "unregister_slot_provider" => {
            let req: UnregisterSlotProviderRequest = decode_rpc(&payload)?;
            let removed = super::remove_owned_entry(&bridge.inner, req.slot_id, &caller, |g| &g.slot_providers, SsrInner::remove_slot_provider, |_| {});
            encode_rpc(&UnregisterSlotProviderResponse { removed })
          }
          "render_fragment" => {
            if in_ssr_render() {
              return Err("re-entrant SSR render_fragment call is forbidden".to_owned());
            }
            let req: RenderFragmentRequest = decode_rpc(&payload)?;
            let body = match bridge.render_slot_raw(&req.fragment, &req.props).await {
              Some((text, _)) => SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text(text)]),
              None => SsrFragmentBody::Text(req.path.clone()),
            };
            let head = bridge.collect_head_elements(&req.path, &req.fragment).await;
            encode_rpc(&RenderFragmentResponse { head, body })
          }
          "render_template" => {
            let req: RenderTemplateRequest = decode_rpc(&payload)?;
            #[cfg(feature = "bridge-template")]
            {
              let svc = caller.ctx().and_then(|c| c.get_service::<cordis_template::TemplateService>()).ok_or_else(|| "template service is not registered".to_owned())?;
              let permit = render_permits.acquire_owned().await.map_err(|_| "template renderer unavailable".to_owned())?;
              let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
              let _cancel_guard = CancelOnDrop(Arc::clone(&cancel_flag));
              let task_cancel = Arc::clone(&cancel_flag);
              let html = tokio::time::timeout(
                TEMPLATE_RENDER_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                  let _permit = permit;
                  let props = if req.props.is_empty() {
                    HashMap::new()
                  } else {
                    cordis_integrity::codec::decode_postcard_bounded::<HashMap<String, cordis_template::TemplateValue>>(&req.props).map_err(|e| redact_props_decode_err(e).to_owned())?
                  };
                  let ns = svc.resolve_intercept().namespace;
                  let (ns_path, resolved_path) = match ns.as_deref() {
                    Some(ns_str) => {
                      let (np, rp) = resolve_scoped_template_path(ns_str, &req.template_id).map_err(|e| redact_template_err(e).to_owned())?;
                      (Some(np), rp)
                    }
                    None => (None, std::path::PathBuf::from(&req.template_id)),
                  };
                  let tpl = svc.get_by_path(&resolved_path).ok_or_else(|| redact_template_err(cordis_template::TemplateError::Cache("not found".into())).to_owned())?;
                  if let Some(ref np) = ns_path {
                    validate_namespace_imports(&svc, &resolved_path, &tpl, np).map_err(|e| redact_template_err(e).to_owned())?;
                  }
                  let rc = svc.render_context_for(&resolved_path).with_cancel_flag(task_cancel);
                  cordis_template::render_to_string(&tpl, &props, &rc).map_err(|e| redact_template_err(e).to_owned())
                }),
              )
              .await
              .map_err(|_| cordis_template::VmErrorKind::Cancelled.redacted_label().to_owned())?
              .map_err(|_| "template render task failed".to_owned())??;
              encode_rpc(&RenderTemplateResponse { html })
            }
            #[cfg(not(feature = "bridge-template"))]
            {
              let _ = req;
              Err("template rendering is not enabled in this build".into())
            }
          }
          other => Err(format!("unknown ssr method \"{other}\"")),
        }
      })
    })
  }
}

pub mod debouncer {
  //! Bounded O(1) debounced watch coordinator with `max_wait` cap, overflow tracking,
  //! and shared `tokio::select!` channel loop.

  use std::collections::HashSet;
  use std::future::Future;
  use std::hash::Hash;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};

  pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

  /// Result of draining a ready batch from [`WatchDebouncer`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct WatchBatch<T> {
    pub items: Vec<T>,
    pub overflowed: bool,
  }

  /// Generic bounded debounced watch coordinator shared by `cordis dev`,
  /// worker env hot-reload, and `WasmHmr`.
  #[derive(Debug)]
  pub struct WatchDebouncer<T: Eq + Hash> {
    window: Duration,
    max_wait: Duration,
    max_pending: usize,
    pending: HashSet<T>,
    first_event_at: Option<Instant>,
    deadline: Option<Instant>,
    overflowed: bool,
  }

  impl<T: Eq + Hash> WatchDebouncer<T> {
    pub fn new(window: Duration) -> Self {
      Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
    }

    pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
      Self { window, max_wait: max_wait.max(window), max_pending, pending: HashSet::new(), first_event_at: None, deadline: None, overflowed: false }
    }

    pub fn push(&mut self, item: T, now: Instant) {
      let first = *self.first_event_at.get_or_insert(now);
      if !self.pending.contains(&item) {
        if self.pending.len() >= self.max_pending {
          self.overflowed = true;
        } else {
          self.pending.insert(item);
        }
      }
      self.update_deadline(first, now);
    }

    pub fn mark_overflow(&mut self, now: Instant) {
      let first = *self.first_event_at.get_or_insert(now);
      self.overflowed = true;
      self.update_deadline(first, now);
    }

    pub fn deadline(&self) -> Option<Instant> {
      self.deadline
    }

    pub fn pending_len(&self) -> usize {
      self.pending.len()
    }

    pub fn is_overflowed(&self) -> bool {
      self.overflowed
    }

    pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
      if now < self.deadline? {
        return None;
      }
      self.deadline = None;
      self.first_event_at = None;
      let overflowed = std::mem::take(&mut self.overflowed);
      Some(WatchBatch { items: self.pending.drain().collect(), overflowed })
    }

    fn update_deadline(&mut self, first: Instant, now: Instant) {
      let sliding = now + self.window;
      let capped = first + self.max_wait;
      self.deadline = Some(sliding.min(capped));
    }
  }

  /// Pulls the next debounced [`WatchBatch`] from `rx`, returning `None` when `rx` closes.
  ///
  /// Cancellation-safe: if dropped while awaiting inside `tokio::select!`, any items already
  /// received remain buffered inside `deb` for subsequent polls.
  pub async fn next_debounced_batch<T>(rx: &mut tokio::sync::mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>>
  where
    T: Eq + Hash,
  {
    loop {
      if overflow.swap(false, Ordering::AcqRel) {
        deb.mark_overflow(Instant::now());
      }
      tokio::select! {
        biased;
        _ = async {
          if let Some(dl) = deb.deadline() {
            tokio::time::sleep_until(dl.into()).await;
          } else {
            std::future::pending::<()>().await;
          }
        } => {
          let now = Instant::now();
          if overflow.swap(false, Ordering::AcqRel) {
            deb.mark_overflow(now);
          }
          if let Some(mut batch) = deb.drain_ready(now) {
            if overflow.swap(false, Ordering::AcqRel) {
              batch.overflowed = true;
            }
            return Some(batch);
          }
        }
        maybe_item = rx.recv() => {
          match maybe_item {
            Some(item) => {
              let now = Instant::now();
              deb.push(item, now);
              if overflow.swap(false, Ordering::AcqRel) {
                deb.mark_overflow(now);
              }
            }
            None => return None,
          }
        }
      }
    }
  }

  /// Shared debounced `tokio::select!` watch loop used by `builder`, `worker`, and `hmr`.
  ///
  /// Invokes `on_batch` for each debounced [`WatchBatch`]. Returning `false` from `on_batch`
  /// or closing `rx` exits the loop cleanly.
  pub async fn run_debounced_channel_loop<T, F, Fut>(mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F)
  where
    T: Eq + Hash,
    F: FnMut(WatchBatch<T>) -> Fut,
    Fut: Future<Output = bool>,
  {
    while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
      if !on_batch(batch).await {
        break;
      }
    }
  }
}

#[cfg(feature = "bridge-template")]
pub mod template_registry {
  use cordis_core::lock::{lock, read};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  pub enum TemplateServiceEvent {
    Added(Arc<cordis_template::TemplateService>),
    Removed(Arc<cordis_template::TemplateService>),
  }

  type TemplateServiceListener = Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>;

  #[derive(Default)]
  struct TemplateServiceRegistryState {
    entries: HashMap<u64, Arc<cordis_template::TemplateService>>,
    listeners: HashMap<u64, TemplateServiceListener>,
    archived_ledger: cordis_integrity::IntegrityLedger,
  }

  /// Tracks active and reloaded `@cordisjs/template` services in O(1) for HMR watching and ledger export.
  #[derive(Clone, Default)]
  pub struct TemplateServiceRegistry {
    state: Arc<Mutex<TemplateServiceRegistryState>>,
    next_id: Arc<AtomicU64>,
  }

  impl TemplateServiceRegistry {
    pub fn new() -> Self {
      Self { state: Arc::new(Mutex::new(TemplateServiceRegistryState::default())), next_id: Arc::new(AtomicU64::new(1)) }
    }

    #[doc(hidden)]
    pub fn identity_key(&self) -> usize {
      Arc::as_ptr(&self.state) as usize
    }

    pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let listeners = {
        let mut st = lock(&self.state);
        st.entries.insert(id, Arc::clone(&svc));
        st.listeners.values().cloned().collect::<Vec<_>>()
      };
      for cb in listeners {
        cb(TemplateServiceEvent::Added(Arc::clone(&svc)));
      }
      id
    }

    pub fn unregister(&self, id: u64) {
      let removed = {
        let mut st = lock(&self.state);
        st.entries.remove(&id)
      };
      let Some(svc) = removed else {
        return;
      };
      let archived_entries: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
      let listeners = {
        let mut st = lock(&self.state);
        let still_active = st.entries.values().any(|active| Arc::ptr_eq(&active.cache(), &svc.cache()));
        if !still_active {
          for entry in archived_entries {
            st.archived_ledger.append(entry.kind, entry.payload_hash);
          }
        }
        st.listeners.values().cloned().collect::<Vec<_>>()
      };
      for cb in listeners {
        cb(TemplateServiceEvent::Removed(Arc::clone(&svc)));
      }
    }

    pub fn subscribe<F>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>)
    where
      F: Fn(TemplateServiceEvent) + Send + Sync + 'static,
    {
      let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let active = {
        let mut st = lock(&self.state);
        st.listeners.insert(sub_id, Arc::new(cb));
        st.entries.values().cloned().collect::<Vec<_>>()
      };
      let state = Arc::clone(&self.state);
      let unsub: Box<dyn FnOnce() + Send> = Box::new(move || {
        lock(&state).listeners.remove(&sub_id);
      });
      (active, unsub)
    }

    pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
      lock(&self.state).entries.values().cloned().collect()
    }

    pub fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
      let (active, archived) = {
        let st = lock(&self.state);
        (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
      };
      let mut deduped: Vec<Arc<std::sync::RwLock<cordis_template::TemplateCache>>> = Vec::new();
      for cache in root_cache.into_iter().chain(active.into_iter().map(|svc| svc.cache())) {
        if !deduped.iter().any(|c| Arc::ptr_eq(c, &cache)) {
          deduped.push(cache);
        }
      }
      if archived.is_empty() && deduped.is_empty() {
        return None;
      }
      let mut merged = cordis_integrity::IntegrityLedger::new();
      for entry in archived.iter() {
        merged.append(entry.kind.clone(), entry.payload_hash);
      }
      for cache in deduped {
        let guard = read(&cache);
        for entry in guard.ledger().iter() {
          merged.append(entry.kind.clone(), entry.payload_hash);
        }
      }
      Some(merged)
    }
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

pub mod decl {
  use cordis_spec::ConfigValue;

  pub fn merge_component_inject(comp: &cordis_core::Inject, decl: cordis_core::Inject) -> cordis_core::Inject {
    if decl.names().is_empty() {
      return comp.clone();
    }
    comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
  }

  struct ConfigValueDeserializer<'a> {
    val: &'a ConfigValue,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a> ConfigValueDeserializer<'a> {
    fn new(val: &'a ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Self {
      Self { val, normalize_keys, skip_null_fields }
    }
  }

  struct ConfigSeqAccess<'a> {
    iter: std::slice::Iter<'a, ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'de> serde::de::SeqAccess<'de> for ConfigSeqAccess<'_> {
    type Error = serde::de::value::Error;

    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      self.iter.next().map(|v| seed.deserialize(ConfigValueDeserializer::new(v, self.normalize_keys, self.skip_null_fields))).transpose()
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct ConfigMapAccess<'a, I> {
    iter: I,
    pending_val: Option<&'a ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a, 'de, I> serde::de::MapAccess<'de> for ConfigMapAccess<'a, I>
  where
    I: Iterator<Item = &'a (String, ConfigValue)>,
  {
    type Error = serde::de::value::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      use serde::de::IntoDeserializer;
      for (k, v) in &mut self.iter {
        if self.skip_null_fields && matches!(v, ConfigValue::Null) {
          continue;
        }
        self.pending_val = Some(v);
        return if self.normalize_keys {
          match normalize_key(k) {
            std::borrow::Cow::Borrowed(s) => seed.deserialize(s.into_deserializer()).map(Some),
            std::borrow::Cow::Owned(s) => seed.deserialize(s.into_deserializer()).map(Some),
          }
        } else {
          seed.deserialize(k.as_str().into_deserializer()).map(Some)
        };
      }
      Ok(None)
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let val = self.pending_val.take().ok_or_else(|| serde::de::Error::custom("value requested before key"))?;
      seed.deserialize(ConfigValueDeserializer::new(val, self.normalize_keys, self.skip_null_fields))
    }
  }

  impl<'de> serde::Deserializer<'de> for ConfigValueDeserializer<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_unit(),
        ConfigValue::Bool(b) => visitor.visit_bool(*b),
        ConfigValue::Int(i) => visitor.visit_i64(*i),
        ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
        ConfigValue::Float(_) => visitor.visit_unit(),
        ConfigValue::String(s) => visitor.visit_str(s),
        ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess { iter: items.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
        ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess { iter: obj.iter(), pending_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
      }
    }

    fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_none(),
        ConfigValue::Float(f) if !f.is_finite() => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_u8<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u16<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u32<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u64<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Int(i) if *i >= 0 => visitor.visit_u64(*i as u64),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      use serde::de::IntoDeserializer;
      match self.val {
        ConfigValue::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
        ConfigValue::Object(obj) => visitor.visit_enum(serde::de::value::MapAccessDeserializer::new(ConfigMapAccess {
          iter: obj.iter(),
          pending_val: None,
          normalize_keys: self.normalize_keys,
          skip_null_fields: self.skip_null_fields,
        })),
        _ => self.deserialize_any(visitor),
      }
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  pub fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, serde::de::value::Error> {
    T::deserialize(ConfigValueDeserializer::new(v, normalize_keys, skip_null_fields))
  }

  pub fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, serde::de::value::Error> {
    deserialize_config_value(v, true, false)
  }

  pub fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
    if k.bytes().any(|b| b.is_ascii_uppercase()) { std::borrow::Cow::Owned(camel_to_snake(k)) } else { std::borrow::Cow::Borrowed(k) }
  }

  fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
      if ch.is_ascii_uppercase() {
        if i > 0 && !out.ends_with('_') {
          out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
      } else {
        out.push(ch);
      }
    }
    out
  }

  pub fn load_confined_sidecar_manifest(wasm_path: &std::path::Path, base_dir: Option<&std::path::Path>) -> Result<Option<(std::path::PathBuf, crate::WasmPluginManifest)>, String> {
    use std::path::Path;
    let (canon_base, target): (std::path::PathBuf, &Path) = match base_dir {
      Some(base) => {
        let canon = std::fs::canonicalize(base).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", base.display()))?;
        let target = if !wasm_path.is_absolute() || wasm_path.starts_with(&canon) {
          wasm_path
        } else if let Ok(rel) = wasm_path.strip_prefix(base) {
          rel
        } else {
          wasm_path
        };
        (canon, target)
      }
      None => {
        let parent = parent_dir_or_dot(wasm_path);
        let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
        let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
        (canon, Path::new(name))
      }
    };
    crate::load_wasm_sidecar_manifest_confined(target, Some(&canon_base), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
  }

  use std::sync::LazyLock;

  use cordis_spec::{ObjectBuilder, SchemaType};

  fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for k in keys.split_whitespace() {
      b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
    }
    b
  }

  /// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
  pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
      let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
      let opt = |t| SchemaType::Optional { inner: Box::new(t) };
      let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
      let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
      let limits = add_opt(
        SchemaType::object().field("max_event_hops", opt(u8t), false),
        concat!(
          "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes ", "max_subscriptions max_provided_services maxProvidedServices max_routes_per_plugin ",
          "max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity ", "max_concurrent_instances max_table_elements max_instances max_tables max_memories ",
          "init_fuel initial_fuel dispose_fuel epoch_deadline"
        ),
        u,
      )
      .build();
      let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
      let wasi = add_opt(
        add_opt(
          SchemaType::object().field("stdio_mode", opt(stdio), false).field("env", opt(SchemaType::Map { values: Box::new(s()) }), false).field("args", opt(arr()), false),
          "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
          || SchemaType::Boolean,
        ),
        "max_stdio_line_bytes max_stdio_buffer_bytes",
        u,
      )
      .build();
      let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
      let b = SchemaType::object()
        .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
        .field("limits", opt(limits), false)
        .field("wasi", opt(wasi), false)
        .field("signature", opt(sig), false);
      let b = add_opt(
        b,
        concat!(
          "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv ",
          "allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides"
        ),
        || SchemaType::Union { variants: vec![s(), arr()] },
      );
      let b = add_opt(b, "max_provided_services maxProvidedServices", u);
      let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3", s);
      add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
    });
    &SCHEMA
  }

  use std::collections::{HashMap, HashSet};
  use std::path::{Component as PathComponent, Path, PathBuf};
  use std::sync::{Arc, Mutex};

  use crate::wasm_policy::{is_wasm_path, strip_query_and_fragment};
  use crate::{
    WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmResourceProfile, WasmSignedEnvelope, WasmWasiPolicy, parse_blake3_hex,
  };
  use cordis_core::lock::lock;
  use cordis_core::{Component, CoreError, Inject};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
  use url::Url;

  use cordis_fs::{ConfineError, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot};
  pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;

  fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
    (c, m.to_string())
  }
  fn decl_name(decl: &ConfigValue) -> String {
    decl.get("name").and_then(ConfigValue::as_str).unwrap_or("").to_owned()
  }
  fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
  }
  fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
  }

  // ── Declarative manifest parsing & config lowering ──────────────────────

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum StringOrVec {
    One(String),
    Many(Vec<String>),
  }

  impl StringOrVec {
    fn into_set(self) -> HashSet<String> {
      let items = match self {
        Self::One(s) => vec![s],
        Self::Many(v) => v,
      };
      items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum InjectMapVal {
    Bool(bool),
    Null,
    Other(serde::de::IgnoredAny),
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum InjectSpec {
    List(StringOrVec),
    Map(HashMap<String, InjectMapVal>),
  }

  impl InjectSpec {
    fn into_set(self) -> HashSet<String> {
      match self {
        Self::List(l) => l.into_set(),
        Self::Map(m) => m.into_iter().filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| k.trim().to_owned())).collect(),
      }
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(deny_unknown_fields)]
  struct ConfigFieldSchemaObj {
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    default: Option<cordis_spec::UntaggedConfigValue>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigFieldSchemaSpec {
    Type(String),
    Obj(ConfigFieldSchemaObj),
  }

  impl ConfigFieldSchemaSpec {
    fn into_schema(self) -> Result<WasmConfigFieldSchema, String> {
      let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
      match self {
        Self::Type(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(&s)?)),
        Self::Obj(o) => {
          let ty = parse_ty(&o.field_type)?;
          let mut schema = if o.required { WasmConfigFieldSchema::required(ty) } else { WasmConfigFieldSchema::optional(ty) };
          schema.secret = o.secret;
          schema.default = o.default.map(|v| v.0);
          Ok(schema)
        }
      }
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigSchemaFlatEntry {
    Bool(bool),
    Spec(ConfigFieldSchemaSpec),
  }

  #[derive(serde::Deserialize)]
  struct ConfigSchemaStructured {
    fields: HashMap<String, ConfigFieldSchemaSpec>,
    #[serde(default)]
    strict: Option<bool>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigSchemaRaw {
    Structured(ConfigSchemaStructured),
    Flat(HashMap<String, ConfigSchemaFlatEntry>),
  }

  fn parse_config_schema(raw: ConfigSchemaRaw) -> Result<WasmConfigSchema, String> {
    let mut schema = WasmConfigSchema::new();
    match raw {
      ConfigSchemaRaw::Structured(s) => {
        if let Some(strict) = s.strict {
          schema.strict = strict;
        }
        for (k, v) in s.fields {
          schema.fields.insert(k, v.into_schema()?);
        }
      }
      ConfigSchemaRaw::Flat(map) => {
        for (k, entry) in map {
          match entry {
            ConfigSchemaFlatEntry::Bool(b) if k == "strict" => schema.strict = b,
            ConfigSchemaFlatEntry::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
            ConfigSchemaFlatEntry::Spec(spec) => {
              schema.fields.insert(k, spec.into_schema()?);
            }
          }
        }
      }
    }
    Ok(schema)
  }

  #[derive(Default, serde::Deserialize)]
  struct DeclManifestOverlay {
    #[serde(default)]
    inject: Option<InjectSpec>,
    #[serde(default, alias = "allowed_events")]
    events: Option<StringOrVec>,
    #[serde(default, alias = "allowedOutboundHosts")]
    allowed_outbound_hosts: Option<StringOrVec>,
    #[serde(default, alias = "allowedEnv")]
    allowed_env: Option<StringOrVec>,
    #[serde(default, alias = "allowedKvStores")]
    allowed_kv_stores: Option<StringOrVec>,
    #[serde(default, alias = "allowedVariables")]
    allowed_variables: Option<StringOrVec>,
    #[serde(default, alias = "allowedProvides")]
    allowed_provides: Option<StringOrVec>,
    #[serde(default, alias = "maxProvidedServices")]
    max_provided_services: Option<usize>,
    #[serde(default, alias = "fsRoot")]
    fs_root: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default, alias = "configSchema")]
    config_schema: Option<ConfigSchemaRaw>,
    #[serde(default)]
    signature: Option<WasmSignedEnvelope>,
    #[serde(default, alias = "expected_blake3")]
    blake3: Option<String>,
  }

  pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    resolve_decl_wasm_manifest_with_sidecar(decl, None)
  }

  fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
    let spec = decl_name(decl);
    let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| {
      if is_wasm_path(&spec) {
        Path::new(strip_query_and_fragment(&spec)).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from).unwrap_or_else(|| spec.clone())
      } else {
        spec.clone()
      }
    });
    let (mut m, signed, sc_path) = match sidecar {
      Some((p, m)) => {
        let s = m.signature.is_some();
        (m, s, Some(p))
      }
      None => (WasmPluginManifest::new(logical.clone()), false, None),
    };
    let overlay: DeclManifestOverlay =
      if matches!(decl, ConfigValue::Object(_)) { deserialize_config_value(decl, false, false).map_err(|e| merr(&spec, e.to_string()))? } else { DeclManifestOverlay::default() };
    let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(&spec, format!("unknown profile `{s}`")))).transpose()?;
    let limits: Option<WasmManifestLimits> =
      decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, true, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
    let wasi: Option<WasmWasiPolicy> =
      decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, false, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
    let config_schema = overlay.config_schema.map(parse_config_schema).transpose().map_err(|e| merr(&spec, e))?;
    let deny = |k: &str| {
      let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
      merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
    };
    let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
      if let Some(v) = v {
        if signed && v != *dst {
          return Err(deny(k));
        }
        if !signed {
          *dst = v;
        }
      }
      Ok(())
    };
    set("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject)?;
    set("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events)?;
    set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts)?;
    set("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env)?;
    set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores)?;
    set("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables)?;
    set("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides)?;
    macro_rules! opt {
      ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
        if let Some(v) = $val {
          if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
            return Err(deny($k));
          }
          $dst = Some(v);
        }
      };
    }
    opt!("fs_root", overlay.fs_root => m.fs_root; false);
    opt!("profile", profile => m.profile; false);
    opt!("limits", limits => m.limits; false);
    if let Some(v) = overlay.max_provided_services {
      let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
      if signed && existing != Some(v) {
        return Err(deny("max_provided_services"));
      }
      m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
    }
    opt!("wasi", wasi => m.wasi; false);
    opt!("config_schema", config_schema => m.config_schema; false);
    opt!("signature", overlay.signature => m.signature; false);
    if let Some(raw) = overlay.blake3 {
      parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
      opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
    }
    if m.name.trim().is_empty() {
      m.name = logical;
    }
    m.validate().map_err(|e| merr(&spec, e))?;
    Ok(m)
  }

  pub fn lower_config_value_to_entries(value: &ConfigValue) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let ConfigValue::Object(entries) = value else { return Ok(Vec::new()) };
    entries
      .iter()
      .map(|(k, v)| {
        let mut nodes = Vec::new();
        let value = lower_val(v, 0, &mut nodes)?;
        Ok(WasmConfigEntry { key: k.clone(), value, nodes })
      })
      .collect()
  }

  fn lower_val(val: &ConfigValue, depth: usize, nodes: &mut Vec<WasmConfigValue>) -> Result<WasmConfigValue, CoreError> {
    if depth > 32 || nodes.len() >= 2_048 {
      return Err(CoreError::custom("WASM config exceeds depth or node limit"));
    }
    let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
      let lv = lower_val(v, depth + 1, ns)?;
      let idx = ns.len() as u32;
      ns.push(lv);
      Ok(idx)
    };
    match val {
      ConfigValue::Null => Ok(WasmConfigValue::Null),
      ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
      ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
      ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
      ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
      ConfigValue::Array(items) => Ok(WasmConfigValue::Array(items.iter().map(|it| push(it, nodes)).collect::<Result<_, _>>()?)),
      ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(entries.iter().map(|(k, v)| Ok(WasmConfigField { key: k.clone(), node: push(v, nodes)? })).collect::<Result<_, CoreError>>()?)),
    }
  }

  pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
    schema.validate_config_value(spec, cfg).map_err(|e| merr(spec, e))
  }

  // ── Runtime WASM plugin table & spawner ─────────────────────────────────

  #[derive(Clone)]
  pub struct WasmDeclReloadContext {
    pub decl: ConfigValue,
    pub preloaded_manifest: Option<WasmPluginManifest>,
    pub decl_inject: Inject,
    pub base_dir: Option<PathBuf>,
  }

  #[derive(Clone)]
  pub struct ActiveWasmPlugin {
    pub path: PathBuf,
    pub component: Component,
    pub manifest: Arc<WasmPluginManifest>,
    pub observer: WasmPluginObserver,
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
    pub reload_context: Option<WasmDeclReloadContext>,
  }

  #[derive(Default)]
  struct TableInner {
    by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
    by_fiber: HashMap<u64, PathBuf>,
    ledger: IntegrityLedger,
  }

  impl TableInner {
    fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
      if let Some((_, refs)) = self.by_path.get_mut(path)
        && *refs > 1
      {
        *refs -= 1;
        return None;
      }
      let (p, _) = self.by_path.remove(path)?;
      let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
      Some(p)
    }
  }

  #[derive(Clone, Default)]
  pub struct WasmPluginTable {
    inner: Arc<Mutex<TableInner>>,
  }

  impl WasmPluginTable {
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
      lock(&self.inner).ledger.verify()
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
      lock(&self.inner).ledger.clone()
    }
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
      lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
    }
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
      let st = lock(&self.inner);
      st.by_path.get(path).or_else(|| std::fs::canonicalize(path).ok().and_then(|c| st.by_path.get(&c))).map(|(p, _)| p.clone())
    }
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
      let mut st = lock(&self.inner);
      let p = st.by_fiber.remove(&fiber_id)?;
      st.evict(&p)
    }
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
      let mut st = lock(&self.inner);
      let path = plugin.path.clone();
      let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
      let _ = st.ledger.append_postcard("include.wasm.load", &rec);
      if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
        if prev == path
          && let Some((slot, _)) = st.by_path.get_mut(&path)
        {
          *slot = plugin;
          return;
        }
        st.evict(&prev);
      }
      st.by_path
        .entry(path)
        .and_modify(|(slot, refs)| {
          *slot = plugin.clone();
          *refs += 1;
        })
        .or_insert((plugin, 1));
    }
  }

  fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
    canonicalize_confined(base, path, false).map_err(|e| match e {
      ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
      ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
      ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
    })
  }

  pub fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(spec).trim();
    let Some(base) = base_dir else {
      return if clean.starts_with("file://") {
        Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
      } else {
        Ok(PathBuf::from(clean))
      };
    };
    let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
    let p = Path::new(clean);
    if clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute() {
      return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
    }
    if has_traversal_or_abs(p) {
      return Err(format!("wasm `{spec}` escapes {}", base.display()));
    }
    if !p.components().any(|c| matches!(c, PathComponent::Normal(_))) {
      return Err(format!("wasm `{spec}` has no file component"));
    }
    ensure_confined(&base.join(clean), base, spec)
  }

  fn load_confined_sidecar(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
    load_confined_sidecar_manifest(wasm_path, base_dir)
  }

  #[derive(Clone)]
  pub struct WasmSpawnerState {
    pub loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    profile: WasmResourceProfile,
    pub plugins: WasmPluginTable,
    pub base_dir: Option<PathBuf>,
    pub preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
  }

  impl WasmSpawnerState {
    pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
      Self { loader: Arc::new(Mutex::new(loader)), profile: WasmResourceProfile::Minimal, plugins: WasmPluginTable::default(), base_dir, preloaded_manifests }
    }
    pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
      let mut g = lock(&self.loader);
      if let Some(ref l) = *g {
        return Ok(l.clone());
      }
      let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
      *g = Some(l.clone());
      Ok(l)
    }
  }

  #[doc(hidden)]
  pub fn resolve_wasm_manifest_for_path(
    path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
  ) -> Result<WasmPluginManifest, (&'static str, String)> {
    let disk_sidecar = load_confined_sidecar(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    let effective_sidecar = match (disk_sidecar, preloaded) {
      (Some((sp, sc)), Some(pm)) => {
        if sc.signature.is_some() {
          if *pm != sc {
            return Err(herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}", sp.display())));
          }
          Some((sp, sc))
        } else {
          Some((PathBuf::from("<cli-manifest>"), pm.clone()))
        }
      }
      (Some(sc), None) => Some(sc),
      (None, Some(pm)) => Some((PathBuf::from("<cli-manifest>"), pm.clone())),
      (None, None) => None,
    };
    let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    if let Some(ref s) = manifest.config_schema {
      validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
    }
    if let Some(l) = loader {
      let pe = |e| herr("WASM_POLICY_DENIED", e);
      l.resolve_manifest_limits(&manifest).map_err(pe)?;
      l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
      l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
    }
    Ok(manifest)
  }

  pub fn prepare_wasm_decl(
    decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
  ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
    let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
    let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
    let manifest = resolve_wasm_manifest_for_path(&path, name, decl, base_dir, loader, preloaded)?;
    Ok((path, manifest))
  }

  use cordis_fs::{FsIntercept, FsPermissionSet, PathInput, resolve_path};
  use serde::Deserialize;
  #[cfg(feature = "bridge-template")]
  fn tplerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.template: {m}"))
  }
  fn fserr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.fs: {m}"))
  }
  #[cfg(feature = "bridge-template")]
  use cordis_template::TemplateInterceptMeta;

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum FsPermsSpec {
    Null(()),
    One(String),
    Many(Vec<String>),
  }

  impl FsPermsSpec {
    fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
      let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
        "read" | "r" => Ok(FsPermissionSet::READ),
        "write" | "w" => Ok(FsPermissionSet::WRITE),
        "watch" => Ok(FsPermissionSet::WATCH),
        "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
        "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
        "all" | "*" => Ok(FsPermissionSet::ALL),
        "none" => Ok(FsPermissionSet::NONE),
        o => Err(fserr(format!("unknown permission `{o}`"))),
      };
      match self {
        Self::Null(()) => Ok(FsPermissionSet::ALL),
        Self::One(s) => one(&s),
        Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
      }
    }
  }

  #[derive(Deserialize)]
  struct FsRuleSpec {
    prefix: String,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
  }

  #[derive(Deserialize)]
  struct FsInterceptObjectSpec {
    #[serde(default, alias = "denyAll")]
    deny_all: Option<bool>,
    #[serde(default, alias = "readOnly")]
    readonly: Option<bool>,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
    #[serde(default, alias = "baseUrl")]
    base_url: Option<String>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    rules: Option<Vec<FsRuleSpec>>,
  }

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum FsInterceptSpec {
    Null(()),
    Root(String),
    Obj(FsInterceptObjectSpec),
  }

  fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
    let t = raw.trim();
    if t.is_empty() {
      return Err(fserr("empty path"));
    }
    let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
      let p = format!("{}/", url.path());
      url.set_path(&p);
    }
    Ok(url)
  }

  pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let parsed: FsInterceptSpec = deserialize_config_value(spec, false, false).map_err(|e| fserr(e.to_string()))?;
    let obj = match parsed {
      FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
      FsInterceptSpec::Root(root) => {
        let url = norm_fs_dir(&root)?;
        return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
      }
      FsInterceptSpec::Obj(obj) => obj,
    };
    if obj.deny_all == Some(true) {
      return Ok(FsIntercept::deny_all());
    }
    let norm_pfx = |raw: &str| -> Result<String, CoreError> {
      let t = raw.trim();
      if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
    };
    let perms = match obj.permissions {
      Some(p) => p.into_perms()?,
      None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
      None => FsPermissionSet::ALL,
    };
    let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
    if let Some(s) = obj.base_url {
      icpt = icpt.with_base_url(norm_fs_dir(&s)?);
      has_base = true;
    }
    if let Some(s) = obj.root {
      let url = norm_fs_dir(&s)?;
      icpt = icpt.with_rule(url.as_str(), perms);
      if !has_base {
        icpt = icpt.with_base_url(url);
      }
    }
    if let Some(s) = obj.prefix {
      icpt = icpt.with_rule(norm_pfx(&s)?, perms);
    }
    if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      icpt = icpt.with_scheme(s, perms);
    }
    for rule in obj.rules.unwrap_or_default() {
      let rperms = rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?;
      icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rperms);
    }
    Ok(icpt)
  }

  #[cfg(feature = "bridge-template")]
  #[derive(Deserialize)]
  struct TemplateInterceptObjectSpec {
    namespace: String,
  }

  #[cfg(feature = "bridge-template")]
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum TemplateInterceptSpec {
    Namespace(String),
    Obj(TemplateInterceptObjectSpec),
  }

  #[cfg(feature = "bridge-template")]
  pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
    if !matches!(spec, ConfigValue::String(_) | ConfigValue::Object(_)) {
      return Err(tplerr(format!("expected string or object, got {}", spec.kind())));
    }
    let parsed: TemplateInterceptSpec = deserialize_config_value(spec, false, false).map_err(|e| tplerr(e.to_string()))?;
    let raw = match parsed {
      TemplateInterceptSpec::Namespace(ns) => ns,
      TemplateInterceptSpec::Obj(obj) => obj.namespace,
    };
    let ns = raw.trim();
    if ns.is_empty() {
      return Err(tplerr("namespace must not be empty"));
    }
    if ns.contains('\0') {
      return Err(tplerr("namespace must not contain null bytes"));
    }
    if ns.contains('\\') {
      return Err(tplerr("namespace must not contain backslashes"));
    }
    let path = std::path::Path::new(ns);
    if ns.starts_with('/') || path.is_absolute() {
      return Err(tplerr("namespace must be a relative path"));
    }
    let mut has_normal = false;
    for comp in path.components() {
      match comp {
        std::path::Component::CurDir => {}
        std::path::Component::Normal(_) => has_normal = true,
        std::path::Component::ParentDir => return Err(tplerr("namespace must not contain `..` segments")),
        std::path::Component::RootDir | std::path::Component::Prefix(_) => return Err(tplerr("namespace must be a relative path")),
      }
    }
    if !has_normal || ns.split('/').any(|seg| seg == "..") {
      return Err(tplerr("invalid namespace path"));
    }
    Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
  }

  pub fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
    fn inner<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
      match v {
        ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_disabled, visit)),
        ConfigValue::Object(es) => {
          let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
          if es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")
            && let Some(sub) = es.get("config")
          {
            inner(sub, extra_keys, disabled, visit)?;
          }
          for &k in extra_keys {
            if let Some(sub) = es.get(k) {
              inner(sub, extra_keys, disabled, visit)?;
            }
          }
          visit(v, es, disabled)
        }
        _ => Ok(()),
      }
    }
    inner(v, extra_keys, false, visit)
  }

  fn profile_rank(p: crate::WasmResourceProfile) -> u8 {
    match p {
      crate::WasmResourceProfile::Minimal => 0,
      crate::WasmResourceProfile::Standard => 1,
      crate::WasmResourceProfile::Polyglot => 2,
    }
  }

  pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
    let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
    let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let m: WasmPluginManifest = if is_json {
      serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
    } else {
      crate::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
    };
    m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    Ok(m)
  }

  pub fn load_verified_sidecar(cfg_dir: &Path, canon_cfg_dir: Option<&Path>, raw: &str, trust_store: Option<&crate::TrustStore>, max_wasm_bytes: usize) -> Option<WasmPluginManifest> {
    let store = trust_store?;
    let canon_dir = canon_cfg_dir?;
    let wp = cordis_fs::resolve_relative_path(cfg_dir, raw);
    let (_, sidecar) = load_confined_sidecar_manifest(&wp, Some(cfg_dir)).ok().flatten()?;
    let sig = sidecar.signature.as_ref()?;
    let rel_wasm = if !wp.is_absolute() {
      wp.as_path()
    } else if let Ok(r) = wp.strip_prefix(canon_dir) {
      r
    } else if let Ok(r) = wp.strip_prefix(cfg_dir) {
      r
    } else {
      return None;
    };
    if cordis_fs::has_traversal_or_abs(rel_wasm) {
      return None;
    }
    let anchor = cordis_fs::open_dir_nofollow(canon_dir).ok()?;
    let wasm_bytes = crate::read_regular_file_relative_bounded_io(&anchor, rel_wasm, &wp, max_wasm_bytes).ok()?;
    crate::verify_wasm_envelope(store, &wasm_bytes, sig, None, Some(&sidecar)).ok()?;
    Some(sidecar)
  }

  pub fn collect_verified_sidecars(
    wasm_plugins: &[String], cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&crate::TrustStore>, max_wasm_bytes: usize,
  ) -> Vec<(Option<String>, WasmPluginManifest)> {
    if trust_store.is_none() {
      return Vec::new();
    }
    let Ok(canon_cfg_dir) = std::fs::canonicalize(cfg_dir) else {
      return Vec::new();
    };
    let mut verified = Vec::new();
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      if let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), raw, trust_store, max_wasm_bytes) {
        let key = Path::new(raw).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned).or_else(|| Some(format!("cli-wasm-{idx}")));
        verified.push((key, sidecar));
      }
    }
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(name) = es.get("name").and_then(ConfigValue::as_str)
          && crate::is_wasm_path(name)
          && let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), name, trust_store, max_wasm_bytes)
        {
          let decl_key = decl
            .spec_id()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| Path::new(name).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned));
          verified.push((decl_key, sidecar));
        }
        Ok(())
      });
    }
    verified
  }

  pub fn resolve_worker_wasm_profile(
    explicit: Option<crate::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  ) -> crate::WasmResourceProfile {
    if let Some(p) = explicit {
      return p;
    }
    let mut highest = crate::WasmResourceProfile::Minimal;
    for m in wasm_manifests.values().chain(verified_sidecars.iter().map(|(_, m)| m)) {
      if let Some(p) = m.profile
        && profile_rank(p) > profile_rank(highest)
      {
        highest = p;
      }
    }
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(raw) = es.get("profile").and_then(ConfigValue::as_str)
          && let Some(p) = crate::WasmResourceProfile::parse(raw)
          && profile_rank(p) > profile_rank(highest)
        {
          highest = p;
        }
        Ok(())
      });
    }
    highest
  }

  #[derive(Default)]
  struct PluginCeilingAcc {
    inject: HashSet<String>,
    events: HashSet<String>,
    outbound_hosts: HashSet<String>,
    env: HashSet<String>,
    kv_stores: HashSet<String>,
    variables: HashSet<String>,
    provides: HashSet<String>,
  }

  impl PluginCeilingAcc {
    fn merge_manifest(&mut self, m: &WasmPluginManifest) {
      self.inject.extend(m.inject.iter().cloned());
      self.events.extend(m.allowed_events.iter().cloned());
      self.outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
      self.env.extend(m.allowed_env.iter().cloned());
      self.kv_stores.extend(m.allowed_kv_stores.iter().cloned());
      self.variables.extend(m.allowed_variables.iter().cloned());
      self.provides.extend(m.allowed_provides.iter().cloned());
    }

    fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<crate::WasmCapabilitySet, String> {
      self.env.retain(|k| env_allow.contains(k.as_str()));
      let mut caps = crate::WasmCapabilitySet::deny_all()
        .with_allowed_inject(self.inject)
        .with_allowed_events(self.events)
        .with_allowed_env(self.env)
        .with_allowed_kv_stores(self.kv_stores)
        .with_allowed_variables(self.variables)
        .with_allowed_provides(self.provides);
      if !self.outbound_hosts.is_empty() {
        caps = caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string())?;
      }
      Ok(caps)
    }
  }

  pub fn resolve_worker_wasm_capabilities(
    wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  ) -> Result<crate::WasmCapabilityCeilingPolicy, String> {
    let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
    let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();

    let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
      if !k.is_empty() {
        let entry = per_plugin.entry(k.to_owned()).or_default();
        entry.merge_manifest(m);
        if add_cli_inject && m.signature.is_none() {
          entry.inject.extend(cli_inject.iter().cloned());
        }
      }
    };
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _es, disabled| -> Result<(), ()> {
        if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
          merge_for_key(m.name.trim(), &m, true);
        }
        Ok(())
      });
    }
    for (id_key, m) in wasm_manifests {
      for k in [m.name.trim(), id_key.trim()] {
        merge_for_key(k, m, true);
      }
    }
    for (decl_key, sidecar) in verified_sidecars {
      let primary = sidecar.name.trim();
      merge_for_key(primary, sidecar, false);
      if let Some(dk) = decl_key.as_deref().map(str::trim).filter(|k| *k != primary) {
        merge_for_key(dk, sidecar, false);
      }
    }

    let mut ceilings = HashMap::with_capacity(per_plugin.len());
    for (plugin, acc) in per_plugin {
      ceilings.insert(plugin, acc.into_capability_set(&env_allow)?);
    }
    Ok(crate::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
  }

  pub fn build_cli_wasm_inserts(
    wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], base_dir: &Path, cfg_dir: &Path,
  ) -> Result<(Vec<ConfigValue>, HashMap<String, WasmPluginManifest>), String> {
    let mut manifests = Vec::with_capacity(wasm_manifests.len());
    let mut manifests_by_name: HashMap<String, usize> = HashMap::with_capacity(wasm_manifests.len());
    for raw in wasm_manifests {
      let resolved = cordis_fs::resolve_relative_path(base_dir, raw);
      let manifest = load_wasm_manifest_file(&resolved)?;
      if !manifest.name.is_empty() && manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_some() {
        return Err(format!("duplicate --wasm-manifest name {:?}", manifest.name));
      }
      manifests.push(manifest);
    }
    if wasm_plugins.is_empty() {
      let mut typed_manifests = HashMap::with_capacity(manifests.len());
      for (idx, mut manifest) in manifests.into_iter().enumerate() {
        let name = manifest.name.trim();
        if name.is_empty() {
          let label = wasm_manifests.get(idx).map(String::as_str).unwrap_or("<unnamed>");
          return Err(format!("unnamed --wasm-manifest {label:?} cannot match any cordis.yml plugin without a non-empty `name`"));
        }
        if !wasm_inject.is_empty() && manifest.signature.is_none() {
          manifest.inject.extend(wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
        }
        typed_manifests.insert(name.to_owned(), manifest);
      }
      return Ok((Vec::new(), typed_manifests));
    }
    let mut used = vec![false; manifests.len()];
    let mut matched_indices: Vec<Option<usize>> = vec![None; wasm_plugins.len()];
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
      if let Some(&m_idx) = stem.and_then(|st| manifests_by_name.get(st))
        && !used[m_idx]
      {
        used[m_idx] = true;
        matched_indices[idx] = Some(m_idx);
      }
    }
    if manifests.len() == wasm_plugins.len() {
      for (idx, slot) in matched_indices.iter_mut().enumerate() {
        if slot.is_none() && !used[idx] {
          used[idx] = true;
          *slot = Some(idx);
        }
      }
    }
    if let Some(unused_idx) = used.iter().position(|&u| !u) {
      let label = if manifests[unused_idx].name.is_empty() { wasm_manifests.get(unused_idx).map(String::as_str).unwrap_or("<unnamed>") } else { manifests[unused_idx].name.as_str() };
      return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
    }
    let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
    let mut inserts = Vec::with_capacity(wasm_plugins.len());
    let mut typed_manifests = HashMap::new();
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      let specifier = {
        let p = Path::new(raw);
        if p.is_absolute()
          && let Some(cb) = canon_cfg_dir.as_deref()
          && let Ok(cp) = cordis_fs::canonicalize_under_canon_root(cb, p, true)
          && let Ok(rel) = cp.strip_prefix(cb)
        {
          rel.to_string_lossy().replace('\\', "/")
        } else {
          raw.clone()
        }
      };
      let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
      let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
      let mut fields: Vec<(String, ConfigValue)> = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier))];
      let trimmed_inject = || wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
      let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
        for svc in trimmed_inject() {
          if !base.iter().any(|x| x == svc) {
            base.push(svc.to_owned());
          }
        }
        if !base.is_empty() {
          fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
        }
      };
      if let Some(m) = matched {
        let mut manifest = m.clone();
        if !wasm_inject.is_empty() {
          if manifest.signature.is_some() {
            let mut base: Vec<String> = manifest.inject.iter().cloned().collect();
            base.sort();
            push_inject(&mut fields, base);
          } else {
            manifest.inject.extend(trimmed_inject().map(str::to_owned));
          }
        }
        typed_manifests.insert(plugin_id, manifest);
      } else {
        push_inject(&mut fields, Vec::new());
      }
      inserts.push(ConfigValue::object(fields));
    }
    Ok((inserts, typed_manifests))
  }

  fn is_decl_disabled_val(decl: &ConfigValue) -> bool {
    matches!(decl.get("disabled"), Some(ConfigValue::Bool(true)))
  }

  pub fn spawn_wasm_inner_fiber(
    inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, decl_inject: cordis_core::Inject, wasm: &WasmSpawnerState,
  ) -> Result<cordis_core::Fiber, cordis_core::CoreError> {
    let cerr = |m: String| cordis_core::CoreError::custom(m);
    let loader = wasm.loader()?;
    let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|(c, m)| cerr(format!("{c}: {m}")))?;
    let manifest = std::sync::Arc::new(manifest);
    let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
    let inject = merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
    let shared = std::sync::Arc::new((path, manifest, loader, wasm.plugins.clone(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone()));
    let wrapper = cordis_core::Component::from_executor(std::sync::Arc::new(move |ctx, raw_cfg| {
      let shared = std::sync::Arc::clone(&shared);
      Box::pin(async move {
        let (path, manifest, loader, table, child_inject, preloaded_manifest, decl_inject, base_dir) = &*shared;
        let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cordis_core::CoreError::custom("wasm config mismatch"))?;
        if is_decl_disabled_val(&cur) {
          return Ok(cordis_core::EffectOutput::None);
        }
        let compiled = loader
          .compile(crate::WasmSource::File(path.clone()), crate::CompileOptions { manifest: Some((**manifest).clone()), ..crate::CompileOptions::default() })
          .await
          .map_err(|e| cordis_core::CoreError::custom(format!("WASM_COMPILE_FAILED: {e}")))?
          .ok_or_else(|| cordis_core::CoreError::custom("WASM_COMPILE_FAILED: unexpected cache skip"))?;
        let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
        let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
          (crate::WasmPluginAbiVersion::V1_0_0, Some(v)) => {
            crate::WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cordis_core::CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?
          }
          _ => crate::WasmPluginConfig::empty(),
        };
        let observer = crate::WasmPluginObserver::new();
        let component = loader
          .into_component(compiled, crate::ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..crate::ComponentOptions::default() })
          .map_err(|e| cordis_core::CoreError::custom(format!("WASM_POLICY_DENIED: {e}")))?
          .with_inject(child_inject.clone());
        let child = ctx.use_component_with(component.clone(), std::sync::Arc::new(wasm_cfg), cordis_core::FiberOptions::default())?;
        child.await_active().await?;
        let fid = ctx.fiber().id();
        let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: preloaded_manifest.clone(), decl_inject: decl_inject.clone(), base_dir: base_dir.clone() });
        table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: std::sync::Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
        let tbl = table.clone();
        Ok(cordis_core::EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let _ = child.dispose().await;
            let _ = tbl.remove_by_fiber(fid);
            Ok(())
          })
        }))
      })
    }))
    .with_name(format!("wasm:{name}"))
    .with_inject(inject);
    inner_ctx.use_component_with(wrapper, std::sync::Arc::new(decl.clone()), cordis_core::FiberOptions::default())
  }

  fn schema_str() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::String { min_len: None, max_len: None, one_of: None }
  }
  fn schema_enum(vals: &[&str]) -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::String { min_len: None, max_len: None, one_of: Some(vals.iter().map(|&v| v.to_owned()).collect()) }
  }
  fn schema_str_arr() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Array { items: Box::new(schema_str()), max_items: None }
  }
  fn schema_any_obj() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::object().lenient().build()
  }
  fn schema_u0() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Integer { min: Some(0), max: None }
  }
  fn schema_u1() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Integer { min: Some(1), max: None }
  }
  fn build_obj_schema(mut b: cordis_spec::ObjectBuilder, fields: &[(&str, cordis_spec::SchemaType, bool, &str)]) -> cordis_spec::ObjectBuilder {
    for (k, ty, req, desc) in fields {
      b = b.field(k, ty.clone(), *req);
      if !desc.is_empty() {
        b = b.with_description(*desc);
      }
    }
    b
  }
  fn add_fields(mut b: cordis_spec::ObjectBuilder, keys: &[&str], ty: impl Fn() -> cordis_spec::SchemaType) -> cordis_spec::ObjectBuilder {
    for &k in keys {
      b = b.field(k, ty(), false);
    }
    b
  }

  fn cordis_yml_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      let str_or_arr = || SchemaType::Union { variants: vec![schema_str(), schema_str_arr()] };
      let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
      let plugin_spec = build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("id", schema_str(), false, "Unique plugin instance identifier"),
          ("name", schema_str(), true, "Built-in @cordisjs/* service name or .wasm plugin path"),
          ("disabled", SchemaType::Boolean, false, "Disable this plugin entry"),
          ("config", schema_any_obj(), false, "Plugin or service configuration object"),
          ("inject", SchemaType::Union { variants: vec![schema_str(), schema_str_arr(), schema_any_obj()] }, false, "Host services injected into the plugin"),
          ("profile", schema_enum(&["minimal", "standard", "polyglot"]), false, ""),
          ("fs_root", schema_str(), false, "Confined filesystem root for WASM plugin"),
          ("limits", schema_any_obj(), false, "WASM resource limit overrides"),
          ("wasi", schema_any_obj(), false, "WASI capability policy"),
        ],
      )
      .build();
      let plugin_build = add_fields(
        build_obj_schema(
          SchemaType::object().lenient(),
          &[
            ("id", schema_str(), false, ""),
            ("source", schema_str(), true, "Plugin source directory"),
            ("toolchain", schema_enum(&["auto", "rust", "c", "cpp", "go", "python", "javascript", "typescript"]), false, ""),
            ("world", schema_enum(&["plugin"]), false, ""),
            ("sign_key", schema_str(), false, "ML-DSA-65 signing secret key path"),
            ("output", schema_str(), true, "Output .wasm artifact path"),
            ("artifact", schema_str(), false, "Intermediate built .wasm artifact path"),
          ],
        ),
        &["watch", "watch_ignore", "ignore_dirs", "watch_extensions", "build"],
        str_or_arr,
      )
      .build();
      build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("plugins", arr_of(plugin_spec.clone()), false, "Plugin and service declarations"),
          ("wasm_plugins", arr_of(plugin_spec), false, "WASM plugin declarations"),
          ("builds", arr_of(plugin_build.clone()), false, "WASM plugin build targets"),
          ("plugin_builds", arr_of(plugin_build), false, "WASM plugin build targets"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  fn server_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      let port = || SchemaType::Integer { min: Some(0), max: Some(65535) };
      add_fields(
        build_obj_schema(
          SchemaType::object().lenient().field_with_default("host", schema_str(), ConfigValue::String("127.0.0.1".into())).with_description("Bind host address"),
          &[
            ("port", port(), false, "Bind TCP port"),
            ("max_port", port(), false, "Upper port bound for fallback"),
            ("public_url", schema_str(), false, "Externally visible base URL"),
            ("body_limit", schema_u0(), false, "Maximum request body size in bytes"),
            ("force_close_connections", SchemaType::Boolean, false, "Force-close connections on shutdown"),
            ("return_503_on_closing", SchemaType::Boolean, false, "Return HTTP 503 while shutting down"),
            ("workers", schema_u1(), false, "HTTP worker thread count"),
            ("compression", schema_any_obj(), false, "Response compression settings"),
            ("request_id_header", schema_str(), false, ""),
            ("security_headers", schema_any_obj(), false, "HTTP security response header policy"),
            ("health", schema_any_obj(), false, "Liveness and readiness probe configuration"),
            ("error_format", schema_enum(&["json", "text", "html"]), false, ""),
            ("tls", schema_any_obj(), false, "TLS certificate and key configuration"),
          ],
        ),
        &[
          "close_timeout_ms", "max_payload", "heartbeat_interval_ms", "heartbeat_timeout_ms", "keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes",
        ],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn http_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      add_fields(
        build_obj_schema(
          SchemaType::object().lenient(),
          &[
            ("base_url", schema_str(), false, "Default base URL for outbound requests"),
            ("headers", SchemaType::Map { values: Box::new(schema_str()) }, false, "Default request headers"),
            ("timeout", schema_u0(), false, "Total request timeout in milliseconds"),
            ("connect_timeout", schema_u0(), false, "TCP connect timeout in milliseconds"),
            ("redirect", schema_enum(&["follow", "error", "manual"]), false, ""),
            ("auto_decompress", SchemaType::Boolean, false, ""),
            ("max_decompression_ratio", schema_u1(), false, ""),
            ("keep_alive", SchemaType::Boolean, false, ""),
            ("proxy_agent", schema_str(), false, ""),
            ("no_proxy", schema_str_arr(), false, ""),
            ("retry", schema_any_obj(), false, "Retry policy configuration"),
            ("tls", schema_any_obj(), false, "Outbound TLS configuration"),
            ("block_private_ips", SchemaType::Boolean, false, "SSRF protection blocking private IP ranges"),
            ("allow_loopback", SchemaType::Boolean, false, "Permit requests to loopback addresses"),
          ],
        ),
        &["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn env_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("mode", schema_str(), false, "Environment mode name (e.g. development, production)"),
          ("env_dir", schema_str(), false, "Directory containing .env files"),
          ("env_file_path", schema_str_arr(), false, "Explicit .env file paths"),
          ("env_prefix", schema_str_arr(), false, "Allowed environment variable prefixes"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  fn template_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("max_fuel", schema_u1(), false, "Maximum VM execution fuel per render"),
          ("max_depth", schema_u1(), false, "Maximum template nesting/call depth"),
          ("max_loop_iterations", schema_u1(), false, "Maximum loop iterations per render"),
          ("max_allocations", schema_u1(), false, "Maximum heap allocations per render"),
          ("max_artifacts", schema_u1(), false, "Maximum compiled templates retained in cache"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static cordis_spec::SchemaType, &'static str, &'static str), String> {
    match service {
      None => Ok((cordis_yml_schema(), "cordis.yml", "Cordis application configuration schema")),
      Some("@cordisjs/server" | "server") => Ok((server_config_schema(), "@cordisjs/server", "Cordis HTTP server service configuration")),
      Some("@cordisjs/http" | "http") => Ok((http_config_schema(), "@cordisjs/http", "Cordis HTTP client service configuration")),
      Some("@cordisjs/env" | "env") => Ok((env_config_schema(), "@cordisjs/env", "Cordis environment service configuration")),
      Some("@cordisjs/template" | "template") => Ok((template_config_schema(), "@cordisjs/template", "Cordis template service configuration")),
      Some("wasm-manifest" | "manifest") => Ok((decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
      Some(s) => Err(format!("unknown service `{s}` for schema export")),
    }
  }
}

pub mod hmr {
  use std::fmt;
  pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
    &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];

  #[cfg(feature = "bridge-hmr-http")]
  pub use http::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, JS_CONTENT_TYPE, loopback_bind_addr};
  pub use watcher::WasmHmr;

  use std::path::PathBuf;
  use std::time::Duration;

  use crate::WasmHostError;
  use cordis_fs::FsError;
  use serde::{Deserialize, Serialize};

  pub use crate::{decode_postcard, encode_postcard, is_forbidden_native_extension, is_wasm_path};

  pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
  pub const DEFAULT_MAX_WAIT: Duration = Duration::from_millis(250);
  pub const DEFAULT_MAX_PENDING: usize = 256;
  pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

  pub fn is_css_path(path: &str) -> bool {
    let clean = path.split(['#', '?']).next().unwrap_or(path).trim();
    let name = clean.rsplit(['/', '\\']).next().unwrap_or(clean).as_bytes();
    !clean.ends_with(['/', '\\']) && name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".css")
  }

  #[derive(Debug, Clone)]
  pub struct HmrConfig {
    pub debounce: Duration,
    pub max_wait: Duration,
    pub max_pending: usize,
    pub channel_capacity: usize,
  }

  impl Default for HmrConfig {
    fn default() -> Self {
      Self { debounce: DEFAULT_DEBOUNCE, max_wait: DEFAULT_MAX_WAIT, max_pending: DEFAULT_MAX_PENDING, channel_capacity: DEFAULT_CHANNEL_CAPACITY }
    }
  }

  #[derive(Debug)]
  pub enum HmrError {
    ForbiddenNativeExtension(PathBuf),
    Fs(FsError),
    WasmHost(WasmHostError),
    Invalid(String),
  }

  impl fmt::Display for HmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::ForbiddenNativeExtension(p) => write!(f, "forbidden native ext: {}", p.display()),
        Self::Fs(e) => write!(f, "fs error: {e}"),
        Self::WasmHost(e) => write!(f, "wasm host error: {e}"),
        Self::Invalid(msg) => f.write_str(msg),
      }
    }
  }

  impl std::error::Error for HmrError {}

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum ReloadErrorPhase {
    Compile,
    SettleRollback,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ReloadError {
    pub phase: ReloadErrorPhase,
    pub plugin_name: String,
    pub path: String,
    pub message: String,
    #[serde(default)]
    pub fiber_ids: Vec<u64>,
  }

  impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "[{:?}:{}] {}", self.phase, self.plugin_name, self.message)
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ReloadEvent {
    Connected { latest_seq: u64 },
    FullReload { reason: String },
    Reloaded { path: String, plugin_name: String, replaced_fibers: usize },
    Failed { path: String, error: ReloadError },
    Skipped { path: String, reason: String },
    Custom { event: String, payload: String },
    CssUpdated { path: String, href: String, timestamp_ms: u64 },
  }

  impl ReloadEvent {
    pub const fn event_type(&self) -> &'static str {
      match self {
        Self::Connected { .. } => "connected",
        Self::FullReload { .. } => "full-reload",
        Self::Reloaded { .. } => "reloaded",
        Self::Failed { .. } => "failed",
        Self::Skipped { .. } => "skipped",
        Self::Custom { .. } => "custom",
        Self::CssUpdated { .. } => "css-update",
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HmrEventEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: ReloadEvent,
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HmrReloadRequest {
    pub paths: Vec<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HmrReloadResponse {
    pub results: Vec<ReloadEvent>,
  }

  pub mod watcher {
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, Weak};

    use crate::{CompileOptions, ComponentOptions, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSource, wasm_signature_sidecar_path};
    use cordis_core::lock::lock;
    use cordis_core::{Component, Context, FiberSnapshot};
    use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
    use cordis_integrity::{Blake3Hash, blake3_hash};
    use futures_util::future::join_all;
    use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
    use tokio::task::JoinHandle;

    use super::{DEFAULT_IGNORED_WATCH_DIRS, HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path};
    use crate::bridges::debouncer::{WatchDebouncer, run_debounced_channel_loop};
    use cordis_core::now_epoch_ms;
    use cordis_fs::non_empty_parent;

    const MAX_SIG_SIDECAR_BYTES: usize = 256 * 1024;

    #[derive(Clone)]
    struct Entry {
      component: Component,
      manifest: Arc<WasmPluginManifest>,
      observer: Option<WasmPluginObserver>,
      digest: Blake3Hash,
      sig_digest: Option<Blake3Hash>,
      manifest_digest: Option<Blake3Hash>,
      reload_context: Option<crate::bridges::decl::WasmDeclReloadContext>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    enum Change {
      Wasm(PathBuf),
      WasmSig(PathBuf),
      WasmManifest(PathBuf),
      Css(PathBuf, String),
      #[cfg(feature = "bridge-template")]
      Template(PathBuf),
    }

    type Binding = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
    type DebounceSlot = (mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>);

    #[cfg(feature = "bridge-template")]
    type TemplateCacheArc = Arc<std::sync::RwLock<cordis_template::TemplateCache>>;

    #[cfg(feature = "bridge-template")]
    struct TrackedTemplateCache {
      cache: TemplateCacheArc,
      registry_refs: usize,
      watchers: HashMap<usize, cordis_template::TemplateWatcher>,
    }

    #[cfg(feature = "bridge-template")]
    fn normalize_watch_path(path: &Path) -> PathBuf {
      let mut out = PathBuf::new();
      for comp in path.components() {
        if !matches!(comp, std::path::Component::CurDir) {
          out.push(comp);
        }
      }
      out
    }

    #[cfg(feature = "bridge-template")]
    fn watcher_roots(watcher: &Watcher) -> (PathBuf, PathBuf) {
      match watcher.url().to_file_path() {
        Ok(p) => {
          let raw = normalize_watch_path(&p);
          let canonical = std::fs::canonicalize(&raw).map(|c| normalize_watch_path(&c)).unwrap_or_else(|_| raw.clone());
          (raw, canonical)
        }
        Err(()) => {
          let raw = normalize_watch_path(&PathBuf::from(watcher.url().path()));
          (raw.clone(), raw)
        }
      }
    }

    struct Inner {
      ctx: Context,
      loader: WasmPluginLoader,
      config: HmrConfig,
      plugins: Mutex<HashMap<PathBuf, Entry>>,
      reload_lock: AsyncMutex<()>,
      events_tx: broadcast::Sender<HmrEventEnvelope>,
      next_seq: AtomicU64,
      watches: Mutex<Vec<Binding>>,
      #[cfg(feature = "bridge-template")]
      template_caches: Mutex<HashMap<usize, TrackedTemplateCache>>,
      #[cfg(feature = "bridge-template")]
      template_registry_unsubs: Mutex<HashMap<usize, Box<dyn FnOnce() + Send>>>,
      debounce: Mutex<Option<DebounceSlot>>,
    }

    impl Drop for Inner {
      fn drop(&mut self) {
        self.dispose();
      }
    }

    impl Inner {
      fn dispose(&self) {
        #[cfg(feature = "bridge-template")]
        {
          let reg_unsubs = std::mem::take(&mut *lock(&self.template_registry_unsubs));
          for (_, unsub) in reg_unsubs {
            unsub();
          }
          let drained = std::mem::take(&mut *lock(&self.template_caches));
          for (_, entry) in drained {
            for (_, tw) in entry.watchers {
              tw.dispose();
            }
          }
        }
        let watches = std::mem::take(&mut *lock(&self.watches));
        for (w, unsub) in watches {
          unsub();
          w.dispose();
        }
        if let Some((_, _, t)) = lock(&self.debounce).take() {
          t.abort();
        }
      }
    }

    #[derive(Clone)]
    pub struct WasmHmr {
      inner: Arc<Inner>,
    }

    impl WasmHmr {
      pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
        let (events_tx, _) = broadcast::channel(config.channel_capacity.max(1));
        Self {
          inner: Arc::new(Inner {
            ctx,
            loader,
            config,
            plugins: Mutex::new(HashMap::new()),
            reload_lock: AsyncMutex::new(()),
            events_tx,
            next_seq: AtomicU64::new(0),
            watches: Mutex::new(Vec::new()),
            #[cfg(feature = "bridge-template")]
            template_caches: Mutex::new(HashMap::new()),
            #[cfg(feature = "bridge-template")]
            template_registry_unsubs: Mutex::new(HashMap::new()),
            debounce: Mutex::new(None),
          }),
        }
      }

      pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
        Self::new(ctx, loader, HmrConfig::default())
      }

      pub fn dispose(&self) {
        self.inner.dispose();
      }

      pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
        self.inner.events_tx.subscribe()
      }

      pub fn latest_seq(&self) -> u64 {
        self.inner.next_seq.load(Ordering::Relaxed)
      }

      pub fn register(&self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>) -> Result<PathBuf, HmrError> {
        self.register_with_reload_context(path, component, manifest, observer, None)
      }

      pub fn register_with_reload_context(
        &self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<crate::bridges::decl::WasmDeclReloadContext>,
      ) -> Result<PathBuf, HmrError> {
        let p = path.as_ref();
        let s = p.to_string_lossy();
        if is_forbidden_native_extension(&s) {
          return Err(HmrError::ForbiddenNativeExtension(p.to_path_buf()));
        }
        if !is_wasm_path(&s) {
          return Err(HmrError::Invalid(format!("only .wasm: {}", p.display())));
        }
        let l = &self.inner.loader;
        manifest.validate().map_err(HmrError::WasmHost)?;
        let limits = l.resolve_manifest_limits(&manifest).map_err(HmrError::WasmHost)?;
        l.resolve_manifest_wasi_policy(&manifest).map_err(HmrError::WasmHost)?;
        l.resolve_manifest_fs_root(&manifest).map_err(HmrError::WasmHost)?;
        let mut map = lock(&self.inner.plugins);
        let key = map.get_key_value(p).map_or_else(|| canon(p), |(k, _)| k.clone());
        let digest = hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO);
        let sig_digest = hash_sidecar(&key);
        let manifest_digest = hash_manifest_sidecar(&key);
        map.insert(key.clone(), Entry { component, manifest: Arc::new(manifest), observer, digest, sig_digest, manifest_digest, reload_context });
        Ok(key)
      }

      pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let p = path.as_ref();
        let mut m = lock(&self.inner.plugins);
        m.remove(p).is_some() || m.remove(&canon(p)).is_some()
      }

      pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        self.find(path.as_ref()).map(|(_, e)| e.component)
      }

      pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        self.find(path.as_ref()).and_then(|(_, e)| e.observer)
      }

      pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
        self.find(path.as_ref()).map(|(_, e)| e.manifest)
      }

      fn find(&self, p: &Path) -> Option<(PathBuf, Entry)> {
        let m = lock(&self.inner.plugins);
        m.get_key_value(p).or_else(|| m.get_key_value(&canon(p))).map(|(k, v)| (k.clone(), v.clone()))
      }

      pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let env = HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
        let _ = self.inner.events_tx.send(env.clone());
        env
      }

      pub fn publish_custom_event(&self, event: impl Into<String>, payload: impl Into<String>) -> Result<HmrEventEnvelope, HmrError> {
        let (event, payload) = (event.into(), payload.into());
        let ok = !event.is_empty() && event.len() <= 128 && event.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
        if !ok || payload.len() > 64 * 1024 {
          return Err(HmrError::Invalid(format!("invalid custom event: {event:?}")));
        }
        Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
      }

      fn ensure_debounce_sender(&self) -> (mpsc::Sender<Change>, Arc<AtomicBool>) {
        let mut slot = lock(&self.inner.debounce);
        match slot.as_ref() {
          Some((tx, ov, t)) if !t.is_finished() && !tx.is_closed() => (tx.clone(), Arc::clone(ov)),
          _ => {
            let cap = self.inner.config.channel_capacity.max(1);
            let (tx, rx) = mpsc::channel(cap);
            let ov = Arc::new(AtomicBool::new(false));
            let t = tokio::spawn(debounce_loop(Arc::downgrade(&self.inner), rx, Arc::clone(&ov), self.inner.config.clone()));
            *slot = Some((tx.clone(), Arc::clone(&ov), t));
            (tx, ov)
          }
        }
      }

      pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        let input = dir.into();
        let root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| canon(&p));
        let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
          let norm = rel.replace('\\', "/");
          let t = norm.trim_start_matches("./").trim_start_matches('/');
          if t.split('/').any(|seg| DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)) {
            return false;
          }
          if is_dir {
            return true;
          }
          if t.is_empty() {
            return false;
          }
          #[cfg(feature = "bridge-template")]
          if cordis_template::is_template_path(Path::new(t)) {
            return true;
          }
          is_css_path(t)
            || is_wasm_path(t)
            || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path)
            || t.rsplit('/').next().and_then(sidecar_manifest_wasm_name).is_some()
        }));
        let debounce_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
        let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40).min(debounce_ms.max(1));
        let opts = WatchOptions { filter: Some(filter), debounce_ms: Some(fs_debounce_ms) };
        let watcher = fs.watch(input, opts).map_err(HmrError::Fs)?;
        let (tx, overflow) = self.ensure_debounce_sender();
        let weak = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
          let Some(inner) = weak.upgrade() else { return };
          if url.scheme() != "file" {
            WasmHmr { inner }.publish_event(ReloadEvent::Skipped { path: url.to_string(), reason: "non-file:// URL".into() });
            return;
          }
          let Ok(mut p) = url.to_file_path() else {
            return;
          };
          let mut is_sig = false;
          let mut is_manifest = false;
          if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
            if let Some(stem) = fname.strip_suffix(".sig").or_else(|| fname.strip_suffix(".SIG")).filter(|s| is_wasm_path(s)) {
              p = p.with_file_name(stem);
              is_sig = true;
            } else if let Some(wasm_name) = sidecar_manifest_wasm_name(fname) {
              p = p.with_file_name(wasm_name);
              is_manifest = true;
            }
          }
          let c = canon(&p);
          let ch = if is_css_path(&c.to_string_lossy()) {
            let rel = root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
            let href = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
            Change::Css(c, href)
          } else if is_sig {
            Change::WasmSig(c)
          } else if is_manifest {
            Change::WasmManifest(c)
          } else if is_wasm_path(&c.to_string_lossy()) {
            Change::Wasm(c)
          } else {
            return;
          };
          if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ch) {
            overflow.store(true, Ordering::Release);
          }
        });
        lock(&self.inner.watches).push((Arc::clone(&watcher), unsub));
        #[cfg(feature = "bridge-template")]
        {
          if let Some(tpl_svc) = self.inner.ctx.get_service::<cordis_template::TemplateService>() {
            self.attach_template_watcher(Arc::clone(&watcher), tpl_svc.cache());
          }
          self.attach_existing_template_caches_to_watcher(&watcher);
        }
        Ok(watcher)
      }

      #[cfg(feature = "bridge-template")]
      fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
        let (tx, overflow) = self.ensure_debounce_sender();
        let (raw_root, canonical_root) = watcher_roots(watcher);
        Arc::new(move |inv| {
          let norm_path = normalize_watch_path(&inv.path);
          let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
          if rel.components().any(|c| c.as_os_str().to_str().is_some_and(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s))) {
            return;
          }
          if inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path) {
            return;
          }
          if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(Change::Template(inv.path)) {
            overflow.store(true, Ordering::Release);
          }
        })
      }

      #[cfg(feature = "bridge-template")]
      fn insert_template_watcher_into_tracked(&self, cache_key: usize, watcher: &Arc<Watcher>, cache: TemplateCacheArc, stale: &mut Vec<cordis_template::TemplateWatcher>) {
        let watcher_key = Arc::as_ptr(watcher) as usize;
        let tw = cordis_template::TemplateWatcher::attach(Arc::clone(watcher), cache, Some(self.template_invalidation_listener(watcher)));
        let mut map = lock(&self.inner.template_caches);
        if let Some(entry) = map.get_mut(&cache_key) {
          if let Some(prev) = entry.watchers.insert(watcher_key, tw) {
            stale.push(prev);
          }
        } else {
          stale.push(tw);
        }
      }

      #[cfg(feature = "bridge-template")]
      fn attach_existing_template_caches_to_watcher(&self, watcher: &Arc<Watcher>) {
        let watcher_key = Arc::as_ptr(watcher) as usize;
        let caches: Vec<(usize, TemplateCacheArc)> = {
          let map = lock(&self.inner.template_caches);
          map.iter().filter(|(_, entry)| !entry.watchers.contains_key(&watcher_key)).map(|(&k, entry)| (k, Arc::clone(&entry.cache))).collect()
        };
        let mut stale = Vec::new();
        for (cache_key, cache) in caches {
          self.insert_template_watcher_into_tracked(cache_key, watcher, cache, &mut stale);
        }
        for tw in stale {
          tw.dispose();
        }
      }

      #[cfg(feature = "bridge-template")]
      fn on_template_cache_added(&self, cache: TemplateCacheArc) {
        let cache_key = Arc::as_ptr(&cache) as usize;
        let needs_attach = {
          let mut map = lock(&self.inner.template_caches);
          if let Some(entry) = map.get_mut(&cache_key) {
            let was_zero = entry.registry_refs == 0;
            entry.registry_refs = entry.registry_refs.saturating_add(1);
            was_zero
          } else {
            map.insert(cache_key, TrackedTemplateCache { cache: Arc::clone(&cache), registry_refs: 1, watchers: HashMap::new() });
            true
          }
        };
        if !needs_attach {
          return;
        }
        let existing_keys: HashSet<usize> = lock(&self.inner.template_caches).get(&cache_key).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
        let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _)| !existing_keys.contains(&(Arc::as_ptr(w) as usize))).map(|(w, _)| Arc::clone(w)).collect();
        let mut stale = Vec::new();
        for watcher in watchers {
          self.insert_template_watcher_into_tracked(cache_key, &watcher, Arc::clone(&cache), &mut stale);
        }
        for tw in stale {
          tw.dispose();
        }
      }

      #[cfg(feature = "bridge-template")]
      fn on_template_cache_removed(&self, cache: TemplateCacheArc) {
        let cache_key = Arc::as_ptr(&cache) as usize;
        let to_dispose = {
          let mut map = lock(&self.inner.template_caches);
          match map.get_mut(&cache_key) {
            Some(entry) if entry.registry_refs > 1 => {
              entry.registry_refs -= 1;
              Vec::new()
            }
            Some(entry) if entry.registry_refs == 1 => map.remove(&cache_key).map(|e| e.watchers.into_values().collect::<Vec<_>>()).unwrap_or_default(),
            _ => Vec::new(),
          }
        };
        for tw in to_dispose {
          tw.dispose();
        }
      }

      #[cfg(feature = "bridge-template")]
      pub fn bind_template_registry(&self, registry: &crate::bridges::template_registry::TemplateServiceRegistry) {
        let reg_key = registry.identity_key();
        if lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) {
          return;
        }
        let weak = Arc::downgrade(&self.inner);
        let (initial, unsub) = registry.subscribe(move |ev| {
          let Some(inner) = weak.upgrade() else { return };
          let hmr = WasmHmr { inner };
          match ev {
            crate::bridges::template_registry::TemplateServiceEvent::Added(svc) => hmr.on_template_cache_added(svc.cache()),
            crate::bridges::template_registry::TemplateServiceEvent::Removed(svc) => hmr.on_template_cache_removed(svc.cache()),
          }
        });
        let duplicate = {
          let mut unsubs = lock(&self.inner.template_registry_unsubs);
          if let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) {
            v.insert(unsub);
            None
          } else {
            Some(unsub)
          }
        };
        if let Some(unsub) = duplicate {
          unsub();
          return;
        }
        for svc in initial {
          self.on_template_cache_added(svc.cache());
        }
      }

      #[cfg(feature = "bridge-template")]
      pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: TemplateCacheArc) {
        let cache_key = Arc::as_ptr(&cache) as usize;
        let watcher_key = Arc::as_ptr(&watcher) as usize;
        {
          let map = lock(&self.inner.template_caches);
          if map.get(&cache_key).is_some_and(|e| e.watchers.contains_key(&watcher_key)) {
            return;
          }
        }
        let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(self.template_invalidation_listener(&watcher)));
        let prev = {
          let mut map = lock(&self.inner.template_caches);
          let entry = map.entry(cache_key).or_insert_with(|| TrackedTemplateCache { cache, registry_refs: 0, watchers: HashMap::new() });
          entry.watchers.insert(watcher_key, tw)
        };
        if let Some(old) = prev {
          old.dispose();
        }
      }

      #[cfg(feature = "bridge-template")]
      pub fn attach_child_template_watchers<I>(&self, watcher: &Arc<Watcher>, children: I) -> usize
      where
        I: IntoIterator<Item = cordis_core::Fiber>,
      {
        let root_cache = self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| svc.cache());
        let watcher_key = Arc::as_ptr(watcher) as usize;
        let mut caches: Vec<TemplateCacheArc> = Vec::new();
        for fiber in children {
          if let Some(svc) = fiber.ctx().get_service::<cordis_template::TemplateService>() {
            let cache = svc.cache();
            let already_attached = lock(&self.inner.template_caches).get(&(Arc::as_ptr(&cache) as usize)).is_some_and(|e| e.watchers.contains_key(&watcher_key));
            if already_attached || root_cache.as_ref().is_some_and(|rc| Arc::ptr_eq(rc, &cache)) || caches.iter().any(|c| Arc::ptr_eq(c, &cache)) {
              continue;
            }
            self.attach_template_watcher(Arc::clone(watcher), Arc::clone(&cache));
            caches.push(cache);
          }
        }
        caches.len()
      }

      pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _g = self.inner.reload_lock.lock().await;
        let ev = self.reload_one(path.as_ref(), false).await;
        self.publish_event(ev).event
      }

      pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _g = self.inner.reload_lock.lock().await;
        let targets = if paths.is_empty() {
          let mut ks: Vec<_> = lock(&self.inner.plugins).keys().cloned().collect();
          ks.sort();
          ks
        } else {
          paths.iter().map(PathBuf::from).collect()
        };
        let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(targets.len()));
        for raw in targets {
          let ev = if !seen.insert(canon(&raw)) { ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "duplicate".into() } } else { self.reload_one(&raw, false).await };
          out.push(self.publish_event(ev).event);
        }
        out
      }

      async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
        let s = raw.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&s) || !is_wasm_path(&s) {
          return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() };
        }
        let Some((key, e)) = self.find(raw) else {
          return ReloadEvent::Skipped { path: s, reason: "not registered".into() };
        };
        let pstr = key.to_string_lossy().into_owned();
        let (loader, comps) = (&self.inner.loader, self.inner.ctx.components());
        let fallback_name = {
          let n = e.manifest.name.trim();
          if n.is_empty() { "wasm-plugin" } else { n }.to_owned()
        };
        let prep_key = key.clone();
        let prep_loader = loader.clone();
        let prep_fallback = fallback_name.clone();
        let prep_rc = e.reload_context.clone();
        let prep_manifest = Arc::clone(&e.manifest);
        let prep_res = tokio::task::spawn_blocking(move || {
          let cur_sig_digest = hash_sidecar(&prep_key);
          let cur_manifest_digest = hash_manifest_sidecar(&prep_key);
          let sidecar_base = non_empty_parent(&prep_key);
          let resolved = if let Some(ref rc) = prep_rc {
            crate::bridges::decl::resolve_wasm_manifest_for_path(&prep_key, &prep_fallback, &rc.decl, rc.base_dir.as_deref().or(sidecar_base), Some(&prep_loader), rc.preloaded_manifest.as_ref())
              .map(Arc::new)
              .map_err(|er| format!("{}: {}", er.0, er.1))
          } else {
            match crate::bridges::decl::load_confined_sidecar_manifest(&prep_key, sidecar_base) {
              Ok(Some((_, loaded))) => prep_loader
                .resolve_manifest_limits(&loaded)
                .and_then(|_| prep_loader.resolve_manifest_wasi_policy(&loaded))
                .and_then(|_| prep_loader.resolve_manifest_fs_root(&loaded))
                .map(|_| Arc::new(loaded))
                .map_err(|er| er.to_string()),
              Ok(None) => Ok(prep_manifest),
              Err(er) => Err(er),
            }
          };
          (cur_sig_digest, cur_manifest_digest, resolved)
        })
        .await;
        let (cur_sig_digest, cur_manifest_digest, resolved_manifest) = match prep_res {
          Ok(tuple) => tuple,
          Err(join_err) => {
            return ReloadEvent::Failed {
              path: pstr.clone(),
              error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: format!("reload preparation task failed: {join_err}"), fiber_ids: vec![] },
            };
          }
        };
        let sig_unchanged = cur_sig_digest == e.sig_digest;
        let manifest_unchanged = cur_manifest_digest == e.manifest_digest;
        let manifest_err = |message: String| -> ReloadEvent {
          if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
            slot.manifest_digest = Some(Blake3Hash::ZERO);
          }
          ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name.clone(), path: pstr.clone(), message, fiber_ids: vec![] } }
        };
        let effective_manifest = match resolved_manifest {
          Ok(m) => m,
          Err(er) => return manifest_err(er),
        };
        let n = effective_manifest.name.trim();
        let name = if n.is_empty() { fallback_name } else { n.to_owned() };
        let err = |phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.clone(), path: pstr.clone(), message, fiber_ids } };
        let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
        let comp = match loader.compile(WasmSource::File(key.clone()), CompileOptions { manifest: Some((*effective_manifest).clone()), skip_if_digest: skip, ..CompileOptions::default() }).await {
          Ok(Some(c)) => c,
          Ok(None) => return ReloadEvent::Skipped { path: pstr, reason: "artifact digest unchanged".into() },
          Err(er) => {
            if (!sig_unchanged || !manifest_unchanged)
              && let Some(slot) = lock(&self.inner.plugins).get_mut(&key)
            {
              if !sig_unchanged {
                slot.sig_digest = Some(Blake3Hash::ZERO);
              }
              if !manifest_unchanged {
                slot.manifest_digest = Some(Blake3Hash::ZERO);
              }
            }
            return err(ReloadErrorPhase::Compile, er.to_string(), vec![]);
          }
        };
        let digest = comp.digest();
        let obs = e.observer.as_ref().map(|_| WasmPluginObserver::new());
        let new_comp = match loader.into_component(comp, ComponentOptions { manifest: Some((*effective_manifest).clone()), observer: obs.clone(), ..ComponentOptions::default() }) {
          Ok(nc) => {
            let new_inject = match &e.reload_context {
              Some(rc) => crate::bridges::decl::merge_component_inject(&loader.resolve_manifest_inject(&effective_manifest), rc.decl_inject.clone()),
              None => crate::bridges::decl::merge_component_inject(nc.inject_deps(), e.component.inject_deps().clone()),
            };
            nc.with_inject(new_inject)
          }
          Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
        };
        if let Err(er) = comps.try_replace(&e.component, new_comp.clone()) {
          return err(ReloadErrorPhase::Compile, er.to_string(), vec![]);
        }
        let fibers = comps.get(&new_comp).map(|r| r.fibers()).unwrap_or_default();
        let snaps = join_all(fibers.iter().map(|f| f.settle())).await;
        let (mut ids, mut msgs) = (Vec::new(), Vec::new());
        for (f, s) in fibers.iter().zip(snaps) {
          if !matches!(s, FiberSnapshot::Active) {
            ids.push(f.id());
            msgs.push(format!("fiber #{}: {s:?}", f.id()));
          }
        }
        if !ids.is_empty() {
          let rest = comps.replace(&new_comp, e.component);
          let _ = join_all(rest.iter().map(|f| f.settle())).await;
          return err(ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
        }
        if let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
          (slot.component, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest) = (new_comp, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest);
        }
        ReloadEvent::Reloaded { path: pstr, plugin_name: name, replaced_fibers: fibers.len() }
      }
    }

    async fn debounce_loop(hmr: Weak<Inner>, rx: mpsc::Receiver<Change>, overflow: Arc<AtomicBool>, cfg: HmrConfig) {
      let deb = WatchDebouncer::with_limits(cfg.debounce, cfg.max_wait, cfg.max_pending);
      run_debounced_channel_loop(rx, overflow, deb, move |batch| {
        let hmr = hmr.clone();
        async move {
          let Some(inner) = hmr.upgrade() else { return false };
          let h = WasmHmr { inner };
          let _g = h.inner.reload_lock.lock().await;
          if batch.overflowed {
            h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
            let mut keys: Vec<PathBuf> = lock(&h.inner.plugins).keys().cloned().collect();
            keys.sort();
            for p in keys {
              let ev = h.reload_one(&p, false).await;
              h.publish_event(ev);
            }
          } else {
            #[cfg(feature = "bridge-template")]
            let mut template_paths: Vec<PathBuf> = Vec::new();
            for ch in batch.items {
              match ch {
                Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) => {
                  let ev = h.reload_one(&p, true).await;
                  h.publish_event(ev);
                }
                Change::Css(p, href) => {
                  h.publish_event(ReloadEvent::CssUpdated { path: p.to_string_lossy().into_owned(), href, timestamp_ms: now_epoch_ms() });
                }
                #[cfg(feature = "bridge-template")]
                Change::Template(p) => template_paths.push(p),
              }
            }
            #[cfg(feature = "bridge-template")]
            if !template_paths.is_empty() {
              let reason = if template_paths.len() == 1 {
                format!("template invalidated: {}", template_paths[0].display())
              } else {
                format!("{} templates invalidated (including {})", template_paths.len(), template_paths[0].display())
              };
              h.publish_event(ReloadEvent::FullReload { reason });
            }
          }
          true
        }
      })
      .await;
    }

    fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
      let bytes = cordis_fs::read_bounded_bytes(path, max_bytes).ok()?;
      Some(blake3_hash(&bytes))
    }

    fn hash_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
      hash_bounded_file(&wasm_signature_sidecar_path(wasm_path), MAX_SIG_SIDECAR_BYTES)
    }

    fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
      let sidecar = crate::find_wasm_sidecar_manifest(wasm_path)?;
      hash_bounded_file(&sidecar, crate::bridges::decl::MAX_MANIFEST_FILE_BYTES)
    }

    fn sidecar_manifest_wasm_name(file_name: &str) -> Option<String> {
      const POSTCARD_SFX: &str = ".postcard";
      const MANIFEST_SFX: &str = ".manifest";
      if file_name.len() <= POSTCARD_SFX.len() || !file_name[file_name.len() - POSTCARD_SFX.len()..].eq_ignore_ascii_case(POSTCARD_SFX) {
        return None;
      }
      let stem = &file_name[..file_name.len() - POSTCARD_SFX.len()];
      if is_wasm_path(stem) {
        return Some(stem.to_owned());
      }
      if stem.len() > MANIFEST_SFX.len() && stem[stem.len() - MANIFEST_SFX.len()..].eq_ignore_ascii_case(MANIFEST_SFX) {
        let base = &stem[..stem.len() - MANIFEST_SFX.len()];
        if !base.is_empty() {
          return Some(format!("{base}.wasm"));
        }
      }
      None
    }

    fn canon(p: &Path) -> PathBuf {
      std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    }
  }

  #[cfg(feature = "bridge-hmr-http")]
  pub mod http {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use cordis_integrity::codec::encode_hex_lower;
    use cordis_integrity::{Blake3Hash, blake3_hash};
    use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie, parse_cookie_header_into};
    use cordis_server::sse::SseEvent;
    use futures_util::stream;
    use ntex::util::Bytes;
    use ntex::web;
    use tokio::sync::broadcast::error::RecvError;
    use url::{Host, Url};

    use super::watcher::WasmHmr;
    use super::{HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, ReloadEvent, decode_postcard, encode_postcard};
    const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";
    use cordis_core::now_epoch_ms;
    use cordis_server::sse::SSE_CONTENT_TYPE;

    pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
    pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
    pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
    pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
    pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

    pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[derive(Clone)]
    pub struct HmrHttpControl {
      hmr: WasmHmr,
      auth_token: Arc<str>,
      auth_digest: Blake3Hash,
      events_cookie_token: Arc<str>,
      events_cookie_digest: Blake3Hash,
    }

    fn random_hex_token_32() -> String {
      let mut bytes = [0u8; 32];
      if getrandom::fill(&mut bytes).is_ok() {
        return encode_hex_lower(&bytes);
      }
      static FALLBACK_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
      let mut seed = [0u8; 20];
      seed[..8].copy_from_slice(&FALLBACK_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed).to_le_bytes());
      seed[8..16].copy_from_slice(&now_epoch_ms().to_le_bytes());
      seed[16..20].copy_from_slice(&std::process::id().to_le_bytes());
      blake3_hash(&seed).to_hex()
    }

    impl HmrHttpControl {
      pub fn new(hmr: WasmHmr) -> Self {
        Self::with_token(hmr, random_hex_token_32())
      }

      pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
        let token = token.into();
        let auth_digest = blake3_hash(token.as_bytes());
        let events_cookie_token = if token.is_empty() { String::new() } else { random_hex_token_32() };
        let events_cookie_digest = blake3_hash(events_cookie_token.as_bytes());
        Self { hmr, auth_token: Arc::from(token), auth_digest, events_cookie_token: Arc::from(events_cookie_token), events_cookie_digest }
      }

      pub fn auth_token(&self) -> &str {
        &self.auth_token
      }

      pub async fn handle_ntex_request(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        if !is_valid_loopback_request(req) {
          return web::HttpResponse::Forbidden().body("forbidden");
        }
        match (req.method().as_str(), req.path()) {
          ("GET" | "HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js(req, req.method() == "HEAD"),
          ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => self.handle_events(req),
          ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => self.handle_reload(req, body).await,
          _ if !self.has_bearer(req) => web::HttpResponse::Unauthorized().body("unauthorized"),
          _ => web::HttpResponse::NotFound().body("not found"),
        }
      }

      fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
        expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
      }

      fn has_bearer(&self, req: &web::HttpRequest) -> bool {
        single_hdr(req, "authorization", 4096).is_some_and(|raw| {
          let s = raw.trim();
          s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
        })
      }

      fn has_cookie(&self, req: &web::HttpRequest) -> bool {
        let (mut bytes, mut pairs) = (0usize, 0usize);
        let mut cookies = HashMap::new();
        for v in req.headers().get_all("cookie") {
          bytes += v.as_bytes().len();
          let Some(raw) = (bytes <= 4096).then(|| v.to_str().ok()).flatten() else {
            return false;
          };
          pairs += raw.split(';').filter(|s| s.contains('=')).count();
          if pairs > 64 {
            return false;
          }
          parse_cookie_header_into(raw, &mut cookies);
        }
        cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
      }

      fn handle_client_js(&self, req: &web::HttpRequest, head: bool) -> web::HttpResponse {
        if self.auth_token.is_empty() || self.events_cookie_token.is_empty() {
          return web::HttpResponse::Unauthorized().body("unauthorized");
        }
        let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
        let Ok(cookie) = format_set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts) else {
          return web::HttpResponse::InternalServerError().body("invalid cookie");
        };
        let mut r = if head { web::HttpResponse::NoContent() } else { web::HttpResponse::Ok() };
        r.set_header("cache-control", "no-store").set_header("set-cookie", cookie);
        if head {
          apply_cors(&mut r, req);
          return r.build();
        }
        r.set_header("content-type", JS_CONTENT_TYPE).body(HMR_CLIENT_JS)
      }

      async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        let ct_ok = single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE));
        if !ct_ok {
          return web::HttpResponse::UnsupportedMediaType().body("requires application/x-postcard");
        }
        let parsed = if body.is_empty() {
          HmrReloadRequest::default()
        } else {
          match decode_postcard::<HmrReloadRequest>(&body) {
            Ok(v) => v,
            Err(e) => return web::HttpResponse::BadRequest().body(e.to_string()),
          }
        };
        let results = self.hmr.reload_paths(&parsed.paths).await;
        web::HttpResponse::Ok().set_header("content-type", POSTCARD_CONTENT_TYPE).body(encode_postcard(&HmrReloadResponse { results }).unwrap_or_default())
      }

      fn handle_events(&self, req: &web::HttpRequest) -> web::HttpResponse {
        let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
        let body = stream::unfold((true, rx, seq), |(first, mut rx, mut s)| async move {
          let mk = |seq, event| HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
          let env = if first {
            mk(s, ReloadEvent::Connected { latest_seq: s })
          } else {
            match rx.recv().await {
              Ok(env) => {
                s = env.seq;
                env
              }
              Err(RecvError::Lagged(n)) => mk(s, ReloadEvent::FullReload { reason: format!("lagged {n}") }),
              Err(RecvError::Closed) => return None,
            }
          };
          Some((Ok::<Bytes, std::io::Error>(encode_sse(&env)), (false, rx, s)))
        });
        let mut resp = web::HttpResponse::Ok();
        resp.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache");
        apply_cors(&mut resp, req);
        resp.streaming(Box::pin(body))
      }

      pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        for (path, route) in [(HMR_CLIENT_ROUTE, web::get()), (HMR_CLIENT_ROUTE, web::head()), (HMR_EVENTS_ROUTE, web::get()), (HMR_RELOAD_ROUTE, web::post())] {
          let c = self.clone();
          cfg.route(
            path,
            route.to(move |req: web::HttpRequest, body: Bytes| {
              let c = c.clone();
              async move { c.handle_ntex_request(&req, body).await }
            }),
          );
        }
      }
    }

    fn apply_cors(resp: &mut web::HttpResponseBuilder, req: &web::HttpRequest) {
      if let Some(o) = single_hdr(req, "origin", 128).map(str::trim).filter(|o| is_loopback(o, false)) {
        resp.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
      }
    }

    fn is_valid_loopback_request(req: &web::HttpRequest) -> bool {
      if !single_hdr(req, "host", 128).is_some_and(|h| {
        let h = h.trim();
        !h.is_empty() && !h.contains(['/', '?', '#', '@', '\\']) && is_loopback(&format!("http://{h}"), false)
      }) {
        return false;
      }
      let allow_ss = matches!((req.method().as_str(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
      let mut saw_ss = false;
      let mut sfs_count = 0usize;
      for v in req.headers().get_all("sec-fetch-site") {
        sfs_count += 1;
        if sfs_count > 1 {
          return false;
        }
        let Some(t) = (v.as_bytes().len() <= 32).then(|| v.to_str().ok()).flatten() else {
          return false;
        };
        match t.trim().to_ascii_lowercase().as_str() {
          "same-origin" | "none" => {}
          "same-site" if allow_ss => saw_ss = true,
          _ => return false,
        }
      }
      let hdr_ok = [("origin", 128, false), ("referer", 2048, true)]
        .into_iter()
        .all(|(n, max, ap)| req.headers().get_all(n).all(|v| v.as_bytes().len() <= max && v.to_str().is_ok_and(|s| is_loopback(s.trim(), ap))));
      hdr_ok && (!saw_ss || req.headers().contains_key("origin") || req.headers().contains_key("referer"))
    }

    fn is_loopback(raw: &str, allow_path: bool) -> bool {
      let Some(url) = (!raw.contains('\\')).then(|| Url::parse(raw).ok()).flatten() else {
        return false;
      };
      if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() || url.port() == Some(0) {
        return false;
      }
      let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
      if after.split(['/', '?', '#']).next().unwrap_or("").contains('@') {
        return false;
      }
      let ok = match url.host() {
        Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
        Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
        _ => false,
      };
      ok && (allow_path || (url.path() == "/" && url.query().is_none() && url.fragment().is_none() && !raw.ends_with(['/', ':', '?', '#'])))
    }

    fn single_hdr<'a>(req: &'a web::HttpRequest, name: &str, max: usize) -> Option<&'a str> {
      let mut it = req.headers().get_all(name);
      let v = it.next()?;
      (it.next().is_none() && v.as_bytes().len() <= max).then(|| v.to_str().ok()).flatten()
    }

    #[derive(serde::Serialize)]
    #[serde(untagged)]
    enum SseEventPayload<'a> {
      Connected { latest_seq: u64 },
      FullReload { reason: &'a str },
      Reloaded { path: &'a str, plugin_name: &'a str, replaced_fibers: usize },
      Failed { path: &'a str, error: &'a super::ReloadError },
      Skipped { path: &'a str, reason: &'a str },
      Custom { event: &'a str, payload: &'a str },
      CssUpdated { path: &'a str, href: &'a str, timestamp_ms: u64 },
    }

    impl<'a> From<&'a ReloadEvent> for SseEventPayload<'a> {
      fn from(ev: &'a ReloadEvent) -> Self {
        match ev {
          ReloadEvent::Connected { latest_seq } => Self::Connected { latest_seq: *latest_seq },
          ReloadEvent::FullReload { reason } => Self::FullReload { reason },
          ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Self::Reloaded { path, plugin_name, replaced_fibers: *replaced_fibers },
          ReloadEvent::Failed { path, error } => Self::Failed { path, error },
          ReloadEvent::Skipped { path, reason } => Self::Skipped { path, reason },
          ReloadEvent::Custom { event, payload } => Self::Custom { event, payload },
          ReloadEvent::CssUpdated { path, href, timestamp_ms } => Self::CssUpdated { path, href, timestamp_ms: *timestamp_ms },
        }
      }
    }

    #[derive(serde::Serialize)]
    struct SseWireEnvelope<'a> {
      seq: u64,
      timestamp_ms: u64,
      #[serde(rename = "type")]
      event_type: &'static str,
      event: SseEventPayload<'a>,
    }

    fn encode_sse(env: &HmrEventEnvelope) -> Bytes {
      let wire = SseWireEnvelope { seq: env.seq, timestamp_ms: env.timestamp_ms, event_type: env.event.event_type(), event: SseEventPayload::from(&env.event) };
      let data = serde_json::to_string(&wire).unwrap_or_default();
      SseEvent::new().id(env.seq.to_string()).and_then(|e| e.event(env.event.event_type())).map(|e| Bytes::from(e.data(&data).into_bytes().to_vec())).unwrap_or_default()
    }

    #[doc(hidden)]
    pub const HMR_CLIENT_JS: &str = include_str!("../../cordis-cli/assets/hmr_client.js");

    pub struct HmrServerHandle {
      addr: SocketAddr,
      server: ntex::server::Server,
      system: ntex::rt::System,
      thread: Option<std::thread::JoinHandle<()>>,
    }

    impl HmrServerHandle {
      pub fn addr(&self) -> SocketAddr {
        self.addr
      }

      pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
        let bind_addr = loopback_bind_addr(port);
        let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| format!("bind HMR server on {bind_addr}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<(ntex::server::Server, ntex::rt::System), String>>();
        let thread = std::thread::Builder::new()
          .name("cordis-dev-hmr".into())
          .spawn(move || {
            ntex::rt::System::new("cordis-dev-hmr", ntex::rt::DefaultRuntime).block_on(async move {
              let srv = ntex::web::HttpServer::new(async move |_| {
                let c = ctrl.clone();
                ntex::web::App::new().configure(move |cfg| c.configure_ntex(cfg))
              })
              .workers(1)
              .disable_signals()
              .listen(listener, ntex::SharedCfg::new("cordis-dev-hmr"));
              match srv {
                Ok(bound) => {
                  let handle = bound.run();
                  let _ = tx.send(Ok((handle.clone(), ntex::rt::System::current())));
                  let _ = handle.await;
                }
                Err(e) => {
                  let _ = tx.send(Err(e.to_string()));
                }
              }
            });
          })
          .map_err(|e| format!("spawn HMR server thread: {e}"))?;
        let (server, system) = rx.await.map_err(|_| "HMR server thread terminated before ready".to_string())??;
        Ok(Self { addr, server, system, thread: Some(thread) })
      }

      pub async fn shutdown(mut self) {
        self.server.stop(true).await;
        self.system.stop();
        if let Some(t) = self.thread.take() {
          let _ = tokio::task::spawn_blocking(move || {
            let _ = t.join();
          })
          .await;
        }
      }
    }
  }
}

pub mod build_types {
  use std::fmt;
  use std::path::{Path, PathBuf};

  use cordis_fs::{ensure_parent, non_empty_parent, parent_dir_or_dot, read_bounded_bytes, read_bounded_bytes_async};
  use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65SecretKey, Zeroizing};
  use serde::{Deserialize, Serialize};

  use crate::bridges::decl::load_confined_sidecar_manifest;
  use crate::{decode_postcard, find_forbidden_native_extension, is_wasm_path};

  pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
  pub const DEFAULT_WIT_WORLD: &str = "plugin";
  pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
  pub const SECRET_KEY_FILE_VERSION: u16 = 1;
  pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
  pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
  pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;

  #[derive(Serialize, Deserialize)]
  pub struct SecretKeyFileEnvelope {
    pub version: u16,
    pub secret_key_bytes: Zeroizing<Vec<u8>>,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum PluginToolchain {
    Auto,
    Rust,
  }

  impl PluginToolchain {
    pub fn parse(raw: &str) -> Result<Self, String> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Self::Auto),
        "rust" | "rs" | "cargo" => Ok(Self::Rust),
        o => Err(format!(
          "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; \
           for other languages, configure an explicit `build: [...]` command in cordis.yml)"
        )),
      }
    }

    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Auto => "auto",
        Self::Rust => "rust",
      }
    }
  }

  impl fmt::Display for PluginToolchain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }

  pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
    match raw.trim() {
      "plugin" => Ok("plugin"),
      o => Err(format!("unsupported WIT world \"{o}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct PluginPolicyError {
    pub path: String,
    pub reason: String,
  }

  impl fmt::Display for PluginPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "plugin policy violation for {:?}: {}", self.path, self.reason)
    }
  }
  impl std::error::Error for PluginPolicyError {}

  pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
    let t = path.trim();
    let perr = |r: String| PluginPolicyError { path: path.into(), reason: r };
    if t.is_empty() {
      Err(perr("plugin path cannot be empty".into()))
    } else if let Some(ext) = find_forbidden_native_extension(t) {
      Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")))
    } else if !is_wasm_path(t) {
      Err(perr("only .wasm plugin modules are supported".into()))
    } else {
      Ok(())
    }
  }

  fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
      One(String),
      Many(Vec<String>),
      Null,
    }
    Ok(match OneOrMany::deserialize(d)? {
      OneOrMany::One(s) => vec![s],
      OneOrMany::Many(v) => v,
      OneOrMany::Null => Vec::new(),
    })
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PluginBuildConfig {
    #[serde(default)]
    pub id: Option<String>,
    pub source: String,
    #[serde(default)]
    pub toolchain: Option<PluginToolchain>,
    #[serde(default)]
    pub world: Option<String>,
    #[serde(default)]
    pub sign_key: Option<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_ignore: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_extensions: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub build: Vec<String>,
    #[serde(alias = "name")]
    pub output: String,
    #[serde(default)]
    pub artifact: Option<String>,
  }

  impl PluginBuildConfig {
    pub fn validate(&self) -> Result<(), PluginPolicyError> {
      let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
      if self.source.trim().is_empty() {
        return Err(perr("plugin build `source` path cannot be empty"));
      }
      validate_wasm_plugin_path(&self.output)?;
      if let Some(ref a) = self.artifact {
        validate_wasm_plugin_path(a)?;
      }
      if let Some(ref w) = self.world {
        validate_wit_world(w).map_err(|r| perr(&r))?;
      }
      if self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()) {
        return Err(perr("plugin build `sign_key` path cannot be empty"));
      }
      if self.build.first().is_some_and(|p| p.trim().is_empty()) {
        return Err(perr("plugin build command program (argv[0]) cannot be empty"));
      }
      Ok(())
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct BuildRunOptions {
    pub target: String,
    pub world: Option<String>,
    pub release: bool,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
  }

  impl Default for BuildRunOptions {
    fn default() -> Self {
      Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
    }
  }

  pub fn resolve_wasm_signing_plugin_name(wasm_path: &Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
    explicit_override
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(String::from)
      .or_else(|| load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m.name).filter(|s| !s.trim().is_empty()))
      .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
      .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
  }

  pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let meta = std::fs::metadata(path).map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
      let mode = meta.permissions().mode() & 0o777;
      if mode & 0o077 != 0 {
        return Err(format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode));
      }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
  }

  pub fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
    if b.len() == ML_DSA_65_SECRET_KEY_LEN {
      return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
    }
    let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
    if env.version != SECRET_KEY_FILE_VERSION {
      return Err(format!("unsupported secret key version {} in {}", env.version, p.display()));
    }
    MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
  }

  pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
    decode_secret_key(&Zeroizing::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| format!("read secret key: {e}"))?), p)
  }

  pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
    let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| format!("read secret key: {e}"))?;
    decode_secret_key(&Zeroizing::new(raw), p)
  }

  fn random_temp_sibling(p: &Path) -> std::result::Result<PathBuf, String> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&r);
    let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
    Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
  }

  fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    let parent = parent_dir_or_dot(p);
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
    let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
    let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
    if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
      drop(f);
      let _ = std::fs::remove_file(p);
      return Err(format!("write {lbl}: {e}"));
    }
    Ok(())
  }

  pub fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
    use std::io::ErrorKind;
    ensure_parent(p)?;
    match std::fs::symlink_metadata(p) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
      Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
      Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("inspect {lbl}: {e}")),
    }
    let tmp = random_temp_sibling(p)?;
    create_and_write_file(&tmp, b, mode, "temp key")?;
    std::fs::rename(&tmp, p).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("replace {lbl}: {e}")
    })
  }

  pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
    write_file_atomic_with_mode(p, b, 0o644, lbl, true)
  }

  pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<crate::TrustStore, String> {
    let mut store = crate::TrustStore::new();
    for raw in paths {
      let res = match base {
        Some(b) => cordis_fs::resolve_relative_path(b, raw),
        None => PathBuf::from(raw),
      };
      store.extend_from(crate::TrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?);
    }
    Ok(store)
  }

  #[derive(Debug, Clone)]
  pub struct KeygenOutput {
    pub secret_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: cordis_integrity::Blake3Hash,
  }
  impl fmt::Display for KeygenOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}", self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex())
    }
  }

  #[derive(Debug, Clone)]
  pub struct SignWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
    pub plugin_name: String,
  }
  impl fmt::Display for SignWasmOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
        self.wasm_path.display(),
        self.signature_path.display(),
        self.plugin_name,
        self.digest.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  #[derive(Debug, Clone)]
  pub struct SignLedgerOutput {
    pub ledger_path: PathBuf,
    pub signature_path: PathBuf,
    pub entry_count: u64,
    pub head_hash: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
  }
  impl fmt::Display for SignLedgerOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
        self.ledger_path.display(),
        self.signature_path.display(),
        self.entry_count,
        self.head_hash.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  #[derive(Debug, Clone)]
  pub struct VerifyLedgerOutput {
    pub ledger_path: PathBuf,
    pub signature_path: Option<PathBuf>,
    pub entry_count: u64,
    pub head_hash: cordis_integrity::Blake3Hash,
    pub signer_key_id: Option<cordis_integrity::Blake3Hash>,
  }
  impl fmt::Display for VerifyLedgerOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match (&self.signature_path, &self.signer_key_id) {
        (Some(sig), Some(kid)) => write!(
          f,
          "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
          self.ledger_path.display(),
          sig.display(),
          self.entry_count,
          self.head_hash.to_hex(),
          kid.to_hex()
        ),
        _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
      }
    }
  }

  #[derive(Debug, Clone)]
  pub struct VerifyWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
    pub plugin_name: Option<String>,
  }
  impl fmt::Display for VerifyWasmOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
        self.wasm_path.display(),
        self.signature_path.display(),
        self.plugin_name.as_deref().unwrap_or("<unspecified>"),
        self.digest.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  const MAX_WASM_BYTES: usize = 64 * 1024 * 1024;
  const MAX_LEDGER_BYTES: usize = 16 * 1024 * 1024;
  const MAX_SIG_BYTES: usize = 256 * 1024;

  fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
    let b = read_bounded_bytes(p, MAX_WASM_BYTES).map_err(|e| format!("read wasm: {e}"))?;
    crate::validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
    Ok(b)
  }

  pub fn keygen_to_files(out_secret: &str, out_public: &str, force: bool) -> Result<KeygenOutput, String> {
    use cordis_integrity::codec::PostcardCodec;
    let (sk_p, pk_p) = (PathBuf::from(out_secret), PathBuf::from(out_public));
    let kp = cordis_integrity::MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
    let key_id = kp.public_key().key_id();
    let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec()) };
    let sk_b = Zeroizing::new(crate::encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?);
    let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
    write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", force)?;
    if let Err(err) = write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", force) {
      if !force {
        let _ = std::fs::remove_file(&sk_p);
      }
      return Err(err);
    }
    Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, key_id })
  }

  pub fn sign_wasm_file(wasm_path: &str, secret_key_path: &str, plugin_name: Option<&str>, out_path: Option<&str>) -> Result<SignWasmOutput, String> {
    let wp = PathBuf::from(wasm_path);
    let sk_path = Path::new(secret_key_path);
    validate_secret_key_permissions(sk_path)?;
    let (bytes, sk) = (read_valid_wasm(&wp)?, load_secret_key(sk_path)?);
    let pname = resolve_wasm_signing_plugin_name(&wp, plugin_name, None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
    let env = crate::sign_wasm_artifact(&sk, &bytes, Some(pname.clone()), None).map_err(|e| format!("sign failed: {e}"))?;
    let sp = out_path.map_or_else(|| crate::wasm_signature_sidecar_path(&wp), PathBuf::from);
    write_file_atomic(&sp, &crate::encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
    Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: pname })
  }

  pub fn sign_ledger_file(ledger_path: &str, secret_key_path: &str, out_path: Option<&str>) -> Result<SignLedgerOutput, String> {
    let lp = PathBuf::from(ledger_path);
    let sk_path = Path::new(secret_key_path);
    validate_secret_key_permissions(sk_path)?;
    let raw = read_bounded_bytes(&lp, MAX_LEDGER_BYTES).map_err(|e| format!("read ledger: {e}"))?;
    let ledger = cordis_integrity::IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
    let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
    let sp = out_path.map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
    write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
    Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
  }

  pub fn verify_ledger_file(ledger_path: &str, sig_path: Option<&str>, trust_keys: &[String]) -> Result<VerifyLedgerOutput, String> {
    let lp = PathBuf::from(ledger_path);
    let raw = read_bounded_bytes(&lp, MAX_LEDGER_BYTES).map_err(|e| format!("read ledger: {e}"))?;
    let ledger = cordis_integrity::IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
    let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
    if sig_path.is_none() && trust_keys.is_empty() {
      return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
    }
    if trust_keys.is_empty() {
      return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
    }
    let sp = sig_path.map_or_else(|| cordis_integrity::LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
    let sig_raw = read_bounded_bytes(&sp, MAX_SIG_BYTES).map_err(|e| format!("read checkpoint: {e}"))?;
    let cp = cordis_integrity::LedgerCheckpoint::from_postcard(&sig_raw).map_err(|e| format!("invalid checkpoint: {e}"))?;
    let store = load_trust_store_from_paths(trust_keys, None)?;
    let Some(pk) = store.get(&cp.key_id) else {
      return Err(format!("verify checkpoint failed: untrusted signer key {}", cp.key_id.to_hex()));
    };
    ledger.verify_checkpoint(&cp, pk).map_err(|e| format!("verify checkpoint failed: {e}"))?;
    Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
  }

  pub fn verify_wasm_file(wasm_path: &str, sig_path: Option<&str>, trust_keys: &[String], plugin_name: Option<&str>) -> Result<VerifyWasmOutput, String> {
    if trust_keys.is_empty() {
      return Err("missing required `--trust-key <path>` to verify WASM signature".to_owned());
    }
    let wp = PathBuf::from(wasm_path);
    let bytes = read_valid_wasm(&wp)?;
    let sp = sig_path.map_or_else(|| crate::wasm_signature_sidecar_path(&wp), PathBuf::from);
    let raw = read_bounded_bytes(&sp, MAX_SIG_BYTES).map_err(|e| format!("read sig: {e}"))?;
    let env = crate::decode_wasm_envelope(&raw).map_err(|e| format!("invalid sig: {e}"))?;
    let store = load_trust_store_from_paths(trust_keys, None)?;
    crate::verify_wasm_envelope(&store, &bytes, &env, plugin_name, None).map_err(|e| format!("verify failed: {e}"))?;
    Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: env.body.plugin_name })
  }
}

#[cfg(feature = "bridge-builder")]
pub mod builder {
  use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
  use std::fmt;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::time::Instant;

  use cordis_fs::{ConfineError, GlobMatcher, WatchFilter, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, resolve_relative_path};
  use cordis_integrity::MlDsa65SecretKey;
  use tokio::process::Command;
  use tokio::sync::Semaphore;

  use crate::bridges::build_types::{
    BuildRunOptions, DEFAULT_WIT_WORLD, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, PluginBuildConfig, PluginPolicyError, PluginToolchain, load_secret_key, resolve_wasm_signing_plugin_name,
    validate_secret_key_permissions, validate_wit_world,
  };
  use crate::bridges::hmr::DEFAULT_IGNORED_WATCH_DIRS;
  use crate::{WasmSignedEnvelope, encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, wasm_signature_sidecar_path};

  use crate::bridges::build_types::write_file_atomic;

  type Result<T> = std::result::Result<T, BuildError>;

  const MAX_PLUGIN_MANIFESTS: usize = 128;

  const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
    &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "WASI_SDK_PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];

  fn host_cargo_target_dir() -> Option<std::ffi::OsString> {
    std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty())
  }

  fn resolve_cargo_target_root(spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
    let raw = if spec.uses_preset_build {
      host_cargo_target_dir().map(PathBuf::from)
    } else {
      env_map.and_then(|m| m.get("CARGO_TARGET_DIR")).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| host_cargo_target_dir().map(PathBuf::from))
    };
    raw.map(|p| resolve_relative_path(&spec.source_dir, p)).unwrap_or_else(|| spec.source_dir.join("target"))
  }

  fn apply_preset_build_env(cmd: &mut Command, prog: &str) {
    cmd.env_clear();
    for key in PRESET_BUILD_HOST_ENV_ALLOWLIST {
      if let Some(val) = std::env::var_os(key)
        && (*key != "CARGO_TARGET_DIR" || !val.is_empty())
      {
        cmd.env(key, val);
      }
    }
    if matches!(prog, "clang" | "clang++")
      && let Some(sdk) = std::env::var_os("WASI_SDK_PATH").filter(|s| !s.is_empty())
    {
      let bin = PathBuf::from(sdk).join("bin");
      if bin.join(prog).is_file() {
        let mut ps = vec![bin];
        if let Some(p) = std::env::var_os("PATH") {
          ps.extend(std::env::split_paths(&p));
        }
        if let Ok(j) = std::env::join_paths(ps) {
          cmd.env("PATH", j);
        }
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum BuildError {
    Policy(PluginPolicyError),
    Message(String),
  }
  impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Policy(e) => write!(f, "{e}"),
        Self::Message(m) => f.write_str(m),
      }
    }
  }
  impl std::error::Error for BuildError {}
  impl From<PluginPolicyError> for BuildError {
    fn from(e: PluginPolicyError) -> Self {
      Self::Policy(e)
    }
  }

  #[derive(Debug, Clone)]
  pub struct ResolvedPluginBuild {
    pub id: String,
    pub explicit_id: Option<String>,
    pub source_dir: PathBuf,
    pub toolchain: PluginToolchain,
    pub sign_key_path: Option<PathBuf>,
    pub watch_ignore: Vec<String>,
    pub ignore_dirs: Vec<String>,
    pub watch_extensions: Vec<String>,
    pub output_path: PathBuf,
    pub artifact_path: Option<PathBuf>,
    pub command_steps: Vec<Vec<String>>,
    pub uses_default_cargo: bool,
    pub uses_preset_build: bool,
    pub target: String,
    pub world: String,
    pub release: bool,
  }

  #[derive(Debug, Clone)]
  pub struct PluginBuildSuccess {
    pub id: String,
    pub output_path: PathBuf,
    pub bytes: usize,
    pub duration_ms: u64,
    pub signed: bool,
  }

  #[derive(Debug, Clone, Default)]
  pub struct BuildSummary {
    pub outcomes: Vec<PluginBuildOutcome>,
  }
  impl ResolvedPluginBuild {
    pub fn command_steps(&self) -> &[Vec<String>] {
      &self.command_steps
    }
  }
  #[derive(Debug, Clone)]
  pub enum PluginBuildOutcome {
    Success(PluginBuildSuccess),
    Failed { id: String, error: BuildError },
  }
  impl BuildSummary {
    pub fn all_succeeded(&self) -> bool {
      self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
    }
  }

  fn argv(s: &str) -> Vec<String> {
    s.split_whitespace().map(ToString::to_string).collect()
  }
  fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
  }
  fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
  }
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum PackageBuild {
    Bool(bool),
    Other(serde::de::IgnoredAny),
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoPackage {
    name: Option<String>,
    build: Option<PackageBuild>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoLib {
    name: Option<String>,
    #[serde(rename = "proc-macro", alias = "proc_macro")]
    proc_macro: Option<bool>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum CargoDepSpec {
    Table { path: Option<String>, workspace: Option<bool> },
    Other(serde::de::IgnoredAny),
  }

  impl CargoDepSpec {
    fn path(&self) -> Option<&str> {
      match self {
        Self::Table { path: Some(p), .. } => Some(p.as_str()),
        _ => None,
      }
    }
    fn is_workspace(&self) -> bool {
      matches!(self, Self::Table { workspace: Some(true), .. })
    }
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoWorkspace {
    members: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoTargetDeps {
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: BTreeMap<String, CargoDepSpec>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoManifest {
    package: Option<CargoPackage>,
    lib: Option<CargoLib>,
    workspace: Option<CargoWorkspace>,
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default)]
    target: BTreeMap<String, CargoTargetDeps>,
    #[serde(default)]
    patch: BTreeMap<String, BTreeMap<String, CargoDepSpec>>,
    #[serde(default)]
    replace: BTreeMap<String, CargoDepSpec>,
  }

  pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
    dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
  }

  pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> Result<PluginToolchain> {
    match cfg {
      Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir).ok_or_else(|| {
        bmsg(format!(
          "unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` \
         or configure an explicit `build: [...]` command in cordis.yml",
          dir.display()
        ))
      }),
      Some(tc) => Ok(tc),
    }
  }

  fn resolve_cargo_wasm_filename(source_dir: &Path) -> Option<String> {
    let raw = cordis_fs::read_bounded_string_nofollow(&source_dir.join("Cargo.toml"), MAX_CONFIG_FILE_BYTES).ok()?;
    let parsed: CargoManifest = toml::from_str(&raw).ok()?;
    let name = parsed.lib.as_ref().and_then(|l| l.name.as_deref()).or_else(|| parsed.package.as_ref().and_then(|p| p.name.as_deref()))?.trim();
    if name.is_empty() {
      return None;
    }
    Some(format!("{}.wasm", name.replace('-', "_")))
  }

  pub fn preset_build_steps(tc: PluginToolchain, _dir: &Path, target: &str, _world: &str, release: bool, _output: &Path) -> Vec<Vec<String>> {
    match tc {
      PluginToolchain::Auto | PluginToolchain::Rust => {
        vec![argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))]
      }
    }
  }

  pub fn preset_required_binaries(tc: PluginToolchain, dir: &Path) -> Vec<String> {
    let mut bins = Vec::new();
    for step in preset_build_steps(tc, dir, "wasm32-wasip2", DEFAULT_WIT_WORLD, false, Path::new("out.wasm")) {
      if let Some(prog) = step.first()
        && !bins.iter().any(|b| b == prog)
      {
        bins.push(prog.clone());
      }
    }
    bins
  }

  pub fn matches_source_watch_path_with_filters(rel_path: &str, tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
    let norm = rel_path.replace('\\', "/");
    let t = norm.trim_start_matches("./").trim_start_matches('/');
    if t.is_empty() || t.split('/').any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s)) || ignore_matcher.is_some_and(|m| m.is_match(t)) {
      return false;
    }
    let (names, exts): (&[&str], &[&str]) = match tc {
      PluginToolchain::Auto | PluginToolchain::Rust => (&["Cargo.toml", "Cargo.lock"], &["rs", "toml", "wit"]),
    };
    let p = Path::new(t);
    if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(&n)) {
      return true;
    }
    p.extension()
      .and_then(|e| e.to_str())
      .map(str::to_ascii_lowercase)
      .is_some_and(|ext| exts.contains(&ext.as_str()) || extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(&ext)))
  }

  pub fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> Result<WatchFilter> {
    let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
    Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
      if is_dir {
        let norm = rel.replace('\\', "/");
        let t = norm.trim_start_matches("./").trim_start_matches('/');
        !t.is_empty() && !t.split('/').any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s)) && !m.as_ref().is_some_and(|g| g.is_match(t))
      } else {
        matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref())
      }
    })))
  }

  fn push_path_deps(t: &BTreeMap<String, CargoDepSpec>, pfx: &str, out: &mut Vec<(String, String)>) {
    for (n, v) in t {
      if let Some(dp) = v.path() {
        out.push((format!("{pfx} `{n}`"), dp.to_owned()));
      }
    }
  }

  fn collect_override_path_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
    for (src, t) in &parsed.patch {
      push_path_deps(t, &format!("patch.{src}"), out);
    }
    push_path_deps(&parsed.replace, "replace", out);
  }

  fn walk_dep_tables(parsed: &CargoManifest, mut visit: impl FnMut(&str, &BTreeMap<String, CargoDepSpec>)) {
    for (s, t) in [("dependencies", &parsed.dependencies), ("dev-dependencies", &parsed.dev_dependencies), ("build-dependencies", &parsed.build_dependencies)] {
      visit(s, t);
    }
    for (cfg, td) in &parsed.target {
      for (s, t) in [("dependencies", &td.dependencies), ("dev-dependencies", &td.dev_dependencies), ("build-dependencies", &td.build_dependencies)] {
        visit(&format!("target.{cfg}.{s}"), t);
      }
    }
  }

  fn collect_local_path_deps(parsed: &CargoManifest, include_workspace_deps: bool, out: &mut Vec<(String, String)>) {
    walk_dep_tables(parsed, |pfx, t| push_path_deps(t, pfx, out));
    if include_workspace_deps && let Some(ref ws) = parsed.workspace {
      push_path_deps(&ws.dependencies, "workspace.dependencies", out);
    }
    collect_override_path_deps(parsed, out);
  }

  fn collect_workspace_inherited_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
    walk_dep_tables(parsed, |pfx, t| {
      for (n, v) in t {
        if v.is_workspace() {
          out.push((format!("{pfx} `{n}`"), n.clone()));
        }
      }
    });
  }

  fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> Result<()> {
    let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
      Ok(d) => d,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
      Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
        if cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) {
          return Ok(());
        }
        return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}")));
      }
      Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
    };
    for (name, rel) in [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")] {
      if cargo_dir.symlink_metadata(name).is_ok() {
        return Err(pol(format!("forbidden Cargo config `{rel}` in {lbl}")));
      }
    }
    Ok(())
  }

  fn load_workspace_manifests(root: &Path, excludes: &[String], members: &[String], pol: &impl Fn(String) -> BuildError) -> Result<Vec<PathBuf>> {
    let member_m = GlobMatcher::try_new(members).map_err(|e| pol(format!("invalid workspace glob: {e}")))?;
    let ex_m = (!excludes.is_empty()).then(|| GlobMatcher::try_new(excludes)).transpose().map_err(|e| pol(format!("invalid workspace exclude glob: {e}")))?;
    let excluded = |rel: &str| ex_m.as_ref().is_some_and(|ex| ex.is_match(rel) || rel.match_indices('/').any(|(i, _)| ex.is_match(&rel[..i])));
    let (mut dirs, mut has_glob) = (Vec::new(), false);
    for raw in members {
      if raw.contains(['*', '?', '[']) {
        has_glob = true;
        continue;
      }
      let rel = raw.trim_start_matches("./").trim_end_matches('/');
      if !excluded(rel) {
        let p = root.join(raw);
        if !p.join("Cargo.toml").is_file() {
          return Err(pol(format!("workspace member `{raw}` missing Cargo.toml")));
        }
        dirs.push(p);
      }
    }
    if has_glob {
      let mut seen = HashSet::new();
      let mut stack = vec![(root.to_path_buf(), String::new())];
      while let Some((cur, rel_prefix)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
          continue;
        };
        for entry in rd.flatten() {
          let Ok(ft) = entry.file_type() else {
            continue;
          };
          if !ft.is_dir() && !ft.is_symlink() {
            continue;
          }
          let name_os = entry.file_name();
          let Some(name) = name_os.to_str() else {
            continue;
          };
          if DEFAULT_IGNORED_WATCH_DIRS.contains(&name) {
            continue;
          }
          let rel = if rel_prefix.is_empty() { name.to_owned() } else { format!("{rel_prefix}/{name}") };
          if excluded(&rel) {
            continue;
          }
          let path = entry.path();
          if member_m.is_match(&rel) && path.is_dir() {
            let canon = canonicalize_under_canon_root(root, &path, true).map_err(|e| match e {
              ConfineError::Escapes => pol(format!("workspace member `{}` escapes plugin root", path.display())),
              ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("workspace dir `{}` unreadable: {err}", path.display())),
            })?;
            if seen.insert(canon) && path.join("Cargo.toml").is_file() {
              dirs.push(path.clone());
            }
          }
          if ft.is_dir() {
            stack.push((path, rel));
          }
        }
      }
    }
    Ok(dirs)
  }

  fn load_confined_cargo_manifest(dir: &Path) -> Option<CargoManifest> {
    let m = canonicalize_under_canon_root(dir, &dir.join("Cargo.toml"), true).ok()?;
    let text = cordis_fs::read_bounded_string_nofollow(&m, MAX_CONFIG_FILE_BYTES).ok()?;
    toml::from_str(&text).ok()
  }

  fn find_enclosing_workspace_root(root: &Path, home: Option<&Path>, pol: &impl Fn(String) -> BuildError) -> Option<(PathBuf, CargoManifest)> {
    if load_confined_cargo_manifest(root)?.workspace.is_some() {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      let Some(parsed) = load_confined_cargo_manifest(anc) else { continue };
      let Some(ref ws) = parsed.workspace else { continue };
      let members = ws.members.as_deref()?;
      if members.is_empty() || members.iter().any(|raw| has_traversal_or_abs(Path::new(raw))) {
        return None;
      }
      let member_dirs = load_workspace_manifests(anc, &ws.exclude, members, pol).ok()?;
      if member_dirs.iter().any(|md| canonicalize_under_canon_root(anc, md, true).ok().as_deref() == Some(root)) {
        return Some((anc.to_path_buf(), parsed));
      }
      return None;
    }
    None
  }

  fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
    if !canon_dep.is_dir() || load_confined_cargo_manifest(&canon_dep)?.package.as_ref().and_then(|p| p.name.as_deref()) != Some("cordis-package-sdk") {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      if load_confined_cargo_manifest(anc).is_some_and(|p| p.workspace.is_some()) && canon_dep.starts_with(anc) {
        return Some((anc.to_path_buf(), canon_dep));
      }
    }
    None
  }

  /// Fail-closed pre-build gate for Rust plugin sources, reusing `GlobMatcher` and
  /// `load_workspace_manifests` while enforcing symlink and path-traversal containment.
  pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> Result<()> {
    let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
    let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
    if !root.is_dir() {
      return Err(pol("source path is not a directory".into()));
    }
    let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
    for anc in root.ancestors().skip(1) {
      if home.as_deref() == Some(anc) {
        break;
      }
      check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
    }
    let enclosing_ws = find_enclosing_workspace_root(&root, home.as_deref(), &pol);
    let confinement_root = enclosing_ws.as_ref().map_or(root.as_path(), |(p, _)| p.as_path());
    let scope_label = if enclosing_ws.is_some() { "workspace root" } else { "plugin root" };
    let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> Result<PathBuf> {
      canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
      })
    };
    let mut allowed_sdk_ws: Option<PathBuf> = None;
    let (mut visited, mut queue) = (HashSet::new(), VecDeque::from([root.clone()]));
    let mut ws_path_deps: HashMap<String, String> = HashMap::new();
    if let Some((ref ws_root, ref ws_parsed)) = enclosing_ws {
      let mut ws_overrides = Vec::new();
      collect_override_path_deps(ws_parsed, &mut ws_overrides);
      for (dlbl, dp) in ws_overrides {
        let c = inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?;
        queue.push_back(c);
      }
      if let Some(ref ws) = ws_parsed.workspace {
        for (n, v) in &ws.dependencies {
          if let Some(dp) = v.path() {
            ws_path_deps.insert(n.clone(), dp.to_owned());
          }
        }
      }
    }
    while let Some(cdir) = queue.pop_front() {
      if !visited.insert(cdir.clone()) {
        continue;
      }
      if visited.len() > MAX_PLUGIN_MANIFESTS {
        return Err(pol(format!("exceeds {MAX_PLUGIN_MANIFESTS} manifests")));
      }
      let lbl = format!("crate `{}`", cdir.display());
      let active_confinement: PathBuf = if cdir.starts_with(confinement_root) {
        confinement_root.to_path_buf()
      } else if let Some(ref sdk_ws) = allowed_sdk_ws
        && cdir.starts_with(sdk_ws)
      {
        sdk_ws.clone()
      } else {
        return Err(pol(format!("{lbl} escapes {scope_label}")));
      };
      check_no_cargo_config(&cdir, &lbl, &pol)?;
      for anc in cdir.ancestors().skip(1) {
        if !anc.starts_with(&active_confinement) {
          break;
        }
        check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
        if anc == active_confinement {
          break;
        }
      }
      let cap_cdir = cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?;
      if cap_cdir.symlink_metadata("build.rs").is_ok() {
        return Err(pol(format!("build.rs is forbidden in {lbl}")));
      }
      let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
      let parsed: CargoManifest =
        toml::from_str(&cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?).map_err(|e| pol(format!("invalid {lbl} Cargo.toml: {e}")))?;
      if parsed.package.as_ref().and_then(|p| p.build.as_ref()).is_some_and(|b| !matches!(b, PackageBuild::Bool(false))) {
        return Err(pol(format!("custom package.build is forbidden in {lbl}")));
      }
      if parsed.lib.as_ref().and_then(|l| l.proc_macro) == Some(true) {
        return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
      }
      if cdir == root
        && let Some(ref ws) = parsed.workspace
        && let Some(ref members) = ws.members
      {
        for raw in members {
          if has_traversal_or_abs(Path::new(raw)) {
            return Err(pol(format!("workspace member `{raw}` escapes {scope_label}")));
          }
        }
        if !members.is_empty() {
          for md in load_workspace_manifests(&cdir, &ws.exclude, members, &pol)? {
            let c = inside(&cdir, &md, &format!("workspace member `{}`", md.display()), "workspace root")?;
            if !visited.contains(&c) {
              queue.push_back(c);
            }
          }
        }
      }
      let mut deps = Vec::new();
      collect_local_path_deps(&parsed, cdir == root, &mut deps);
      for (dlbl, dp) in deps {
        let dep_joined = cdir.join(&dp);
        let c = match canonicalize_under_canon_root(&active_confinement, &dep_joined, true) {
          Ok(c) => c,
          Err(ConfineError::Escapes) => {
            if active_confinement == confinement_root
              && let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_joined, home.as_deref())
            {
              allowed_sdk_ws = Some(sdk_ws);
              sdk_dir
            } else {
              return Err(pol(format!("{dlbl} escapes {scope_label}")));
            }
          }
          Err(ConfineError::BaseIo(err) | ConfineError::TargetIo(err)) => return Err(pol(format!("{dlbl} unreadable: {err}"))),
        };
        if !visited.contains(&c) {
          queue.push_back(c);
        }
      }
      if active_confinement == confinement_root && !ws_path_deps.is_empty() {
        let mut ws_inherited = Vec::new();
        collect_workspace_inherited_deps(&parsed, &mut ws_inherited);
        for (dlbl, dep_key) in ws_inherited {
          if let Some(dp) = ws_path_deps.get(&dep_key) {
            let c = inside(confinement_root, &confinement_root.join(dp), &format!("{dlbl} (workspace.dependencies)"), scope_label)?;
            if !visited.contains(&c) {
              queue.push_back(c);
            }
          }
        }
      }
    }
    Ok(())
  }

  pub fn is_allowed_preset_compiler(program: &str) -> bool {
    matches!(program, "cargo" | "tinygo" | "wit-bindgen-go" | "componentize-py" | "wit-bindgen" | "clang" | "clang++" | "jco" | "tsc")
  }

  pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> Result<()> {
    let pol = |r: String| BuildError::Policy(PluginPolicyError { path: format!("{} ({})", spec.id, spec.source_dir.display()), reason: r });
    for step in steps {
      let Some(prog) = step.first() else {
        return Err(pol("preset build step cannot be empty".into()));
      };
      if prog.contains('/') || prog.contains('\\') || !is_allowed_preset_compiler(prog) {
        return Err(pol(format!("preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools")));
      }
    }
    let root = std::fs::canonicalize(&spec.source_dir).map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
    if !root.is_dir() {
      return Err(pol("plugin source path is not a directory".into()));
    }
    for rel in ["wit", "wit/world.wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
      let cand = spec.source_dir.join(rel);
      if std::fs::symlink_metadata(&cand).is_ok() {
        canonicalize_under_canon_root(&root, &cand, true).map_err(|e| match e {
          ConfineError::Escapes => pol(format!("WIT path `{rel}` escapes plugin source directory")),
          ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("WIT path `{rel}` unreadable: {err}")),
        })?;
      }
    }
    Ok(())
  }

  pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<()> {
    validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
    write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
  }
  pub fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignedEnvelope) -> Result<PathBuf> {
    let sp = wasm_signature_sidecar_path(dest);
    write_file_atomic(&sp, &encode_wasm_envelope(env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
    Ok(sp)
  }

  pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> Result<Vec<ResolvedPluginBuild>> {
    let join = |p: &str| resolve_relative_path(base, p);
    cfgs
      .iter()
      .enumerate()
      .map(|(i, c)| {
        c.validate()?;
        let (source_dir, output_path) = (join(&c.source), join(&c.output));
        let world = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(bmsg)?.to_string();
        let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
          let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
          let st = preset_build_steps(tc, &source_dir, &opts.target, &world, opts.release, &output_path);
          (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
        } else {
          let tc = match c.toolchain {
            Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
            Some(tc) => tc,
          };
          (tc, vec![c.build.clone()], false, false)
        };
        let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
        let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
        Ok(ResolvedPluginBuild {
          id,
          explicit_id,
          source_dir,
          toolchain: tc,
          sign_key_path: c.sign_key.as_deref().or(opts.sign_key.as_deref()).map(join),
          watch_ignore: c.watch_ignore.clone(),
          ignore_dirs: c.ignore_dirs.clone(),
          watch_extensions: c.watch_extensions.clone(),
          output_path,
          artifact_path: c.artifact.as_deref().map(join),
          command_steps: steps,
          uses_default_cargo: def_cargo,
          uses_preset_build: preset,
          target: opts.target.clone(),
          world,
          release: opts.release,
        })
      })
      .collect()
  }

  pub async fn build_single_plugin_with_signing(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>) -> Result<PluginBuildSuccess> {
    build_single_plugin_with_signing_and_env(spec, cli_key, None).await
  }

  fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
      return false;
    };
    if !meta.is_file() {
      return false;
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
      true
    }
  }

  fn find_executable_in_dir(dir: &Path, prog: &str) -> Option<PathBuf> {
    let direct = dir.join(prog);
    if is_executable_file(&direct) {
      return Some(direct);
    }
    let ext = std::env::consts::EXE_SUFFIX;
    if !ext.is_empty() && !prog.ends_with(ext) {
      let with_ext = dir.join(format!("{prog}{ext}"));
      if is_executable_file(&with_ext) {
        return Some(with_ext);
      }
    }
    #[cfg(windows)]
    if !prog.ends_with(".cmd") {
      let with_cmd = dir.join(format!("{prog}.cmd"));
      if is_executable_file(&with_cmd) {
        return Some(with_cmd);
      }
    }
    None
  }

  fn resolve_js_tool_program(prog: &str, spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
    let host_path = if spec.uses_preset_build { std::env::var_os("PATH") } else { env_map.and_then(|m| m.get("PATH")).map(std::ffi::OsString::from).or_else(|| std::env::var_os("PATH")) };
    if let Some(p) = host_path
      && std::env::split_paths(&p).any(|dir| find_executable_in_dir(&dir, prog).is_some())
    {
      return PathBuf::from(prog);
    }
    if let Ok(root) = std::fs::canonicalize(&spec.source_dir)
      && let Ok(local_bin) = canonicalize_under_canon_root(&root, &spec.source_dir.join("node_modules/.bin"), true)
      && local_bin.is_dir()
      && let Some(cand) = find_executable_in_dir(&local_bin, prog)
      && let Ok(canon_bin) = canonicalize_under_canon_root(&root, &cand, true)
      && is_executable_file(&canon_bin)
    {
      return canon_bin;
    }
    PathBuf::from(prog)
  }

  type ResolvedBuildStep = (PathBuf, String, Vec<String>);
  type PreparedBuildPlan = (Option<PathBuf>, Vec<ResolvedBuildStep>);

  pub async fn build_single_plugin_with_signing_and_env(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>) -> Result<PluginBuildSuccess> {
    let start = Instant::now();
    let prep_spec = spec.clone();
    let prep_env = env_map.cloned();
    let (cargo_target_root, resolved_steps) = tokio::task::spawn_blocking(move || -> Result<PreparedBuildPlan> {
      if prep_spec.uses_preset_build {
        validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())?;
      }
      if prep_spec.uses_default_cargo {
        validate_rust_plugin_source(&prep_spec.source_dir, &prep_spec.id)?;
      }
      if let Some(dir) = non_empty_parent(&prep_spec.output_path) {
        std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
      }
      let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
      let mut steps = Vec::with_capacity(prep_spec.command_steps().len());
      for step in prep_spec.command_steps() {
        let Some((prog, args)) = step.split_first() else {
          continue;
        };
        let resolved_prog = if matches!(prog.as_str(), "jco" | "tsc") { resolve_js_tool_program(prog, &prep_spec, prep_env.as_ref()) } else { PathBuf::from(prog) };
        steps.push((resolved_prog, prog.clone(), args.to_vec()));
      }
      Ok((cargo_target_root, steps))
    })
    .await
    .map_err(|e| bmsg(format!("build preparation task failed: {e}")))??;

    for (resolved_prog, prog, args) in resolved_steps {
      let mut cmd = Command::new(&resolved_prog);
      cmd.args(&args).current_dir(&spec.source_dir);
      if spec.uses_preset_build {
        apply_preset_build_env(&mut cmd, &prog);
      } else if let Some(env) = env_map {
        for (k, v) in env {
          cmd.env(k, v);
        }
      }
      if spec.uses_default_cargo
        && prog == "cargo"
        && let Some(ref target_root) = cargo_target_root
      {
        cmd.env("CARGO_TARGET_DIR", target_root);
      }
      let out = cmd.output().await.map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
      if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = match (stderr.trim(), stdout.trim()) {
          ("", "") => out.status.to_string(),
          (e, "") => e.to_owned(),
          ("", o) => o.to_owned(),
          (e, o) => format!("{e}\n{o}"),
        };
        return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
      }
    }

    let post_spec = spec.clone();
    let (byte_len, signed) = tokio::task::spawn_blocking(move || -> Result<(usize, bool)> {
      let src = if let Some(ref art) = post_spec.artifact_path {
        Some(art.clone())
      } else if post_spec.uses_default_cargo {
        let Some(target_root) = cargo_target_root.as_deref() else {
          return Err(bmsg("cargo target root missing for default cargo build"));
        };
        let dir = target_root.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
        let artifact = if let Some(expected_name) = resolve_cargo_wasm_filename(&post_spec.source_dir) {
          let expected = dir.join(&expected_name);
          if expected.is_file() {
            expected
          } else {
            return Err(bmsg(format!("expected .wasm artifact `{expected_name}` for {:?} not found in {}", post_spec.id, dir.display())));
          }
        } else {
          std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
            .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?
        };
        Some(artifact)
      } else {
        None
      };
      let bytes = match src {
        Some(p) => {
          let b = cordis_fs::read_bounded_bytes(&p, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read artifact", e))?;
          atomic_write_wasm(&post_spec.output_path, &b)?;
          b
        }
        None => {
          let b = cordis_fs::read_bounded_bytes(&post_spec.output_path, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read output", e))?;
          validate_wasm_component_header(Some(&post_spec.output_path), &b).map_err(bmsg)?;
          b
        }
      };
      let sk = match (&post_spec.sign_key_path, cli_key) {
        (Some(p), _) => {
          validate_secret_key_permissions(p).map_err(bmsg)?;
          Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
        }
        (None, k) => k,
      };
      let signed = if let Some(key) = sk {
        let plugin_name = resolve_wasm_signing_plugin_name(&post_spec.output_path, None, post_spec.explicit_id.as_deref());
        atomic_write_wasm_signature(&post_spec.output_path, &sign_wasm_artifact(&key, &bytes, plugin_name, None).map_err(bmsg)?)?;
        true
      } else {
        false
      };
      Ok((bytes.len(), signed))
    })
    .await
    .map_err(|e| bmsg(format!("build finalization task failed: {e}")))??;
    Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
  }

  pub async fn build_all_plugins_with_signing_and_env(
    specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
  ) -> BuildSummary {
    let sem = Arc::new(Semaphore::new(jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get())).max(1)));
    let shared_env = env_map.map(|m| Arc::new(m.clone()));
    let hs: Vec<_> = specs
      .iter()
      .cloned()
      .map(|spec| {
        let (sem, key, env) = (Arc::clone(&sem), cli_key.clone(), shared_env.clone());
        tokio::spawn(async move {
          let Ok(_p) = sem.acquire_owned().await else {
            return PluginBuildOutcome::Failed { id: spec.id, error: bmsg("build semaphore closed") };
          };
          let step_env = if spec.uses_preset_build { None } else { env.as_deref() };
          match build_single_plugin_with_signing_and_env(&spec, key, step_env).await {
            Ok(ok) => PluginBuildOutcome::Success(ok),
            Err(error) => PluginBuildOutcome::Failed { id: spec.id, error },
          }
        })
      })
      .collect();
    let mut outcomes = Vec::with_capacity(hs.len());
    for h in hs {
      outcomes.push(h.await.unwrap_or_else(|e| PluginBuildOutcome::Failed { id: "<task>".into(), error: bmsg(e) }));
    }
    BuildSummary { outcomes }
  }
}

/// Shared config env interpolation, prefixed env binding, CLI override binding,
/// config key lookup, diff leaf collection, and origin tracking helpers.
#[cfg(not(target_arch = "wasm32"))]
pub mod config_env {
  use std::collections::{BTreeMap, HashMap};

  use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
  use serde::{Deserialize, Serialize};

  pub const GROUP_NAME: &str = "@cordisjs/group";
  pub const MAX_INTERPOLATION_DEPTH: usize = 64;
  pub const DEFAULT_ENV_SEPARATOR: &str = "__";
  pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
  const DEPTH_MSG: &str = "interpolation recursion depth limit exceeded";

  pub type OriginMap = HashMap<Vec<PathSegment>, String>;

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct InterpolationIssue {
    pub key: String,
    pub path: Vec<PathSegment>,
    pub message: String,
    pub location: Option<SourceLocation>,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct InterpolateEnvResponse {
    pub value: ConfigValue,
    pub issues: Vec<InterpolationIssue>,
  }

  pub trait EnvLookup {
    fn get_var(&self, key: &str) -> Option<&str>;
  }

  impl EnvLookup for BTreeMap<String, String> {
    fn get_var(&self, key: &str) -> Option<&str> {
      self.get(key).map(String::as_str)
    }
  }
  impl EnvLookup for HashMap<String, String> {
    fn get_var(&self, key: &str) -> Option<&str> {
      self.get(key).map(String::as_str)
    }
  }

  fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
  }

  pub fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos_path.push(PathSegment::Key(k.clone()));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        for (i, val) in xs.iter().enumerate() {
          pos_path.push(PathSegment::Index(i));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      _ if !pos_path.is_empty() => {
        out.insert(pos_path.clone(), source.to_owned());
      }
      _ => {}
    }
  }

  /// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
  pub fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
    let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
      if let Some(orig) = origins {
        record_leaf_origins(overlay, pos_path, ov_src, orig);
      }
      return overlay.clone();
    };
    let mut merged = b.clone();
    for (k, v) in o {
      if origins.is_some() {
        pos_path.push(PathSegment::Key(k.clone()));
      }
      let next_val = match merged.get(k) {
        Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
        None => {
          if let Some(orig) = origins.as_deref_mut() {
            record_leaf_origins(v, pos_path, ov_src, orig);
          }
          v.clone()
        }
      };
      if origins.is_some() {
        pos_path.pop();
      }
      merged.insert(k.clone(), next_val);
    }
    ConfigValue::Object(merged)
  }

  pub fn interpolate_env(v: &ConfigValue, env: &BTreeMap<String, String>, base: &[PathSegment]) -> InterpolateEnvResponse {
    interpolate_env_with(v, env, base)
  }

  pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let value = interpolate_walk(v, env, &mut path, &mut issues, None, 0);
    InterpolateEnvResponse { value, issues }
  }

  pub fn interpolate_env_items<E: EnvLookup>(items: &[ConfigValue], env: &E, base: &[PathSegment]) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
      path.push(PathSegment::Index(idx));
      let val = interpolate_walk(item, env, &mut path, &mut issues, None, 1);
      path.pop();
      out.push(val);
    }
    (out, issues)
  }

  fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
    issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
  }

  pub fn interpolate_walk<E: EnvLookup>(
    v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
  ) -> ConfigValue {
    if depth >= MAX_INTERPOLATION_DEPTH {
      push_issue(issues, "", path, DEPTH_MSG);
      return ConfigValue::Null;
    }
    match v {
      ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
        let mut used_vars = Vec::new();
        let mut resolved = String::with_capacity(s.len());
        let mut interp = Interp { env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
        cordis_fs::env::expand_template(s, &mut resolved, depth, &mut interp);
        if !used_vars.is_empty()
          && let Some(pv) = pos_vars
          && !path.is_empty()
        {
          pv.insert(path.clone(), used_vars);
        }
        ConfigValue::String(resolved)
      }
      ConfigValue::Array(items) => ConfigValue::Array(
        items
          .iter()
          .enumerate()
          .map(|(idx, item)| {
            path.push(PathSegment::Index(idx));
            let val = interpolate_walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            path.pop();
            val
          })
          .collect(),
      ),
      ConfigValue::Object(entries) => ConfigValue::object(
        entries
          .iter()
          .map(|(k, v)| {
            path.push(PathSegment::Key(k.clone()));
            let val = interpolate_walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            let key = match path.pop() {
              Some(PathSegment::Key(k)) => k,
              _ => k.clone(),
            };
            (key, val)
          })
          .collect::<Vec<_>>(),
      ),
      _ => v.clone(),
    }
  }

  struct Interp<'a, E: EnvLookup> {
    env: &'a E,
    path: &'a [PathSegment],
    issues: &'a mut Vec<InterpolationIssue>,
    used_vars: Option<&'a mut Vec<String>>,
  }

  impl<E: EnvLookup> Interp<'_, E> {
    fn record_var(&mut self, var: &str) {
      if let Some(vars) = self.used_vars.as_deref_mut()
        && !vars.iter().any(|existing| existing == var)
      {
        vars.push(var.to_owned());
      }
    }
  }

  impl<E: EnvLookup> cordis_fs::env::ExpandHooks for Interp<'_, E> {
    fn max_depth(&self) -> usize {
      MAX_INTERPOLATION_DEPTH
    }
    fn escape_double_dollar_brace(&self) -> bool {
      true
    }
    fn on_depth_exceeded(&mut self) {
      push_issue(self.issues, "", self.path, DEPTH_MSG);
    }
    fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
      let b = expr.as_bytes();
      let op = b.windows(2).position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?')).map(|p| (p, b[p + 1]));
      match op {
        Some((pos, kind)) if is_var(&expr[..pos]) => {
          let var = &expr[..pos];
          self.record_var(var);
          if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
            out.push_str(v);
            return Some(false);
          }
          if kind == b'-' {
            let def_raw = &expr[pos + 2..];
            if def_raw.as_bytes().contains(&b'$') {
              cordis_fs::env::expand_template(def_raw, out, depth + 1, self);
            } else {
              out.push_str(def_raw);
            }
            Some(false)
          } else {
            let custom = &expr[pos + 2..];
            let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
            push_issue(self.issues, var, self.path, msg);
            Some(false)
          }
        }
        None if is_var(expr) => {
          self.record_var(expr);
          match self.env.get_var(expr) {
            Some(v) => out.push_str(v),
            None => {
              let msg = format!("missing environment variable {expr}");
              push_issue(self.issues, expr, self.path, msg);
            }
          }
          Some(false)
        }
        _ => None,
      }
    }
  }

  fn is_var(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
  }

  /// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
  pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
    match raw {
      "" => ConfigValue::String(String::new()),
      "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
      "true" | "True" | "TRUE" => ConfigValue::Bool(true),
      "false" | "False" | "FALSE" => ConfigValue::Bool(false),
      _ => {
        if let Ok(n) = raw.parse::<i64>() {
          return ConfigValue::Int(n);
        }
        if raw.contains(['.', 'e', 'E'])
          && let Ok(f) = raw.parse::<f64>()
          && f.is_finite()
        {
          return ConfigValue::Float(f);
        }
        ConfigValue::String(raw.to_owned())
      }
    }
  }

  pub fn find_decl_pos_path_mode(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment], exact: bool) -> Option<Vec<PathSegment>> {
    for (idx, item) in items.iter().enumerate() {
      let mut cur = prefix.to_vec();
      cur.push(PathSegment::Index(idx));
      if item.spec_id().is_some_and(|id| if exact { id == target_id } else { id.eq_ignore_ascii_case(target_id) }) {
        return Some(cur);
      }
      if let Some(members) = group_members(item) {
        cur.push(PathSegment::Key("config".to_owned()));
        if let Some(found) = find_decl_pos_path_mode(members, target_id, &cur, exact) {
          return Some(found);
        }
      }
    }
    None
  }

  fn find_decl_pos_path_ci(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment]) -> Option<Vec<PathSegment>> {
    find_decl_pos_path_mode(items, target_id, prefix, true).or_else(|| find_decl_pos_path_mode(items, target_id, prefix, false))
  }

  fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    for seg in pos_path {
      cur = match (cur, seg) {
        (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
        (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
        _ => return None,
      };
    }
    Some(cur)
  }

  fn resolve_items_pos_path_mut<'a>(items: &'a mut [ConfigValue], pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    let (PathSegment::Index(first), rest) = (pos_path.first()?, &pos_path[1..]) else { return None };
    resolve_pos_path_mut(items.get_mut(*first)?, rest)
  }

  fn resolve_obj_key(obj: &ConfigObject, seg: &str, lowercase_new: bool) -> String {
    if obj.contains_key(seg) {
      seg.to_owned()
    } else if let Some((k, _)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)) {
      k.clone()
    } else if lowercase_new {
      seg.to_ascii_lowercase()
    } else {
      seg.to_owned()
    }
  }

  pub struct OriginTrack<'a> {
    pub base_pos: &'a [PathSegment],
    pub source: &'a str,
    pub file_origins: &'a mut OriginMap,
    pub env_origins: &'a mut OriginMap,
  }

  fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, value: &ConfigValue) {
    if let Some(o) = origins.as_mut() {
      o.file_origins.retain(|p, _| !p.starts_with(pos_path));
      o.env_origins.retain(|p, _| !p.starts_with(pos_path));
      record_leaf_origins(value, pos_path, o.source, o.file_origins);
    }
  }

  pub fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
    if segments.is_empty() {
      return None;
    }
    let (mut resolved_keys, mut pos_path, mut cur) = (Vec::with_capacity(segments.len()), origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
    for (idx, seg) in segments.iter().enumerate() {
      let is_last = idx + 1 == segments.len();
      match cur {
        ConfigValue::Object(obj) => {
          let key = resolve_obj_key(obj, seg, lowercase_new);
          resolved_keys.push(key.clone());
          if origins.is_some() {
            pos_path.push(PathSegment::Key(key.clone()));
          }
          if is_last {
            apply_origin_leaf(&mut origins, &mut pos_path, &value);
            obj.insert(key, value);
            return Some(resolved_keys);
          }
          if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
          }
          cur = obj.get_mut(&key)?;
          if !allow_array_index {
            cur.as_object_mut()?;
          }
        }
        ConfigValue::Array(xs) if allow_array_index => {
          let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
          resolved_keys.push(i.to_string());
          if origins.is_some() {
            pos_path.push(PathSegment::Index(i));
          }
          if is_last {
            apply_origin_leaf(&mut origins, &mut pos_path, &value);
            xs[i] = value;
            return Some(resolved_keys);
          }
          cur = xs.get_mut(i)?;
        }
        _ => return None,
      }
    }
    None
  }

  fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
    DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
  }

  fn format_canonical_path(decl_id: &str, keys: &[String]) -> String {
    let mut out = String::with_capacity(decl_id.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>());
    out.push_str(decl_id);
    for key in keys {
      out.push('.');
      out.push_str(key);
    }
    out
  }

  fn set_decl_field(
    decl: &mut ConfigValue, segs: &[&str], value: ConfigValue, into_config: bool, lowercase_new: bool, allow_array_index: bool, origins: Option<OriginTrack<'_>>,
  ) -> Option<Vec<String>> {
    if into_config {
      let mut path = Vec::with_capacity(segs.len() + 1);
      path.push("config");
      path.extend_from_slice(segs);
      set_nested_value(decl, &path, value, lowercase_new, allow_array_index, origins)
    } else {
      set_nested_value(decl, segs, value, lowercase_new, allow_array_index, origins)
    }
  }

  /// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
  /// and binds coerced scalar values into matching declarations in `items`.
  pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
    if prefix.is_empty() || env.is_empty() || items.is_empty() {
      return Vec::new();
    }
    let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
    let prefix_has_sep = prefix.ends_with(sep);
    let mut matches: Vec<(&str, &str, &str)> = env
      .iter()
      .filter_map(|(k, v)| {
        let after = k.strip_prefix(prefix)?;
        let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
        (!rest.is_empty() && !rest.contains('\0')).then_some((k.as_str(), rest, v.as_str()))
      })
      .collect();
    matches.sort_unstable_by_key(|(k, _, _)| *k);
    let mut applied = Vec::with_capacity(matches.len());
    for (env_var, rest, raw_val) in matches {
      let segs: Vec<&str> = rest.split(sep).collect();
      if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let Some(pos) = find_decl_pos_path_ci(items, segs[0], &[]) else { continue };
      let Some(decl) = resolve_items_pos_path_mut(items, &pos) else { continue };
      let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };
      let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
      if let Some(keys) = set_decl_field(decl, &segs[1..], coerce_env_scalar(raw_val), into_cfg, true, false, None) {
        applied.push((format_canonical_path(&decl_id, &keys), env_var.to_owned()));
      }
    }
    applied
  }

  pub fn apply_cli_overrides_to_items(
    items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
  ) -> Vec<(String, String)> {
    if items.is_empty() || overrides.is_empty() {
      return Vec::new();
    }
    let mut applied = Vec::with_capacity(overrides.len());
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let pos = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()).map(|i| vec![PathSegment::Index(i)]).or_else(|| find_decl_pos_path_ci(items, segs[0], &[]));
      let Some(pos) = pos else { continue };
      let Some(target) = resolve_items_pos_path_mut(items, &pos) else { continue };
      let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
      let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: &pos, source: "cli", file_origins: fo, env_origins: eo });
      let into_cfg = !is_reserved_or_existing_field(target, segs[1]);
      if let Some(keys) = set_decl_field(target, &segs[1..], parse_val(raw_val), into_cfg, false, true, track) {
        applied.push((format_canonical_path(&decl_id, &keys), raw_key.clone()));
      }
    }
    applied
  }

  fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
    let mut counts = HashMap::with_capacity(xs.len());
    for id in xs.iter().filter_map(ConfigValue::spec_id) {
      *counts.entry(id).or_insert(0) += 1;
    }
    counts
  }

  fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
    match item.spec_id() {
      Some(id) if counts.get(id) == Some(&1) && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id) => id.to_owned(),
      _ => idx.to_string(),
    }
  }

  fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
    xs.iter()
      .enumerate()
      .find(|(_, it)| it.spec_id() == Some(seg))
      .or_else(|| xs.iter().enumerate().find(|(_, it)| it.spec_name() == Some(seg)))
      .or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
  }

  pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
    let (mut cur, mut sem, mut pos) = (v, String::new(), Vec::new());
    let push = |p: &mut String, s: &str| {
      if !p.is_empty() {
        p.push('.');
      }
      p.push_str(s);
    };
    for seg in key_path.split('.').filter(|s| !s.is_empty()) {
      match cur {
        ConfigValue::Object(es) => {
          if let Some(val) = es.get(seg) {
            push(&mut sem, seg);
            pos.push(PathSegment::Key(seg.to_owned()));
            cur = val;
          } else if cur.spec_name().is_some()
            && let Some(val) = es.get("config").and_then(ConfigValue::as_object_ref).and_then(|c| c.get(seg))
          {
            push(&mut sem, "config");
            push(&mut sem, seg);
            pos.extend([PathSegment::Key("config".into()), PathSegment::Key(seg.to_owned())]);
            cur = val;
          } else {
            return None;
          }
        }
        ConfigValue::Array(xs) => {
          let (idx, item) = find_array_element(xs, seg)?;
          push(&mut sem, &array_semantic_segment(item, idx, xs.len(), &array_spec_id_counts(xs)));
          pos.push(PathSegment::Index(idx));
          cur = item;
        }
        _ => return None,
      }
    }
    Some((cur, sem, pos))
  }

  pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
    lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
  }

  pub struct DiffLeaf {
    pub path: String,
    pub positional_path: Vec<PathSegment>,
    pub value: ConfigValue,
  }

  pub fn collect_diff_leaves(v: &ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
    let next_p = |seg: &str| if prefix.is_empty() { seg.to_owned() } else { format!("{prefix}.{seg}") };
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos.push(PathSegment::Key(k.clone()));
          collect_diff_leaves(val, &next_p(k), pos, out);
          pos.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        let counts = array_spec_id_counts(xs);
        for (i, val) in xs.iter().enumerate() {
          pos.push(PathSegment::Index(i));
          collect_diff_leaves(val, &next_p(&array_semantic_segment(val, i, xs.len(), &counts)), pos, out);
          pos.pop();
        }
      }
      other if !prefix.is_empty() => out.push(DiffLeaf { path: prefix.to_owned(), positional_path: pos.clone(), value: other.clone() }),
      _ => {}
    }
  }
}
