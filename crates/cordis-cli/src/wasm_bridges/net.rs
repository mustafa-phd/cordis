//! Network WASM RPC adapters: HTTP server route registration (`cordis-server`)
//! and outbound HTTP client / streaming (`cordis-http`).

#[cfg(feature = "server")]
pub mod server {
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::lock::lock;
  use cordis_core::{Context, Disposable, FiberState};
  use cordis_package_wasm::{
    HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
    RegisterRouteRequest, RegisterRouteResponse, SERVICE_SERVER, UnregisterRouteRequest, UnregisterRouteResponse, WasmPluginHandle, WasmPluginHandleSlot, WasmRpcService,
  };
  use cordis_server::{BodyLimit, BoxByteStream, HttpError, HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError};
  use futures_util::stream;
  use std::collections::{BTreeMap, HashMap};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
  const STREAM_CHUNK_ENVELOPE_OVERHEAD: usize = 16;
  const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;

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
    owner_id: Option<u64>,
    method: String,
    path: String,
    event_name: String,
    streaming: bool,
    max_payload_bytes: usize,
    ctx: Option<Context>,
    handle_slot: Option<WasmPluginHandleSlot>,
    live_route: Option<Arc<HttpRoute>>,
    disposer: Option<Disposable>,
  }

  impl RouteRecord {
    fn mount_spec(&self) -> RouteMountSpec {
      RouteMountSpec {
        method: self.method.clone(),
        path: self.path.clone(),
        event_name: self.event_name.clone(),
        streaming: self.streaming,
        max_payload_bytes: self.max_payload_bytes,
        ctx: self.ctx.clone(),
        handle_slot: self.handle_slot.clone(),
      }
    }
  }

  fn is_stale_ctx(ctx: Option<&Context>) -> bool {
    ctx.is_some_and(|c| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed))
  }

  struct InboundStreamState {
    handle: WasmPluginHandle,
    stream_id: u64,
    pending_initial: Option<Vec<u8>>,
    max_payload_bytes: usize,
    eof: bool,
  }

  impl Drop for InboundStreamState {
    fn drop(&mut self) {
      if !self.eof
        && let Ok(rt) = tokio::runtime::Handle::try_current()
      {
        let handle = self.handle.clone();
        let stream_id = self.stream_id;
        rt.spawn(async move {
          let _ = handle.call_service_typed::<HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse>(SERVICE_SERVER, "stream_close", &HttpStreamRouteCloseRequest { stream_id }).await;
        });
      }
    }
  }

  fn build_streaming_body(handle: WasmPluginHandle, stream_id: u64, initial_chunk: Vec<u8>, max_payload_bytes: usize) -> BoxByteStream {
    let state = InboundStreamState { handle, stream_id, pending_initial: (!initial_chunk.is_empty()).then_some(initial_chunk), max_payload_bytes, eof: false };
    Box::pin(stream::unfold(state, |mut st| async move {
      if let Some(init) = st.pending_initial.take() {
        return Some((Ok(init.into()), st));
      }
      if st.eof {
        return None;
      }
      let chunk_budget = st.max_payload_bytes.saturating_sub(STREAM_CHUNK_ENVELOPE_OVERHEAD).max(1);
      let mut empty_pulls = 0usize;
      loop {
        match st
          .handle
          .call_service_typed::<HttpStreamChunkRequest, HttpStreamChunkResponse>(SERVICE_SERVER, "stream_chunk", &HttpStreamChunkRequest { stream_id: st.stream_id, max_bytes: Some(chunk_budget) })
          .await
        {
          Ok(resp) => {
            if resp.chunk.len() > st.max_payload_bytes {
              st.eof = true;
              return Some((Err(ServerError::internal(format!("streaming response chunk ({} bytes) exceeds maximum allowed ({} bytes)", resp.chunk.len(), st.max_payload_bytes))), st));
            }
            if resp.eof {
              st.eof = true;
            }
            if !resp.chunk.is_empty() {
              return Some((Ok(resp.chunk.into()), st));
            }
            if st.eof {
              return None;
            }
            empty_pulls += 1;
            if empty_pulls >= MAX_CONSECUTIVE_EMPTY_CHUNKS {
              st.eof = true;
              return Some((Err(ServerError::internal("streaming route handler yielded too many consecutive empty chunks")), st));
            }
          }
          Err(err) => {
            st.eof = true;
            return Some((Err(ServerError::internal(err.to_string())), st));
          }
        }
      }
    }))
  }

  struct RegistryInner {
    bridge: Option<(u64, WasmHttpBridge)>,
    routes: HashMap<u64, RouteRecord>,
    active_counts: HashMap<Option<u64>, usize>,
    max_global_routes: usize,
  }

  impl Default for RegistryInner {
    fn default() -> Self {
      Self { bridge: None, routes: HashMap::new(), active_counts: HashMap::new(), max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES }
    }
  }

  impl RegistryInner {
    fn active_count(&self, owner: Option<u64>) -> usize {
      self.active_counts.get(&owner).copied().unwrap_or(0)
    }

    fn inc_active(&mut self, owner: Option<u64>) {
      *self.active_counts.entry(owner).or_insert(0) += 1;
    }

    fn dec_active(&mut self, owner: Option<u64>) {
      if let Some(c) = self.active_counts.get_mut(&owner) {
        if *c <= 1 {
          self.active_counts.remove(&owner);
        } else {
          *c -= 1;
        }
      }
    }

    fn insert_route(&mut self, id: u64, rec: RouteRecord) {
      let owner = rec.owner_id;
      self.routes.insert(id, rec);
      self.inc_active(owner);
    }

    fn remove_route(&mut self, id: u64) -> Option<RouteRecord> {
      let rec = self.routes.remove(&id)?;
      self.dec_active(rec.owner_id);
      Some(rec)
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

    pub fn route_count(&self) -> usize {
      lock(&self.inner).routes.len()
    }

    fn mount_route(bridge: &WasmHttpBridge, spec: &RouteMountSpec) -> Result<Option<Arc<HttpRoute>>, String> {
      let (Some(ctx), Some(slot)) = (spec.ctx.as_ref(), spec.handle_slot.clone()) else {
        return Ok(None);
      };
      let event_name = spec.event_name.clone();
      let streaming = spec.streaming;
      let max_payload_bytes = spec.max_payload_bytes;
      let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
        let slot = slot.clone();
        let ev = event_name.clone();
        Box::pin(async move {
          let Some(handle) = slot.get() else {
            res.status(503).text("wasm route handler unavailable");
            return Ok(None);
          };
          let method = req.method().to_owned();
          let url = req.url().to_owned();
          let path = req.path().to_owned();
          let query = req.query().to_vec();
          let headers: Vec<(String, String)> = req.headers().iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
          let params: BTreeMap<String, String> = req.params().named.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
          let body = req.bytes().await?;
          if body.len() > max_payload_bytes {
            return Err(HttpError::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE").into());
          }
          let envelope = HttpRequestEnvelope { method, url, path, query, headers, params, body };
          if streaming {
            match handle.call_service_typed::<HttpRequestEnvelope, HttpStreamRouteResponse>(SERVICE_SERVER, &ev, &envelope).await {
              Ok(resp) => {
                if resp.initial_chunk.len() > max_payload_bytes {
                  return Err(ServerError::internal(format!("streaming response initial chunk ({} bytes) exceeds maximum allowed ({max_payload_bytes} bytes)", resp.initial_chunk.len())));
                }
                res.status(resp.status);
                for (k, v) in resp.headers {
                  res.set_header(k, v);
                }
                if resp.eof {
                  res.bytes(resp.initial_chunk);
                } else {
                  res.stream(build_streaming_body(handle, resp.stream_id, resp.initial_chunk, max_payload_bytes));
                }
                Ok(None)
              }
              Err(err) => Err(ServerError::internal(err.to_string())),
            }
          } else {
            match handle.call_service_typed::<HttpRequestEnvelope, HttpResponseEnvelope>(SERVICE_SERVER, &ev, &envelope).await {
              Ok(resp) => {
                res.status(resp.status);
                for (k, v) in resp.headers {
                  res.set_header(k, v);
                }
                res.bytes(resp.body);
                Ok(None)
              }
              Err(err) => Err(ServerError::internal(err.to_string())),
            }
          }
        })
      });
      let opts = if max_payload_bytes > 0 { RouteOptions::default().with_body_limit(BodyLimit::Bytes(max_payload_bytes)) } else { RouteOptions::default() };
      let route = bridge.server().register_route(ctx, &spec.method, spec.path.clone(), middleware, opts).map_err(|e| e.to_string())?;
      Ok(Some(route))
    }

    fn prune_stale_route(&self, route_id: u64) {
      let removed = lock(&self.inner).remove_route(route_id);
      if let Some(mut rec) = removed {
        if let Some(live) = rec.live_route.take() {
          live.dispose();
        }
        if let Some(disposer) = rec.disposer.take() {
          let _ = disposer.dispose_sync();
        }
      }
    }

    pub fn attach_http_bridge(&self, bridge: WasmHttpBridge) -> Result<u64, String> {
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let (old_live, snapshot) = {
        let mut g = lock(&self.inner);
        g.bridge = Some((id, bridge.clone()));
        let mut old_live = Vec::new();
        let mut snapshot = Vec::with_capacity(g.routes.len());
        for (&route_id, rec) in &mut g.routes {
          if let Some(old) = rec.live_route.take() {
            old_live.push(old);
          }
          snapshot.push((route_id, rec.mount_spec()));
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
          Ok(Some(live)) => {
            let displaced = {
              let mut g = lock(&self.inner);
              if g.bridge.as_ref().is_some_and(|(cur, _)| *cur == id)
                && let Some(rec) = g.routes.get_mut(&route_id)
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

    pub fn detach_http_bridge(&self) {
      let old_live: Vec<Arc<HttpRoute>> = {
        let mut g = lock(&self.inner);
        g.bridge = None;
        g.routes.values_mut().filter_map(|rec| rec.live_route.take()).collect()
      };
      for old in old_live {
        old.dispose();
      }
    }

    pub fn detach_http_bridge_if(&self, id: u64) -> bool {
      let (hit, old_live) = {
        let mut g = lock(&self.inner);
        let hit = g.bridge.as_ref().is_some_and(|(cur, _)| *cur == id);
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
    WasmRpcService::new_sync_with_context(SERVICE_SERVER, move |caller, method, payload| match method {
      "register_route" | "register_streaming_route" => {
        let streaming = method == "register_streaming_route";
        let req: RegisterRouteRequest = decode_rpc(&payload)?;
        let (id, active_bridge, mount_spec) = {
          let mut g = lock(&registry.inner);
          if g.routes.len() >= g.max_global_routes {
            return Err(format!("global route limit exceeded (max {} routes)", g.max_global_routes));
          }
          if g.active_count(caller.owner_id()) >= caller.max_routes_per_plugin() {
            return Err(format!("route limit exceeded (max {} routes per plugin)", caller.max_routes_per_plugin()));
          }
          let id = registry.next_id.fetch_add(1, Ordering::Relaxed);
          let rec = RouteRecord {
            owner_id: caller.owner_id(),
            method: req.method,
            path: req.path,
            event_name: req.event_name,
            streaming,
            max_payload_bytes: caller.max_payload_bytes(),
            ctx: caller.ctx().cloned(),
            handle_slot: caller.plugin_handle().cloned(),
            live_route: None,
            disposer: None,
          };
          let spec = g.bridge.as_ref().map(|_| rec.mount_spec());
          let bridge = g.bridge.clone();
          g.insert_route(id, rec);
          (id, bridge, spec)
        };
        if let (Some((bridge_id, bridge)), Some(spec)) = (active_bridge, mount_spec) {
          match ServerRouteRegistry::mount_route(&bridge, &spec) {
            Ok(Some(live)) => {
              let displaced = {
                let mut g = lock(&registry.inner);
                if g.bridge.as_ref().is_some_and(|(cur, _)| *cur == bridge_id)
                  && let Some(rec) = g.routes.get_mut(&id)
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
            Ok(None) => {}
            Err(err) => {
              let removed = lock(&registry.inner).remove_route(id);
              if let Some(mut rec) = removed
                && let Some(live) = rec.live_route.take()
              {
                live.dispose();
              }
              return Err(err);
            }
          }
        }
        if let Some(ctx) = caller.ctx() {
          let inner = Arc::clone(&registry.inner);
          match ctx.effect(
            move || {
              Ok(cordis_core::EffectOutput::sync(move || {
                let removed = lock(&inner).remove_route(id);
                if let Some(mut rec) = removed {
                  let _ = rec.disposer.take();
                  if let Some(live) = rec.live_route.take() {
                    live.dispose();
                  }
                }
                Ok(())
              }))
            },
            Some("server:route"),
          ) {
            Ok(disposable) => {
              let orphaned = {
                let mut g = lock(&registry.inner);
                if let Some(rec) = g.routes.get_mut(&id) {
                  rec.disposer = Some(disposable);
                  None
                } else {
                  Some(disposable)
                }
              };
              if let Some(d) = orphaned {
                let _ = d.dispose_sync();
              }
            }
            Err(err) => {
              let removed = lock(&registry.inner).remove_route(id);
              if let Some(mut rec) = removed
                && let Some(live) = rec.live_route.take()
              {
                live.dispose();
              }
              return Err(format!("failed to register route cleanup on plugin fiber: {err}"));
            }
          }
        }
        encode_rpc(&RegisterRouteResponse { route_id: id })
      }
      "unregister_route" => {
        let req: UnregisterRouteRequest = decode_rpc(&payload)?;
        let removed = {
          let mut g = lock(&registry.inner);
          if g.routes.get(&req.route_id).is_some_and(|r| caller.is_host() || r.owner_id == caller.owner_id()) { g.remove_route(req.route_id) } else { None }
        };
        let was_removed = if let Some(mut rec) = removed {
          if let Some(live) = rec.live_route.take() {
            live.dispose();
          }
          if let Some(disposer) = rec.disposer.take() {
            let _ = disposer.dispose_sync();
          }
          true
        } else {
          false
        };
        encode_rpc(&UnregisterRouteResponse { removed: was_removed })
      }
      other => Err(format!("unknown server method \"{other}\"")),
    })
  }
}

#[cfg(feature = "http")]
pub mod http {
  use crate::wasm_bridges::{decode_rpc, encode_rpc};
  use cordis_core::lock::lock;
  use cordis_core::{Context, Disposable};
  use cordis_http::{BoxByteStream, Bytes, Http, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResponseBody};
  use cordis_package_wasm::{
    HttpRpcRequest, HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest,
    HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse, SERVICE_HTTP, WasmRpcCallerContext, WasmRpcService,
  };
  use futures_util::{StreamExt, stream};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;
  use tokio::sync::{Mutex as AsyncMutex, mpsc};
  use tokio::time::Instant;
  use url::Url;

  const STREAM_READ_ENVELOPE_OVERHEAD: usize = 16;
  const UPLOAD_CHANNEL_CAPACITY: usize = 4;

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
    Download { stream: BoxByteStream, pending: Bytes },
    Upload { tx: Option<mpsc::Sender<Result<Bytes, HttpError>>>, response_task: Option<tokio::task::JoinHandle<Result<cordis_http::HttpResponse, String>>> },
    Closed,
  }

  struct HttpStreamHandle {
    owner_id: Option<u64>,
    timeout_ms: u64,
    deadline: Instant,
    cancel: Mutex<Option<CancelHandle>>,
    cleanup: Mutex<Option<Disposable>>,
    state: AsyncMutex<StreamState>,
  }

  impl HttpStreamHandle {
    fn cancel(&self) {
      if let Some(c) = lock(&self.cancel).take() {
        c.cancel();
      }
    }

    fn detach_cleanup(&self) {
      if let Some(d) = lock(&self.cleanup).take() {
        let _ = d.dispose_sync();
      }
    }

    fn is_accessible_by(&self, caller: &WasmRpcCallerContext) -> bool {
      caller.is_host() || self.owner_id == caller.owner_id()
    }
  }

  #[derive(Default)]
  struct HttpStreamRegistry {
    streams: HashMap<u64, Arc<HttpStreamHandle>>,
    active_counts: HashMap<Option<u64>, usize>,
  }

  impl HttpStreamRegistry {
    fn dec_active(&mut self, owner: Option<u64>) {
      if let Some(c) = self.active_counts.get_mut(&owner) {
        if *c <= 1 {
          self.active_counts.remove(&owner);
        } else {
          *c -= 1;
        }
      }
    }

    fn remove(&mut self, id: u64) -> Option<Arc<HttpStreamHandle>> {
      let entry = self.streams.remove(&id)?;
      self.dec_active(entry.owner_id);
      Some(entry)
    }

    fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<HttpStreamHandle>, String> {
      let Some(entry) = self.streams.get(&id) else {
        return Err(format!("HTTP stream {id} not found or already closed"));
      };
      if !entry.is_accessible_by(caller) {
        return Err(format!("HTTP stream {id} does not belong to caller"));
      }
      Ok(Arc::clone(entry))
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
      let active = g.active_counts.get(&owner).copied().unwrap_or(0);
      if active >= max_streams {
        return Err(format!("open HTTP stream limit exceeded (max {max_streams} open streams per plugin)"));
      }
      *g.active_counts.entry(owner).or_insert(0) += 1;
      Ok(Self { registry: Arc::clone(registry), owner, committed: false })
    }

    fn commit(mut self, id: u64, handle: Arc<HttpStreamHandle>) {
      let mut g = lock(&self.registry);
      g.streams.insert(id, handle);
      self.committed = true;
    }
  }

  impl Drop for QuotaReservation {
    fn drop(&mut self) {
      if !self.committed {
        lock(&self.registry).dec_active(self.owner);
      }
    }
  }

  fn register_stream_cleanup(ctx: Option<&Context>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) -> Result<(), String> {
    if let Some(ctx) = ctx {
      let reg = Arc::clone(registry);
      match ctx.effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            let removed = lock(&reg).remove(id);
            if let Some(h) = removed {
              let _ = lock(&h.cleanup).take();
              h.cancel();
            }
            Ok(())
          }))
        },
        Some("http:stream"),
      ) {
        Ok(disposable) => {
          let orphaned = {
            let g = lock(registry);
            if let Some(h) = g.streams.get(&id) {
              *lock(&h.cleanup) = Some(disposable);
              None
            } else {
              Some(disposable)
            }
          };
          if let Some(d) = orphaned {
            let _ = d.dispose_sync();
          }
        }
        Err(err) => {
          let removed = lock(registry).remove(id);
          if let Some(h) = removed {
            h.cancel();
          }
          return Err(format!("failed to register HTTP stream cleanup on plugin fiber: {err}"));
        }
      }
    }
    Ok(())
  }

  fn close_and_remove(registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) {
    let removed = lock(registry).remove(id);
    if let Some(h) = removed {
      h.cancel();
      h.detach_cleanup();
    }
  }

  pub fn http_client_rpc_service_with_policy(http: Arc<Http>, policy: WasmHttpPolicy) -> WasmRpcService {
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
            let max_bytes = caller.max_payload_bytes();
            if req.body.len() > max_bytes {
              return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.body.len()));
            }
            let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
            let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?.max_body_bytes(max_bytes.max(1));
            if !req.body.is_empty() {
              cfg.body = RequestBody::from(req.body);
            }

            let map_http_err = |e: HttpError| {
              let msg = e.to_string();
              if msg.contains("max_body_bytes") { format!("HTTP response body exceeds maximum allowed ({max_bytes} bytes): {msg}") } else { msg }
            };
            let (status, headers, body) = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
              let resp = http.request(&req.url, cfg).await.map_err(map_http_err)?;
              let status = resp.status;
              let headers: Vec<(String, String)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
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
            let max_bytes = caller.max_payload_bytes();
            if req.body.len() > max_bytes {
              return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.body.len()));
            }
            let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
            let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?;
            if !req.body.is_empty() {
              cfg.body = RequestBody::from(req.body);
            }

            let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let resp = tokio::time::timeout_at(deadline, http.request(&req.url, cfg)).await.map_err(|_| format!("HTTP stream open timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())?;

            let status = resp.status;
            let headers: Vec<(String, String)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
            let cancel_body = resp.body.clone();
            let stream = resp.stream();
            let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
            let handle = Arc::new(HttpStreamHandle {
              owner_id: caller.owner_id(),
              timeout_ms,
              deadline,
              cancel: Mutex::new(Some(CancelHandle::Download(cancel_body))),
              cleanup: Mutex::new(None),
              state: AsyncMutex::new(StreamState::Download { stream, pending: Bytes::new() }),
            });
            reservation.commit(stream_id, handle);
            register_stream_cleanup(caller.ctx(), &registry, stream_id)?;
            encode_rpc(&HttpStreamOpenResponse { stream_id, status, headers })
          }
          "stream_read" => {
            let req: HttpStreamReadRequest = decode_rpc(&payload)?;
            let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
            let max_chunk = caller.max_payload_bytes().saturating_sub(STREAM_READ_ENVELOPE_OVERHEAD).max(1);
            let limit = req.max_bytes.unwrap_or(max_chunk).clamp(1, max_chunk);

            let mut state = handle.state.lock().await;
            let StreamState::Download { stream, pending } = &mut *state else {
              return Err(format!("HTTP stream {} is not in readable download state", req.stream_id));
            };

            if !pending.is_empty() {
              let take = pending.len().min(limit);
              let chunk = pending.split_to(take).to_vec();
              return encode_rpc(&HttpStreamReadResponse { chunk, eof: false });
            }

            loop {
              match tokio::time::timeout_at(handle.deadline, stream.next()).await {
                Err(_) => {
                  *state = StreamState::Closed;
                  drop(state);
                  close_and_remove(&registry, req.stream_id);
                  return Err(format!("HTTP stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
                }
                Ok(None) => {
                  *state = StreamState::Closed;
                  drop(state);
                  close_and_remove(&registry, req.stream_id);
                  return encode_rpc(&HttpStreamReadResponse { chunk: Vec::new(), eof: true });
                }
                Ok(Some(Err(err))) => {
                  *state = StreamState::Closed;
                  drop(state);
                  close_and_remove(&registry, req.stream_id);
                  return Err(err.to_string());
                }
                Ok(Some(Ok(mut bytes))) => {
                  if bytes.is_empty() {
                    continue;
                  }
                  let chunk = if bytes.len() > limit {
                    let head = bytes.split_to(limit);
                    *pending = bytes;
                    head.to_vec()
                  } else {
                    bytes.to_vec()
                  };
                  return encode_rpc(&HttpStreamReadResponse { chunk, eof: false });
                }
              }
            }
          }
          "stream_close" => {
            let req: HttpStreamCloseRequest = decode_rpc(&payload)?;
            let removed = {
              let mut g = lock(&registry);
              if g.streams.get(&req.stream_id).is_some_and(|e| e.is_accessible_by(&caller)) { g.remove(req.stream_id) } else { None }
            };
            let closed = if let Some(handle) = removed {
              handle.cancel();
              handle.detach_cleanup();
              true
            } else {
              false
            };
            encode_rpc(&HttpStreamCloseResponse { closed })
          }
          "stream_request_open" => {
            let req: HttpStreamRequestOpenRequest = decode_rpc(&payload)?;
            let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
            let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?;
            let reservation = QuotaReservation::acquire(&registry, caller.owner_id(), caller.max_open_http_streams())?;
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);

            let (tx, rx) = mpsc::channel::<Result<Bytes, HttpError>>(UPLOAD_CHANNEL_CAPACITY);
            let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
            cfg.body = RequestBody::stream(body_stream, None);

            let url = req.url;
            let response_task = tokio::spawn(async move {
              tokio::time::timeout_at(deadline, http.request(&url, cfg)).await.map_err(|_| format!("HTTP upload stream timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())
            });
            let abort_handle = response_task.abort_handle();
            let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
            let handle = Arc::new(HttpStreamHandle {
              owner_id: caller.owner_id(),
              timeout_ms,
              deadline,
              cancel: Mutex::new(Some(CancelHandle::Upload(abort_handle))),
              cleanup: Mutex::new(None),
              state: AsyncMutex::new(StreamState::Upload { tx: Some(tx), response_task: Some(response_task) }),
            });
            reservation.commit(stream_id, handle);
            register_stream_cleanup(caller.ctx(), &registry, stream_id)?;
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
            let StreamState::Upload { tx: Some(tx), .. } = &mut *state else {
              return Err(format!("HTTP stream {} is not in writable upload state", req.stream_id));
            };
            let len = req.chunk.len();
            if len > 0 {
              match tokio::time::timeout_at(handle.deadline, tx.send(Ok(Bytes::from(req.chunk)))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                  *state = StreamState::Closed;
                  drop(state);
                  close_and_remove(&registry, req.stream_id);
                  return Err(format!("HTTP upload stream {} closed by remote", req.stream_id));
                }
                Err(_) => {
                  *state = StreamState::Closed;
                  drop(state);
                  close_and_remove(&registry, req.stream_id);
                  return Err(format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
                }
              }
            }
            encode_rpc(&HttpStreamWriteResponse { written: len })
          }
          "stream_finish" => {
            let req: HttpStreamFinishRequest = decode_rpc(&payload)?;
            let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
            let mut state = handle.state.lock().await;
            let task = match &mut *state {
              StreamState::Upload { tx, response_task } => {
                tx.take();
                response_task.take().ok_or_else(|| format!("HTTP upload stream {} already finished", req.stream_id))?
              }
              _ => return Err(format!("HTTP stream {} is not an active upload stream", req.stream_id)),
            };

            let resp = match tokio::time::timeout_at(handle.deadline, task).await {
              Ok(Ok(Ok(r))) => r,
              Ok(Ok(Err(err))) => {
                *state = StreamState::Closed;
                drop(state);
                close_and_remove(&registry, req.stream_id);
                return Err(err);
              }
              Ok(Err(join_err)) => {
                *state = StreamState::Closed;
                drop(state);
                close_and_remove(&registry, req.stream_id);
                return Err(format!("HTTP upload task failed: {join_err}"));
              }
              Err(_) => {
                *state = StreamState::Closed;
                drop(state);
                close_and_remove(&registry, req.stream_id);
                return Err(format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
              }
            };

            let status = resp.status;
            let headers: Vec<(String, String)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
            let cancel_body = resp.body.clone();
            let stream = resp.stream();
            *lock(&handle.cancel) = Some(CancelHandle::Download(cancel_body));
            *state = StreamState::Download { stream, pending: Bytes::new() };
            encode_rpc(&HttpStreamOpenResponse { stream_id: req.stream_id, status, headers })
          }
          other => Err(format!("unknown http method \"{other}\"")),
        }
      })
    })
  }
}
