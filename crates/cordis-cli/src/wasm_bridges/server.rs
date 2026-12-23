//! HTTP server route registration `postcard` RPC adapter backed by `cordis-server`.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_package_wasm::{
  HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest,
  RegisterRouteResponse, SERVICE_SERVER, UnregisterRouteRequest, UnregisterRouteResponse, WasmPluginHandle, WasmPluginHandleSlot, WasmRpcService,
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
  max_global_routes: usize,
}

impl Default for RegistryInner {
  fn default() -> Self {
    Self { bridge: None, routes: HashMap::new(), max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES }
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

  fn mount_route(bridge: &WasmHttpBridge, rec: &RouteRecord) -> Result<Option<Arc<HttpRoute>>, String> {
    let (Some(ctx), Some(slot)) = (rec.ctx.as_ref(), rec.handle_slot.clone()) else {
      return Ok(None);
    };
    let event_name = rec.event_name.clone();
    let streaming = rec.streaming;
    let max_payload_bytes = rec.max_payload_bytes;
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
    let route = bridge.server().register_route(ctx, &rec.method, rec.path.clone(), middleware, opts).map_err(|e| e.to_string())?;
    Ok(Some(route))
  }

  pub fn attach_http_bridge(&self, bridge: WasmHttpBridge) -> Result<u64, String> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let mut g = lock(&self.inner);
    g.bridge = Some((id, bridge.clone()));
    for rec in g.routes.values_mut() {
      if let Some(old) = rec.live_route.take() {
        old.dispose();
      }
      rec.live_route = Self::mount_route(&bridge, rec)?;
    }
    Ok(id)
  }

  pub fn detach_http_bridge(&self) {
    let mut g = lock(&self.inner);
    g.bridge = None;
    for rec in g.routes.values_mut() {
      if let Some(old) = rec.live_route.take() {
        old.dispose();
      }
    }
  }

  pub fn detach_http_bridge_if(&self, id: u64) -> bool {
    let mut g = lock(&self.inner);
    let hit = g.bridge.as_ref().is_some_and(|(cur, _)| *cur == id);
    if hit {
      g.bridge = None;
      for rec in g.routes.values_mut() {
        if let Some(old) = rec.live_route.take() {
          old.dispose();
        }
      }
    }
    hit
  }
}

pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
  WasmRpcService::new_sync_with_context(SERVICE_SERVER, move |caller, method, payload| match method {
    "register_route" | "register_streaming_route" => {
      let streaming = method == "register_streaming_route";
      let req: RegisterRouteRequest = decode_rpc(&payload)?;
      let id = {
        let mut g = lock(&registry.inner);
        if g.routes.len() >= g.max_global_routes {
          return Err(format!("global route limit exceeded (max {} routes)", g.max_global_routes));
        }
        let owned = g.routes.values().filter(|r| r.owner_id == caller.owner_id()).count();
        if owned >= caller.max_routes_per_plugin() {
          return Err(format!("route limit exceeded (max {} routes per plugin)", caller.max_routes_per_plugin()));
        }
        let id = registry.next_id.fetch_add(1, Ordering::Relaxed);
        let mut rec = RouteRecord {
          owner_id: caller.owner_id(),
          method: req.method,
          path: req.path,
          event_name: req.event_name,
          streaming,
          max_payload_bytes: caller.max_payload_bytes(),
          ctx: caller.ctx().cloned(),
          handle_slot: caller.plugin_handle().cloned(),
          live_route: None,
        };
        if let Some((_, ref bridge)) = g.bridge {
          rec.live_route = ServerRouteRegistry::mount_route(bridge, &rec)?;
        }
        g.routes.insert(id, rec);
        id
      };
      if let Some(ctx) = caller.ctx() {
        let inner = Arc::clone(&registry.inner);
        if let Err(err) = ctx.effect(
          move || {
            Ok(cordis_core::EffectOutput::sync(move || {
              if let Some(mut rec) = lock(&inner).routes.remove(&id)
                && let Some(live) = rec.live_route.take()
              {
                live.dispose();
              }
              Ok(())
            }))
          },
          Some("server:route"),
        ) {
          if let Some(mut rec) = lock(&registry.inner).routes.remove(&id)
            && let Some(live) = rec.live_route.take()
          {
            live.dispose();
          }
          return Err(format!("failed to register route cleanup on plugin fiber: {err}"));
        }
      }
      encode_rpc(&RegisterRouteResponse { route_id: id })
    }
    "unregister_route" => {
      let req: UnregisterRouteRequest = decode_rpc(&payload)?;
      let mut g = lock(&registry.inner);
      let removed = if g.routes.get(&req.route_id).is_some_and(|r| caller.is_host() || r.owner_id == caller.owner_id()) {
        if let Some(mut rec) = g.routes.remove(&req.route_id) {
          if let Some(live) = rec.live_route.take() {
            live.dispose();
          }
          true
        } else {
          false
        }
      } else {
        false
      };
      encode_rpc(&UnregisterRouteResponse { removed })
    }
    other => Err(format!("unknown server method \"{other}\"")),
  })
}
