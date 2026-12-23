//! HTTP server route registration `postcard` RPC adapter backed by `cordis-server`.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_package_wasm::{
  HttpRequestEnvelope, HttpResponseEnvelope, RegisterRouteRequest, RegisterRouteResponse, SERVICE_SERVER, UnregisterRouteRequest, UnregisterRouteResponse, WasmPluginHandleSlot, WasmRpcService,
};
use cordis_server::{HttpMiddleware, HttpRoute, RouteOptions, Server, ServerError};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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
  ctx: Option<Context>,
  handle_slot: Option<WasmPluginHandleSlot>,
  live_route: Option<Arc<HttpRoute>>,
}

#[derive(Default)]
struct RegistryInner {
  bridge: Option<(u64, WasmHttpBridge)>,
  routes: HashMap<u64, RouteRecord>,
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

  fn mount_route(bridge: &WasmHttpBridge, rec: &RouteRecord) -> Result<Option<Arc<HttpRoute>>, String> {
    let (Some(ctx), Some(slot)) = (rec.ctx.as_ref(), rec.handle_slot.clone()) else {
      return Ok(None);
    };
    let event_name = rec.event_name.clone();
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
        let body = req.bytes().await.unwrap_or_default().to_vec();
        let envelope = HttpRequestEnvelope { method, url, path, query, headers, params, body };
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
      })
    });
    let route = bridge.server().register_route(ctx, &rec.method, rec.path.clone(), middleware, RouteOptions::default()).map_err(|e| e.to_string())?;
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
    "register_route" => {
      let req: RegisterRouteRequest = decode_rpc(&payload)?;
      let mut g = lock(&registry.inner);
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
        ctx: caller.ctx().cloned(),
        handle_slot: caller.plugin_handle().cloned(),
        live_route: None,
      };
      if let Some((_, ref bridge)) = g.bridge {
        rec.live_route = ServerRouteRegistry::mount_route(bridge, &rec)?;
      }
      g.routes.insert(id, rec);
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
