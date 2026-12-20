use crate::abi::{
    decode_postcard, encode_postcard, HttpRequestEnvelope, HttpResponseEnvelope,
    POSTCARD_CONTENT_TYPE,
};
use crate::error::WasmHostError;
use crate::loader::WasmPluginHandle;
use ntex::util::Bytes;
use ntex::web;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Route event name prefix dispatched to WASM plugins handling HTTP routes.
pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";

/// A registered HTTP route backed by a sandboxed WASM plugin instance.
#[derive(Clone)]
pub struct WasmRouteHandler {
    method: String,
    path: String,
    handle: WasmPluginHandle,
}

impl WasmRouteHandler {
    /// Creates a new [`WasmRouteHandler`] binding `(method, path)` to `handle`.
    pub fn new(
        method: impl Into<String>,
        path: impl Into<String>,
        handle: WasmPluginHandle,
    ) -> Self {
        Self {
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            handle,
        }
    }

    /// Invokes the underlying WASM plugin with a `postcard`-encoded
    /// [`HttpRequestEnvelope`] and decodes the [`HttpResponseEnvelope`].
    pub async fn dispatch(
        &self,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let event_name = format!("{HTTP_ROUTE_EVENT_PREFIX}{} {}", self.method, self.path);
        let encoded_req = encode_postcard(request)?;
        let encoded_res = self.handle.call_event(&event_name, encoded_req).await?;
        decode_postcard(&encoded_res)
    }
}

/// Optional `ntex` host bridge allowing WASM plugins to register HTTP route
/// handlers exchanging `postcard`-encoded request and response envelopes.
#[derive(Clone, Default)]
pub struct WasmHttpBridge {
    routes: Arc<RwLock<HashMap<(String, String), WasmRouteHandler>>>,
}

impl WasmHttpBridge {
    /// Creates a new empty [`WasmHttpBridge`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a WASM plugin handler for the given HTTP `method` and `path`.
    pub fn register_route(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        handle: WasmPluginHandle,
    ) {
        let method = method.into().to_ascii_uppercase();
        let path = path.into();
        let route = WasmRouteHandler::new(method.clone(), path.clone(), handle);
        self.routes.write().unwrap().insert((method, path), route);
    }

    /// Removes a previously registered route.
    pub fn unregister_route(&self, method: &str, path: &str) -> bool {
        self.routes
            .write()
            .unwrap()
            .remove(&(method.to_ascii_uppercase(), path.to_owned()))
            .is_some()
    }

    /// Looks up a registered route handler.
    pub fn get_route(&self, method: &str, path: &str) -> Option<WasmRouteHandler> {
        self.routes
            .read()
            .unwrap()
            .get(&(method.to_ascii_uppercase(), path.to_owned()))
            .cloned()
    }

    /// Dispatches a [`HttpRequestEnvelope`] directly to the matching WASM plugin route.
    pub async fn dispatch(
        &self,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.get_route(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        route.dispatch(request).await
    }

    /// Converts an `ntex::web::HttpRequest` + body [`Bytes`] into a `postcard`
    /// [`HttpRequestEnvelope`], dispatches it to the matching WASM plugin, and
    /// converts the returned [`HttpResponseEnvelope`] into an `ntex::web::HttpResponse`.
    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_owned(), val.to_owned()))
            })
            .collect();

        let envelope = HttpRequestEnvelope {
            method: req.method().as_str().to_owned(),
            path: req.path().to_owned(),
            query: req.query_string().to_owned(),
            headers,
            body: body.to_vec(),
        };

        match self.dispatch(&envelope).await {
            Ok(resp) => {
                let status = ntex::http::StatusCode::from_u16(resp.status)
                    .unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR);
                let mut builder = web::HttpResponse::builder(status);
                let mut has_content_type = false;
                for (name, value) in resp.headers {
                    if name.eq_ignore_ascii_case("content-type") {
                        has_content_type = true;
                    }
                    builder.set_header(name, value);
                }
                if !has_content_type {
                    builder.set_header("content-type", POSTCARD_CONTENT_TYPE);
                }
                builder.body(resp.body)
            }
            Err(err) => web::HttpResponse::InternalServerError()
                .set_header("content-type", POSTCARD_CONTENT_TYPE)
                .body(encode_postcard(&err.to_string()).unwrap_or_default()),
        }
    }

    /// Mounts this bridge as a catch-all `ntex::web::ServiceConfig` route handler.
    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        cfg.route(
            "/{tail:.*}",
            web::to(move |req: web::HttpRequest, body: Bytes| {
                let bridge = self.clone();
                async move { bridge.handle_ntex_request(&req, body).await }
            }),
        );
    }
}
