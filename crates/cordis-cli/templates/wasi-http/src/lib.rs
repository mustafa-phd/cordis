#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

//! Minimal WebAssembly Component Model WASI HTTP proxy plugin (`wasi:http/proxy`)
//! targeting `wasm32-wasip2` with pure-Rust testable request routing.

/// Normalized HTTP request passed into [`handle_http_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
}

/// Normalized HTTP response produced by [`handle_http_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

/// Pure Rust HTTP handler runnable on both native (`cargo test`) and `wasm32-wasip2`.
pub fn handle_http_request(req: &HttpRequest) -> HttpResponse {
    let path = req.path.split('?').next().unwrap_or(req.path.as_str());
    match (req.method.as_str(), path) {
        ("GET", "/") => HttpResponse {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            body: "Hello from {{project_name}} (wasi:http/proxy)\n".to_string(),
        },
        ("GET", "/health") => HttpResponse {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            body: "ok\n".to_string(),
        },
        _ => HttpResponse {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            body: format!("not found: {} {path}\n", req.method),
        },
    }
}

#[cfg(target_arch = "wasm32")]
mod guest {
    use crate::{HttpRequest, handle_http_request};
    use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response, __handle_wasi_incoming, wit};

    struct Handler;

    impl HttpHandler for Handler {
        type Response = Response;

        fn handle(request: Request) -> Self::Response {
            let reply = handle_http_request(&HttpRequest {
                method: request.method().as_str().to_string(),
                path: request.path_with_query().to_string(),
            });
            Response::new(reply.status, reply.body.into_bytes())
                .set_header("content-type", reply.content_type)
        }
    }

    struct Component;

    impl wit::exports::wasi::http::incoming_handler::Guest for Component {
        fn handle(
            request: wit::wasi::http::types::IncomingRequest,
            response_out: wit::wasi::http::types::ResponseOutparam,
        ) {
            __handle_wasi_incoming::<Handler>(request, response_out);
        }
    }

    wit::export_wasi_http_proxy!(Component with_types_in wit);
}
