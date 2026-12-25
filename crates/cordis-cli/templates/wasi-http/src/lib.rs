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
    use wasi::http::types::{
        Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
    };

    struct Component;

    impl wasi::exports::http::incoming_handler::Guest for Component {
        fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
            let method = match request.method() {
                Method::Get => "GET".to_string(),
                Method::Head => "HEAD".to_string(),
                Method::Post => "POST".to_string(),
                Method::Put => "PUT".to_string(),
                Method::Delete => "DELETE".to_string(),
                Method::Connect => "CONNECT".to_string(),
                Method::Options => "OPTIONS".to_string(),
                Method::Trace => "TRACE".to_string(),
                Method::Patch => "PATCH".to_string(),
                Method::Other(other) => other,
            };
            let path = request
                .path_with_query()
                .unwrap_or_else(|| "/".to_string());
            let reply = handle_http_request(&HttpRequest { method, path });
            let headers = Fields::new();
            let _ = headers.set(
                &"content-type".to_string(),
                &[reply.content_type.as_bytes().to_vec()],
            );
            let response = OutgoingResponse::new(headers);
            let _ = response.set_status_code(reply.status);
            if let Ok(body) = response.body() {
                if let Ok(stream) = body.write() {
                    let _ = stream.blocking_write_and_flush(reply.body.as_bytes());
                }
                let _ = OutgoingBody::finish(body, None);
            }
            ResponseOutparam::set(response_out, Ok(response));
        }
    }

    #[allow(unsafe_code)]
    wasi::http::proxy::export!(Component with_types_in wasi);
}
