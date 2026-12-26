#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

//! Minimal WebAssembly Component Model WASI HTTP proxy plugin (`wasi:http/proxy`)
//! targeting `wasm32-wasip2` with pure-Rust testable request routing.

use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response};

/// Pure Rust HTTP handler runnable on both native (`cargo test`) and `wasm32-wasip2`.
pub fn handle_http_request(req: &Request) -> Response {
    let path = req.path();
    match (req.method().as_str(), path) {
        ("GET", "/") => Response::text("Hello from {{project_name}} (wasi:http/proxy)\n"),
        ("GET", "/health") => Response::text("ok\n"),
        _ => Response::not_found(format!("not found: {} {path}\n", req.method())),
    }
}

pub struct Handler;

impl HttpHandler for Handler {
    type Response = Response;

    fn handle(request: Request) -> Self::Response {
        handle_http_request(&request)
    }
}

cordis_package_sdk::export_http_handler!(Handler);
