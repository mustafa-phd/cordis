mod body;
mod config;
mod cookie;
#[cfg(not(target_arch = "wasm32"))]
mod decompress;
mod error;
mod event_stream;
mod http_util;
mod multipart;
mod protocol;
mod proxy_pool;
mod retry;
mod service;
#[cfg(not(target_arch = "wasm32"))]
mod socks_connector;
mod ssrf;
#[cfg(not(target_arch = "wasm32"))]
mod tls;
#[cfg(not(target_arch = "wasm32"))]
mod transport_connector;
#[cfg(not(target_arch = "wasm32"))]
mod transport_forward_proxy;
#[cfg(not(target_arch = "wasm32"))]
mod transport_http1;
#[cfg(not(target_arch = "wasm32"))]
mod transport_worker;
#[cfg(not(target_arch = "wasm32"))]
mod transport_ws_handle;
mod wire;
