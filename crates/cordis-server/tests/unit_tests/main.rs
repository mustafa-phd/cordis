#![forbid(unsafe_code)]

mod accept;
#[cfg(feature = "acl")]
mod acl;
mod body;
mod body_part2;
mod body_request;
#[cfg(not(target_arch = "wasm32"))]
mod compression;
mod cookie;
#[cfg(feature = "cors")]
mod cors;
#[cfg(feature = "echo")]
mod echo;
mod error;
#[cfg(feature = "forwarded")]
mod forwarded;
mod health;
mod http_util;
#[cfg(not(target_arch = "wasm32"))]
mod listen;
mod multipart;
mod openapi;
mod protocol;
#[cfg(feature = "proxy")]
mod proxy;
#[cfg(feature = "rate-limit")]
mod rate_limit;
mod route;
mod schema;
#[cfg(not(target_arch = "wasm32"))]
mod server;
mod sse;
#[cfg(feature = "static-files")]
mod static_files;
#[cfg(not(target_arch = "wasm32"))]
mod websocket;
