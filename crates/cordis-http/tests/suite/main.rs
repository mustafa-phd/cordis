#![forbid(unsafe_code)]

#[cfg(feature = "json")]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;
#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

#[cfg(not(target_arch = "wasm32"))]
#[macro_use]
mod common;

mod cache;
mod core;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod h2_conformance;
mod informational;
mod insights_regression;
mod parity_regression;
#[cfg(not(target_arch = "wasm32"))]
mod security_and_proxy;
mod socks_and_perf;
mod sse;
mod timing;
mod tls_info;
#[cfg(not(target_arch = "wasm32"))]
mod trailers;
#[cfg(not(target_arch = "wasm32"))]
mod transport;
#[cfg(not(target_arch = "wasm32"))]
mod upgrade;
