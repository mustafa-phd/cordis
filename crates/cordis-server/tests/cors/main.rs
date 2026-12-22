#![cfg(all(not(target_arch = "wasm32"), feature = "cors"))]
//! CORS integration tests for `cordis-server`.

mod cordis_integration;
mod harness;
mod middleware_and_overrides;
