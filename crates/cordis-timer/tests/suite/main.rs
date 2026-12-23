#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod async_and_isolation;
#[cfg(not(target_arch = "wasm32"))]
mod bulk_and_driver;
#[cfg(not(target_arch = "wasm32"))]
mod common;
mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod paused_time_cron;
mod paused_time_edge_cases;
#[cfg(not(target_arch = "wasm32"))]
mod service_and_registry;
