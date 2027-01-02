#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_async.rs"]
mod common_async;

mod common;
mod cron_oracle;

#[cfg(not(target_arch = "wasm32"))]
mod async_sleep_interval;
mod timer;
