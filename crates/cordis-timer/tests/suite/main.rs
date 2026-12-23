#![forbid(unsafe_code)]

mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod timers;
