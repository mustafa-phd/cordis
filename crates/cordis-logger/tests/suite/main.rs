#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_temp_dir.rs"]
pub(crate) mod common_temp_dir;

mod common;

mod decode_budgets;
mod exporter_reload;
#[cfg(not(target_arch = "wasm32"))]
mod file_reopen;
mod hooks;
mod instrument;
#[cfg(feature = "json")]
mod json_schema;
mod log_bridge;
mod logger;
#[cfg(not(target_arch = "wasm32"))]
mod queue_races;
mod sampling;
mod service_runtime;
mod source_locations;
mod span_filter;
mod stacktrace;
mod trace_context;
mod writer_exporter;
