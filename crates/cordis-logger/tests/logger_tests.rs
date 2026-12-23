#![forbid(unsafe_code)]

mod common;

#[path = "logger/console_and_suppression.rs"]
mod console_and_suppression;
#[cfg(not(target_arch = "wasm32"))]
#[path = "logger/file_exporter.rs"]
mod file_exporter;
#[path = "logger/filtering_and_dispatch.rs"]
mod filtering_and_dispatch;
#[path = "logger/formatting_and_redaction.rs"]
mod formatting_and_redaction;
#[path = "logger/lock_free_dispatch.rs"]
mod lock_free_dispatch;
#[path = "logger/runtime_reload.rs"]
mod runtime_reload;
#[path = "logger/scope.rs"]
mod scope;
