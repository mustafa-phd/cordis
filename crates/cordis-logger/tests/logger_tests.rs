#![forbid(unsafe_code)]

mod common;

#[path = "logger/console_and_file.rs"]
mod console_and_file;
#[path = "logger/filtering_and_dispatch.rs"]
mod filtering_and_dispatch;
#[path = "logger/formatting_and_redaction.rs"]
mod formatting_and_redaction;
#[path = "logger/scope.rs"]
mod scope;
