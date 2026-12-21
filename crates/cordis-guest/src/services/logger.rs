//! Typed `postcard` client for the `logger` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_LOGGER;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Log severity level matching `cordis_logger::LoggerLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LogLevel {
    /// Error severity.
    Error = 0,
    /// Warning severity.
    Warn = 1,
    /// Informational severity.
    Info = 2,
    /// Debug severity.
    Debug = 3,
}

/// Structured log entry sent to the host `logger` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Severity level.
    pub level: LogLevel,
    /// Logger name / target.
    pub target: String,
    /// Log message text.
    pub message: String,
    /// Optional structured key/value fields.
    pub fields: Vec<(String, String)>,
}

/// Emits a structured [`LogEntry`] through the host `logger` service.
#[cfg(feature = "runtime")]
pub fn log_entry(entry: &LogEntry) -> Result<(), GuestError> {
    call_service(SERVICE_LOGGER, "log", entry)
}

/// Emits a plain log message at the given [`LogLevel`].
#[cfg(feature = "runtime")]
pub fn log(level: LogLevel, target: &str, message: &str) -> Result<(), GuestError> {
    log_entry(&LogEntry {
        level,
        target: target.to_string(),
        message: message.to_string(),
        fields: Vec::new(),
    })
}

/// Emits an error-level log message.
#[cfg(feature = "runtime")]
pub fn error(target: &str, message: &str) -> Result<(), GuestError> {
    log(LogLevel::Error, target, message)
}

/// Emits a warning-level log message.
#[cfg(feature = "runtime")]
pub fn warn(target: &str, message: &str) -> Result<(), GuestError> {
    log(LogLevel::Warn, target, message)
}

/// Emits an info-level log message.
#[cfg(feature = "runtime")]
pub fn info(target: &str, message: &str) -> Result<(), GuestError> {
    log(LogLevel::Info, target, message)
}

/// Emits a debug-level log message.
#[cfg(feature = "runtime")]
pub fn debug(target: &str, message: &str) -> Result<(), GuestError> {
    log(LogLevel::Debug, target, message)
}
