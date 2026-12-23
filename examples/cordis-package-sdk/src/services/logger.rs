//! Shared `postcard` wire DTO types for the `logger` host service.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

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
