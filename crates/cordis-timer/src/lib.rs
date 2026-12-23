#![forbid(unsafe_code)]

//! Fiber-scoped timer service and zero-dependency bitmask cron scheduler for Cordis.

pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;

use std::fmt;

use serde::{Deserialize, Serialize};

pub use cron::{CronError, CronSchedule, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{TimerHandle, TimerService};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    #[default]
    Reject,
    Replace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OverlapPolicy {
    #[default]
    SkipIfRunning,
    AllowConcurrent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerKind {
    Timeout {
        delay_ms: u64,
    },
    Interval {
        delay_ms: u64,
    },
    Cron {
        expression: String,
        utc_offset_secs: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedTimerInfo {
    pub name: String,
    pub kind: NamedTimerKind,
    pub next_run_utc_ms: Option<i64>,
    pub paused: bool,
    pub last_run_utc_ms: Option<i64>,
    pub run_count: u64,
    pub skipped_count: u64,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerError {
    Disposed,
    EmptyName,
    AlreadyExists(String),
    InvalidCron(CronError),
}

impl From<CronError> for NamedTimerError {
    fn from(err: CronError) -> Self {
        Self::InvalidCron(err)
    }
}

impl fmt::Display for NamedTimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disposed => f.write_str("Context has been disposed"),
            Self::EmptyName => f.write_str("timer name must not be empty"),
            Self::AlreadyExists(name) => write!(f, "named timer '{name}' already exists"),
            Self::InvalidCron(err) => write!(f, "invalid cron expression: {err}"),
        }
    }
}

impl std::error::Error for NamedTimerError {}
