use std::fmt;

use serde::{Deserialize, Serialize};

use crate::cron::CronError;

/// Error produced by scoped timers when cancelled, explicitly terminated, or timed out while draining.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimerError {
    /// The owning [`cordis_core::Fiber`] was disposed before the timer completed.
    Disposed,
    /// An [`IntervalStream`](crate::IntervalStream) was terminated via `throw_stream`.
    Thrown(String),
    /// An async drain operation exceeded its allotted timeout while jobs remained in flight.
    Timeout,
}

impl fmt::Display for TimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disposed => f.write_str("Context has been disposed"),
            Self::Thrown(reason) => f.write_str(reason),
            Self::Timeout => f.write_str("Timer drain timed out"),
        }
    }
}

impl std::error::Error for TimerError {}

/// Serializable timer configuration metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerConfig {
    pub delay_ms: u64,
    pub no_trailing: bool,
}

impl TimerConfig {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Policy controlling how [`TimerService`](crate::TimerService) handles registering a named timer
/// when a timer with the same name is already active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    /// Reject registration with [`NamedTimerError::AlreadyExists`].
    #[default]
    Reject,
    /// Cancel and replace the existing named timer in O(1) time.
    Replace,
}

/// Policy controlling how async timers handle a new tick while a previous execution is still active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverlapPolicy {
    /// Spawn each tick's future concurrently with any in-flight executions.
    #[default]
    Allow,
    /// Skip ticks in O(1) time while a previous execution is still running.
    Skip,
}

impl OverlapPolicy {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Classification and configuration metadata for a registered named timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerKind {
    /// One-shot timeout firing after `delay_ms` milliseconds.
    Timeout { delay_ms: u64 },
    /// Recurring interval firing every `delay_ms` milliseconds.
    Interval { delay_ms: u64 },
    /// Recurring calendar cron job defined by `expression` and fixed `utc_offset_secs`.
    Cron {
        expression: String,
        utc_offset_secs: i32,
    },
}

/// Serializable metadata snapshot for an active named timer in [`TimerService`](crate::TimerService).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedTimerInfo {
    pub name: String,
    pub kind: NamedTimerKind,
    /// Next scheduled UTC execution time as Unix epoch milliseconds, if upcoming.
    pub next_run_utc_ms: Option<i64>,
    /// Whether this named timer is currently paused.
    pub paused: bool,
    /// Most recent UTC execution start time as Unix epoch milliseconds, if the timer has run.
    pub last_run_utc_ms: Option<i64>,
    /// Total number of executions started for this named timer.
    pub run_count: u64,
    /// Number of ticks skipped due to [`OverlapPolicy::Skip`] while an execution was in flight.
    pub skipped_count: u64,
    /// Whether at least one execution is currently in progress.
    pub running: bool,
}

impl NamedTimerInfo {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Structured, `serde`-serializable error returned by named timer registration APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerError {
    /// The owning [`cordis_core::Fiber`] has already been disposed.
    Disposed,
    /// The supplied timer name was empty.
    EmptyName,
    /// A timer with this name is already active and [`ConflictPolicy::Reject`] was specified.
    AlreadyExists(String),
    /// The supplied cron expression could not be parsed.
    InvalidCron(CronError),
}

impl NamedTimerError {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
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
