//! Shared `postcard` wire DTO types for the `timer` host service.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Request to schedule a fiber-scoped timeout or repeating interval (`timer::schedule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleTimerRequest {
  /// Delay (or interval period) in milliseconds.
  pub delay_ms: u64,
  /// Logical event name emitted on `WasmEvent` when the timer fires.
  pub event_name: String,
  /// `postcard`-encoded event payload delivered when the timer fires.
  pub payload: Vec<u8>,
  /// When `true`, repeats every `delay_ms`; when `false`, fires once.
  pub repeat: bool,
}

/// Response returned when a timer is scheduled (`timer::schedule`, `timer::schedule_cron`,
/// `timer::schedule_named`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleTimerResponse {
  /// Host-assigned timer handle ID.
  pub timer_id: u64,
}

/// Request to cancel a previously scheduled timer (`timer::cancel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelTimerRequest {
  /// Timer ID returned by `timer::schedule`, `timer::schedule_cron`, or `timer::schedule_named`.
  pub timer_id: u64,
}

/// Response returned when cancelling a timer (`timer::cancel`, `timer::cancel_named`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelTimerResponse {
  /// `true` if the timer existed and was cancelled.
  pub cancelled: bool,
}

/// Policy controlling how the host handles scheduling a named timer when a timer with the same
/// name is already active for the calling plugin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
  /// Reject registration if a named timer with the same name already exists for this plugin.
  #[default]
  Reject,
  /// Cancel and replace the existing named timer for this plugin in O(1) time.
  Replace,
}

/// Classification and schedule parameters for a named timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedTimerKind {
  /// One-shot timeout firing after `delay_ms` milliseconds.
  Timeout {
    /// Delay in milliseconds before firing once.
    delay_ms: u64,
  },
  /// Recurring interval firing every `delay_ms` milliseconds.
  Interval {
    /// Interval period in milliseconds.
    delay_ms: u64,
  },
  /// Recurring calendar cron job defined by `expression` and fixed `utc_offset_secs`.
  Cron {
    /// 5-field, 6-field, or `@` preset cron expression.
    expression: String,
    /// Fixed UTC offset in seconds (`0` for UTC, valid range `-43200..=50400`).
    utc_offset_secs: i32,
  },
}

/// Serializable metadata snapshot for an active plugin-scoped named timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedTimerInfo {
  /// Plugin-scoped timer name.
  pub name: String,
  /// Host-assigned timer handle ID.
  pub timer_id: u64,
  /// Schedule classification and parameters.
  pub kind: NamedTimerKind,
  /// Next scheduled UTC execution time as Unix epoch milliseconds, if upcoming.
  pub next_run_utc_ms: Option<i64>,
  /// Whether this named timer is currently paused.
  pub paused: bool,
  /// Most recent UTC execution start time as Unix epoch milliseconds, if the timer has run.
  pub last_run_utc_ms: Option<i64>,
  /// Total number of executions started for this named timer.
  pub run_count: u64,
  /// Number of ticks skipped while an execution was in flight.
  pub skipped_count: u64,
  /// Whether at least one execution is currently in progress.
  pub running: bool,
}

/// Request to schedule an unnamed fiber-scoped cron timer (`timer::schedule_cron`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleCronRequest {
  /// 5-field, 6-field, or `@` preset cron expression.
  pub expression: String,
  /// Fixed UTC offset in seconds (`0` for UTC, valid range `-43200..=50400`).
  pub utc_offset_secs: i32,
  /// Logical event name emitted on `WasmEvent` when the cron timer fires.
  pub event_name: String,
  /// `postcard`-encoded event payload delivered when the cron timer fires.
  pub payload: Vec<u8>,
}

/// Request to schedule a plugin-scoped named timer (`timer::schedule_named`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleNamedTimerRequest {
  /// Plugin-scoped unique timer name (must be non-empty).
  pub name: String,
  /// Schedule definition (one-shot timeout, repeating interval, or cron).
  pub kind: NamedTimerKind,
  /// Conflict resolution policy when `name` already exists for this plugin.
  pub policy: ConflictPolicy,
  /// Logical event name emitted on `WasmEvent` when the timer fires.
  pub event_name: String,
  /// `postcard`-encoded event payload delivered when the timer fires.
  pub payload: Vec<u8>,
}

/// Request identifying a plugin-scoped named timer by name (`pause_named`, `resume_named`,
/// `cancel_named`, `get_named`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedTimerRequest {
  /// Plugin-scoped timer name.
  pub name: String,
}

/// Response returned by `timer::pause_named`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseNamedTimerResponse {
  /// `true` if the named timer existed for the caller and was paused.
  pub paused: bool,
}

/// Response returned by `timer::resume_named`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeNamedTimerResponse {
  /// `true` if the named timer existed for the caller and was resumed.
  pub resumed: bool,
}

/// Response returned by `timer::get_named`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetNamedTimerResponse {
  /// Metadata snapshot if an active named timer with the requested name exists for the caller.
  pub info: Option<NamedTimerInfo>,
}

/// Response returned by `timer::list_named`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListNamedTimersResponse {
  /// Sorted list of active named timers owned by the calling plugin.
  pub timers: Vec<NamedTimerInfo>,
}
