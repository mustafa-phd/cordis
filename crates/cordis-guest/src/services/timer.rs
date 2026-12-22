//! Typed `postcard` client for the `timer` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_TIMER;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Request to schedule a fiber-scoped timeout or repeating interval.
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

/// Response returned when a timer is scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleTimerResponse {
    /// Host-assigned timer handle ID.
    pub timer_id: u64,
}

/// Request to cancel a previously scheduled timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelTimerRequest {
    /// Timer ID returned by [`set_timeout`] or [`set_interval`].
    pub timer_id: u64,
}

/// Response returned when cancelling a timer.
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

/// Schedules a one-shot timer that emits `event_name` with a `postcard`-encoded `payload`
/// after `delay_ms`.
#[cfg(feature = "runtime")]
pub fn set_timeout<T: Serialize + ?Sized>(
    delay_ms: u64,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    let bytes = crate::codec::encode(payload)?;
    set_timeout_raw(delay_ms, event_name, bytes)
}

/// Schedules a one-shot timer that emits `event_name` with pre-encoded raw `payload` bytes
/// after `delay_ms`.
#[cfg(feature = "runtime")]
pub fn set_timeout_raw(
    delay_ms: u64,
    event_name: &str,
    payload: Vec<u8>,
) -> Result<u64, GuestError> {
    let resp: ScheduleTimerResponse = call_service(
        SERVICE_TIMER,
        "schedule",
        &ScheduleTimerRequest {
            delay_ms,
            event_name: event_name.to_string(),
            payload,
            repeat: false,
        },
    )?;
    Ok(resp.timer_id)
}

/// Schedules a repeating interval timer that emits `event_name` with a `postcard`-encoded
/// `payload` every `delay_ms`.
#[cfg(feature = "runtime")]
pub fn set_interval<T: Serialize + ?Sized>(
    delay_ms: u64,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    let bytes = crate::codec::encode(payload)?;
    set_interval_raw(delay_ms, event_name, bytes)
}

/// Schedules a repeating interval timer that emits `event_name` with pre-encoded raw `payload`
/// bytes every `delay_ms`.
#[cfg(feature = "runtime")]
pub fn set_interval_raw(
    delay_ms: u64,
    event_name: &str,
    payload: Vec<u8>,
) -> Result<u64, GuestError> {
    let resp: ScheduleTimerResponse = call_service(
        SERVICE_TIMER,
        "schedule",
        &ScheduleTimerRequest {
            delay_ms,
            event_name: event_name.to_string(),
            payload,
            repeat: true,
        },
    )?;
    Ok(resp.timer_id)
}

/// Cancels a scheduled timer by ID.
#[cfg(feature = "runtime")]
pub fn cancel(timer_id: u64) -> Result<bool, GuestError> {
    let resp: CancelTimerResponse =
        call_service(SERVICE_TIMER, "cancel", &CancelTimerRequest { timer_id })?;
    Ok(resp.cancelled)
}

/// Schedules an unnamed recurring UTC cron job that emits `event_name` with a `postcard`-encoded
/// `payload` on each matching tick.
#[cfg(feature = "runtime")]
pub fn schedule_cron<T: Serialize + ?Sized>(
    expression: &str,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    schedule_cron_with_offset(expression, 0, event_name, payload)
}

/// Schedules an unnamed recurring cron job with a fixed `utc_offset_secs` (`-43200..=50400`) that
/// emits `event_name` with a `postcard`-encoded `payload` on each matching tick.
#[cfg(feature = "runtime")]
pub fn schedule_cron_with_offset<T: Serialize + ?Sized>(
    expression: &str,
    utc_offset_secs: i32,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    let bytes = crate::codec::encode(payload)?;
    schedule_cron_raw(expression, utc_offset_secs, event_name, bytes)
}

/// Schedules an unnamed recurring cron job with a fixed `utc_offset_secs` and pre-encoded raw
/// `payload` bytes.
#[cfg(feature = "runtime")]
pub fn schedule_cron_raw(
    expression: &str,
    utc_offset_secs: i32,
    event_name: &str,
    payload: Vec<u8>,
) -> Result<u64, GuestError> {
    let resp: ScheduleTimerResponse = call_service(
        SERVICE_TIMER,
        "schedule_cron",
        &ScheduleCronRequest {
            expression: expression.to_string(),
            utc_offset_secs,
            event_name: event_name.to_string(),
            payload,
        },
    )?;
    Ok(resp.timer_id)
}

/// Schedules a plugin-scoped named timer with a `postcard`-encoded `payload`.
#[cfg(feature = "runtime")]
pub fn schedule_named<T: Serialize + ?Sized>(
    name: &str,
    kind: NamedTimerKind,
    policy: ConflictPolicy,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    let bytes = crate::codec::encode(payload)?;
    schedule_named_raw(name, kind, policy, event_name, bytes)
}

/// Schedules a plugin-scoped named timer with pre-encoded raw `payload` bytes.
#[cfg(feature = "runtime")]
pub fn schedule_named_raw(
    name: &str,
    kind: NamedTimerKind,
    policy: ConflictPolicy,
    event_name: &str,
    payload: Vec<u8>,
) -> Result<u64, GuestError> {
    let resp: ScheduleTimerResponse = call_service(
        SERVICE_TIMER,
        "schedule_named",
        &ScheduleNamedTimerRequest {
            name: name.to_string(),
            kind,
            policy,
            event_name: event_name.to_string(),
            payload,
        },
    )?;
    Ok(resp.timer_id)
}

/// Schedules a plugin-scoped named recurring cron job with a fixed `utc_offset_secs`
/// (`0` for UTC, valid range `-43200..=50400`).
#[cfg(feature = "runtime")]
pub fn schedule_named_cron<T: Serialize + ?Sized>(
    name: &str,
    expression: &str,
    utc_offset_secs: i32,
    policy: ConflictPolicy,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    schedule_named(
        name,
        NamedTimerKind::Cron {
            expression: expression.to_string(),
            utc_offset_secs,
        },
        policy,
        event_name,
        payload,
    )
}

/// Schedules a plugin-scoped named one-shot timeout.
#[cfg(feature = "runtime")]
pub fn schedule_named_timeout<T: Serialize + ?Sized>(
    name: &str,
    delay_ms: u64,
    policy: ConflictPolicy,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    schedule_named(
        name,
        NamedTimerKind::Timeout { delay_ms },
        policy,
        event_name,
        payload,
    )
}

/// Schedules a plugin-scoped named repeating interval timer.
#[cfg(feature = "runtime")]
pub fn schedule_named_interval<T: Serialize + ?Sized>(
    name: &str,
    delay_ms: u64,
    policy: ConflictPolicy,
    event_name: &str,
    payload: &T,
) -> Result<u64, GuestError> {
    schedule_named(
        name,
        NamedTimerKind::Interval { delay_ms },
        policy,
        event_name,
        payload,
    )
}

/// Pauses a plugin-scoped named timer in O(1) time without removing its registration.
#[cfg(feature = "runtime")]
pub fn pause_named(name: &str) -> Result<bool, GuestError> {
    let resp: PauseNamedTimerResponse = call_service(
        SERVICE_TIMER,
        "pause_named",
        &NamedTimerRequest {
            name: name.to_string(),
        },
    )?;
    Ok(resp.paused)
}

/// Resumes a paused plugin-scoped named timer in O(1) time.
#[cfg(feature = "runtime")]
pub fn resume_named(name: &str) -> Result<bool, GuestError> {
    let resp: ResumeNamedTimerResponse = call_service(
        SERVICE_TIMER,
        "resume_named",
        &NamedTimerRequest {
            name: name.to_string(),
        },
    )?;
    Ok(resp.resumed)
}

/// Cancels a plugin-scoped named timer in O(1) time.
#[cfg(feature = "runtime")]
pub fn cancel_named(name: &str) -> Result<bool, GuestError> {
    let resp: CancelTimerResponse = call_service(
        SERVICE_TIMER,
        "cancel_named",
        &NamedTimerRequest {
            name: name.to_string(),
        },
    )?;
    Ok(resp.cancelled)
}

/// Fetches metadata for an active plugin-scoped named timer in O(1) time.
#[cfg(feature = "runtime")]
pub fn get_named(name: &str) -> Result<Option<NamedTimerInfo>, GuestError> {
    let resp: GetNamedTimerResponse = call_service(
        SERVICE_TIMER,
        "get_named",
        &NamedTimerRequest {
            name: name.to_string(),
        },
    )?;
    Ok(resp.info)
}

/// Lists metadata snapshots for all active named timers owned by the calling plugin.
#[cfg(feature = "runtime")]
pub fn list_named() -> Result<Vec<NamedTimerInfo>, GuestError> {
    let resp: ListNamedTimersResponse = call_service(SERVICE_TIMER, "list_named", &())?;
    Ok(resp.timers)
}
