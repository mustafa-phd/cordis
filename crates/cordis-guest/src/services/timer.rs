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
