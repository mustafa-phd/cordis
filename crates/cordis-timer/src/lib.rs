//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;

pub use cron::{
  CronError, CronSchedule, CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_TIMEZONE_BYTES, MAX_UTC_OFFSET_SECS,
  MIN_UTC_OFFSET_SECS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{FailurePolicy, JobOptions, MisfirePolicy, ScheduleError, TimerHandle, TimerKind, TimerSchedule, TimerService};
