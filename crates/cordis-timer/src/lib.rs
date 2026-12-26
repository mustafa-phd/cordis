//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;

pub use cron::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
pub use cron::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, MAX_TIMEZONE_BYTES};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{DrainOutcome, FailurePolicy, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError, TimerHandle, TimerKind, TimerSchedule, TimerService};
