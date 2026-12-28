//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

macro_rules! ensure {
  ($cond:expr, $err:expr) => {
    if !$cond {
      return Err($err);
    }
  };
}
macro_rules! ret_if {
  ($cond:expr) => {
    if $cond {
      return;
    }
  };
  ($cond:expr, $val:expr) => {
    if $cond {
      return $val;
    }
  };
}

pub mod calendar;
pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;
#[cfg(feature = "cron-tz")]
mod tz;

pub use calendar::{CalendarError, ExclusionCalendar, MAX_CALENDAR_CRON_RULES, MAX_CALENDAR_DAILY_WINDOWS, MAX_CALENDAR_HOLIDAYS, MAX_CALENDAR_RANGES, MAX_CALENDAR_SKIP_ITERATIONS};
pub use cron::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
pub use cron::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, IanaZone, MAX_TIMEZONE_BYTES};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{
  DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DrainOutcome, FailurePolicy, JobContext, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError, ScheduledHandle, TimerCompletedEvent,
  TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerHandle, TimerKind, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule, TimerService,
  TimerStartedEvent, TimerStartedPayload,
};
