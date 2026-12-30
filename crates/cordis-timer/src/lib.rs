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
macro_rules! define_string_error {
  ($(#[$meta:meta])* $vis:vis struct $name:ident;) => {
    $(#[$meta])*
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    $vis struct $name(String);
    impl<'de> serde::Deserialize<'de> for $name {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::cron::de_bounded_string::<4096, String, D>(d).map(Self)
      }
    }
    impl std::fmt::Display for $name {
      fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
      }
    }
    impl std::error::Error for $name {}
  };
}

pub(crate) const fn civil_from_days(z: i64) -> (i64, u8, u8) {
  let z = z + 719_468;
  let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
  (yoe as i64 + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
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
