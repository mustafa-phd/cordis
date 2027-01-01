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

pub(crate) use cordis_integrity::{civil_from_days, days_from_civil};

pub mod calendar;
pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;
pub mod trigger;
#[cfg(feature = "cron-tz")]
mod tz;

pub use calendar::{CalendarError, ExclusionCalendar, MAX_CALENDAR_CRON_RULES, MAX_CALENDAR_DAILY_WINDOWS, MAX_CALENDAR_HOLIDAYS, MAX_CALENDAR_RANGES, MAX_CALENDAR_SKIP_ITERATIONS};
pub use cron::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
pub use cron::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, IanaZone, MAX_TIMEZONE_BYTES};
#[cfg(all(not(target_arch = "wasm32"), feature = "reclaim-test-hooks"))]
#[doc(hidden)]
pub use service::__reclaim_test;
#[cfg(not(target_arch = "wasm32"))]
pub use service::{
  DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY, DrainOutcome, FailurePolicy, JobContext, JobOptions, JobOptionsUpdate, MisfirePolicy,
  OverlapPolicy, ScheduleError, ScheduledHandle, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerHandle, TimerInterval, TimerKind,
  TimerMisfiredEvent, TimerMisfiredPayload, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule, TimerService, TimerStartedEvent, TimerStartedPayload, TimerVetoEvent,
  TimerVetoPayload,
};
pub use trigger::{
  AndTrigger, CalendarIntervalTrigger, CalendarIntervalUnit, CustomTrigger, DEFAULT_AND_TRIGGER_MAX_STEPS, DailyIntervalUnit, DailyTimeIntervalTrigger, FnTrigger, OrTrigger, TimeOfDay, Trigger,
  TriggerContext,
};
