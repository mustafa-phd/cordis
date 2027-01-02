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
macro_rules! impl_validated_serde {
  (@validate $val:expr) => {
    $val.validate()
  };
  (@validate $val:expr, $method:ident) => {
    $val.$method()
  };
  ($($ty:ty $(: $method:ident)?),+ $(,)?) => {
    $(
      impl serde::Serialize for $ty {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          Self::serialize(self, s)
        }
      }
      impl<'de> serde::Deserialize<'de> for $ty {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          impl_validated_serde!(@validate Self::deserialize(d)? $(, $method)?).map_err(serde::de::Error::custom)
        }
      }
    )+
  };
}
macro_rules! impl_into_custom_trigger {
  ($($ty:ty),+ $(,)?) => {
    $(
      impl $ty {
        /// Converts this trigger into a [`crate::trigger::CustomTrigger`].
        pub fn into_custom(self) -> crate::trigger::CustomTrigger {
          crate::trigger::CustomTrigger::new(self)
        }
      }
      impl From<$ty> for crate::trigger::CustomTrigger {
        fn from(trigger: $ty) -> Self {
          trigger.into_custom()
        }
      }
    )+
  };
}
macro_rules! impl_apply_timezone_options {
  () => {
    #[cfg(feature = "cron-tz")]
    fn apply_timezone_options(&self, timezone: Option<&crate::tz::CronTimeZone>, dst_policy: Option<crate::tz::DstPolicy>) -> Result<Option<crate::trigger::CustomTrigger>, crate::cron::CronError> {
      ret_if!(timezone.is_none() && dst_policy.is_none(), Ok(None));
      let mut updated = self.clone();
      if let Some(tz) = timezone {
        updated = updated.with_timezone(tz.clone())?;
      }
      if let Some(policy) = dst_policy {
        updated = updated.with_dst_policy(policy);
      }
      Ok(Some(updated.into_custom()))
    }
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
  BackfillOutcome, BackfillRequest, DEFAULT_BACKFILL_MAX_RUNS, DEFAULT_MAX_BUFFERED_RUNS, DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY,
  DrainOutcome, FailurePolicy, JobContext, JobOptions, JobOptionsUpdate, MisfirePolicy, OverlapPolicy, RetryPolicy, ScheduleError, ScheduledHandle, TimerCompletedEvent, TimerCompletedPayload,
  TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerHandle, TimerInterval, TimerKind, TimerMisfiredEvent, TimerMisfiredPayload, TimerRemovalReason, TimerRemovedEvent,
  TimerRemovedPayload, TimerSchedule, TimerService, TimerStartedEvent, TimerStartedPayload, TimerVetoEvent, TimerVetoPayload,
};
pub use trigger::{
  AndTrigger, CalendarIntervalTrigger, CalendarIntervalUnit, CustomTrigger, DEFAULT_AND_TRIGGER_MAX_STEPS, DailyIntervalUnit, DailyTimeIntervalTrigger, FnTrigger, OrTrigger, TimeOfDay, Trigger,
  TriggerContext,
};
