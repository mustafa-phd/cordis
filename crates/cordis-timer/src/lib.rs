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
macro_rules! def_fns {
  ($( $(#[$m:meta])* $vis:vis $n:ident($($a:ident : $t:ty),*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( $(#[$m])* $vis fn $n($($a : $t),*) -> $r { $b } )*
  };
  (inline $( $(#[$m:meta])* $vis:vis $n:ident($($a:ident : $t:ty),*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( #[inline] $(#[$m])* $vis fn $n($($a : $t),*) -> $r { $b } )*
  };
  (const $( $(#[$m:meta])* $vis:vis $n:ident($($a:ident : $t:ty),*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( $(#[$m])* $vis const fn $n($($a : $t),*) -> $r { $b } )*
  };
  (inline const $( $(#[$m:meta])* $vis:vis $n:ident($($a:ident : $t:ty),*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( #[inline] $(#[$m])* $vis const fn $n($($a : $t),*) -> $r { $b } )*
  };
}
macro_rules! pub_methods {
  ($( $(#[$m:meta])* $n:ident($($a:tt)*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( $(#[$m])* pub fn $n($($a)*) -> $r { $b } )*
  };
  ($( $(#[$m:meta])* $n:ident($($a:tt)*) -> $r:ty { $b:expr } ),* $(,)?) => {
    $( $(#[$m])* pub fn $n($($a)*) -> $r { $b } )*
  };
}

pub mod cron;
#[cfg(not(target_arch = "wasm32"))]
mod service;

pub use cron::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
pub use cron::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, MAX_TIMEZONE_BYTES};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{
  DrainOutcome, FailurePolicy, JobContext, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload,
  TimerFailureReason, TimerHandle, TimerKind, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule, TimerService, TimerStartedEvent, TimerStartedPayload,
};
