//! Unified pluggable [`Trigger`] trait, [`CustomTrigger`], and zero-dependency [`CalendarIntervalTrigger`] (WASM-compatible).
use crate::cron::{SECS_PER_DAY, days_in_month_leap, is_leap_year};
use crate::{civil_from_days, days_from_civil};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

const MS_PER_DAY: i64 = SECS_PER_DAY * 1_000;

/// Snapshot of scheduler timing and execution history passed to [`Trigger::next_fire_ms`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerContext {
  /// Current scheduler wall-clock timestamp (UTC epoch milliseconds).
  pub now_ms: i64,
  /// Scheduled fire timestamp (UTC epoch milliseconds) of the previous run, if any.
  pub last_scheduled_ms: Option<i64>,
  /// Actual start timestamp (UTC epoch milliseconds) of the previous run, if any.
  pub last_actual_ms: Option<i64>,
  /// Completion timestamp (UTC epoch milliseconds) of the previous run, if any.
  pub last_completion_ms: Option<i64>,
  /// Total number of runs started so far for this job.
  pub runs: u64,
  /// Number of consecutive failed runs immediately preceding this computation.
  pub consecutive_failures: u64,
}

impl TriggerContext {
  /// Creates an initial [`TriggerContext`] at `now_ms` with no prior runs or failures.
  pub const fn initial(now_ms: i64) -> Self {
    Self { now_ms, last_scheduled_ms: None, last_actual_ms: None, last_completion_ms: None, runs: 0, consecutive_failures: 0 }
  }
}

/// Pluggable trigger computing the next UTC epoch millisecond fire timestamp for a repeating job.
///
/// Returning `None` cleanly terminates the job with `TimerRemovalReason::Completed`.
pub trait Trigger: Send + Sync + fmt::Debug + 'static {
  /// Returns the next UTC epoch millisecond fire timestamp, or `None` to stop scheduling further runs.
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64>;
}

/// Closure adapter implementing [`Trigger`].
pub struct FnTrigger<F>(pub F);

impl<F> FnTrigger<F> {
  /// Wraps a closure `F` as a [`Trigger`].
  pub const fn new(f: F) -> Self {
    Self(f)
  }
}

impl<F> fmt::Debug for FnTrigger<F> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("FnTrigger(..)")
  }
}

impl<F: Fn(&TriggerContext) -> Option<i64> + Send + Sync + 'static> Trigger for FnTrigger<F> {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    (self.0)(ctx)
  }
}

/// Thin, O(1)-cloneable `Arc`-backed wrapper around a dynamic [`Trigger`].
///
/// Equality compares the underlying `Arc` pointer identity (`Arc::ptr_eq`).
#[derive(Clone)]
pub struct CustomTrigger(Arc<dyn Trigger>);

impl CustomTrigger {
  /// Wraps any [`Trigger`] implementation.
  pub fn new(trigger: impl Trigger) -> Self {
    Self(Arc::new(trigger))
  }

  /// Wraps an already-allocated `Arc<dyn Trigger>`.
  pub fn from_arc(trigger: Arc<dyn Trigger>) -> Self {
    Self(trigger)
  }

  /// Wraps a closure `Fn(&TriggerContext) -> Option<i64>` via [`FnTrigger`].
  pub fn from_fn<F>(f: F) -> Self
  where
    F: Fn(&TriggerContext) -> Option<i64> + Send + Sync + 'static,
  {
    Self::new(FnTrigger(f))
  }

  /// Returns a reference to the underlying [`Trigger`].
  pub fn as_trigger(&self) -> &dyn Trigger {
    &*self.0
  }

  /// Evaluates [`Trigger::next_fire_ms`] inside [`catch_unwind`], returning `None` if the trigger panics.
  #[inline]
  pub(crate) fn safe_next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    catch_unwind(AssertUnwindSafe(|| self.0.next_fire_ms(ctx))).ok().flatten()
  }
}

impl fmt::Debug for CustomTrigger {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("CustomTrigger").field(&self.0).finish()
  }
}

impl PartialEq for CustomTrigger {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for CustomTrigger {}

impl From<Arc<dyn Trigger>> for CustomTrigger {
  fn from(trigger: Arc<dyn Trigger>) -> Self {
    Self(trigger)
  }
}

/// Calendar step unit for [`CalendarIntervalTrigger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalendarIntervalUnit {
  Day,
  Week,
  Month,
  Year,
}

/// Zero-dependency calendar-unit repeating [`Trigger`] supporting day, week, month, and year intervals.
///
/// Month and year intervals step from the original `anchor_ms` date and clamp the day of month
/// when a target month has fewer days (e.g. Jan 31 -> Feb 28 -> Mar 31, or Feb 29 -> Feb 28 -> Feb 29 on leap years).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarIntervalTrigger {
  anchor_ms: i64,
  step: u32,
  unit: CalendarIntervalUnit,
}

impl CalendarIntervalTrigger {
  /// Creates a calendar interval trigger anchored at `anchor_ms` (UTC epoch milliseconds).
  ///
  /// A `step` of `0` is clamped to `1`.
  pub const fn new(anchor_ms: i64, step: u32, unit: CalendarIntervalUnit) -> Self {
    Self { anchor_ms, step: if step == 0 { 1 } else { step }, unit }
  }

  /// Creates a trigger firing every `step` days starting at `anchor_ms`.
  pub const fn days(anchor_ms: i64, step: u32) -> Self {
    Self::new(anchor_ms, step, CalendarIntervalUnit::Day)
  }

  /// Creates a trigger firing every `step` weeks starting at `anchor_ms` (e.g. `step = 2` for bi-weekly).
  pub const fn weeks(anchor_ms: i64, step: u32) -> Self {
    Self::new(anchor_ms, step, CalendarIntervalUnit::Week)
  }

  /// Creates a trigger firing every `step` calendar months starting at `anchor_ms`.
  pub const fn months(anchor_ms: i64, step: u32) -> Self {
    Self::new(anchor_ms, step, CalendarIntervalUnit::Month)
  }

  /// Creates a trigger firing every `step` calendar years starting at `anchor_ms`.
  pub const fn years(anchor_ms: i64, step: u32) -> Self {
    Self::new(anchor_ms, step, CalendarIntervalUnit::Year)
  }

  /// Returns the UTC epoch millisecond anchor timestamp.
  pub const fn anchor_ms(&self) -> i64 {
    self.anchor_ms
  }

  /// Returns the positive interval step count.
  pub const fn step(&self) -> u32 {
    self.step
  }

  /// Returns the calendar interval unit.
  pub const fn unit(&self) -> CalendarIntervalUnit {
    self.unit
  }

  /// Converts this trigger into a [`CustomTrigger`].
  pub fn into_custom(self) -> CustomTrigger {
    CustomTrigger::new(self)
  }

  fn occurrence(&self, k: i64) -> Option<i64> {
    ret_if!(k < 0, None);
    let step = i64::from(self.step);
    match self.unit {
      CalendarIntervalUnit::Day => i64::try_from(i128::from(self.anchor_ms) + i128::from(k) * i128::from(step) * i128::from(MS_PER_DAY)).ok(),
      CalendarIntervalUnit::Week => i64::try_from(i128::from(self.anchor_ms) + i128::from(k) * i128::from(step) * 7 * i128::from(MS_PER_DAY)).ok(),
      CalendarIntervalUnit::Month => {
        let anchor_day = self.anchor_ms.div_euclid(MS_PER_DAY);
        let tod_ms = self.anchor_ms.rem_euclid(MS_PER_DAY);
        let (ay, am, ad) = civil_from_days(anchor_day);
        let total_months = (i64::from(am) - 1).checked_add(k.checked_mul(step)?)?;
        let ty = ay.checked_add(total_months.div_euclid(12))?;
        let tm = (total_months.rem_euclid(12) + 1) as u8;
        let td = ad.min(days_in_month_leap(is_leap_year(ty), tm));
        days_from_civil(ty, u32::from(tm), u32::from(td)).checked_mul(MS_PER_DAY)?.checked_add(tod_ms)
      }
      CalendarIntervalUnit::Year => {
        let anchor_day = self.anchor_ms.div_euclid(MS_PER_DAY);
        let tod_ms = self.anchor_ms.rem_euclid(MS_PER_DAY);
        let (ay, am, ad) = civil_from_days(anchor_day);
        let ty = ay.checked_add(k.checked_mul(step)?)?;
        let td = ad.min(days_in_month_leap(is_leap_year(ty), am));
        days_from_civil(ty, u32::from(am), u32::from(td)).checked_mul(MS_PER_DAY)?.checked_add(tod_ms)
      }
    }
  }
}

impl From<CalendarIntervalTrigger> for CustomTrigger {
  fn from(trigger: CalendarIntervalTrigger) -> Self {
    trigger.into_custom()
  }
}

impl Trigger for CalendarIntervalTrigger {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    let target = match ctx.last_scheduled_ms {
      Some(last) => last.checked_add(1)?,
      None => ctx.now_ms,
    };
    ret_if!(target <= self.anchor_ms, Some(self.anchor_ms));
    let step = i64::from(self.step);
    match self.unit {
      CalendarIntervalUnit::Day | CalendarIntervalUnit::Week => {
        let mult = if matches!(self.unit, CalendarIntervalUnit::Week) { 7 } else { 1 };
        let period_ms = i128::from(step) * mult * i128::from(MS_PER_DAY);
        let diff = i128::from(target) - i128::from(self.anchor_ms);
        let k = (diff - 1) / period_ms + 1;
        self.occurrence(i64::try_from(k).ok()?)
      }
      CalendarIntervalUnit::Month => {
        let (ay, am, _) = civil_from_days(self.anchor_ms.div_euclid(MS_PER_DAY));
        let (ty, tm, _) = civil_from_days(target.div_euclid(MS_PER_DAY));
        let months_diff = ty.checked_sub(ay)?.checked_mul(12)?.checked_add(i64::from(tm) - i64::from(am))?.max(0);
        let mut k = months_diff / step;
        while k > 0 && self.occurrence(k - 1).is_some_and(|ts| ts >= target) {
          k -= 1;
        }
        while self.occurrence(k)? < target {
          k = k.checked_add(1)?;
        }
        self.occurrence(k)
      }
      CalendarIntervalUnit::Year => {
        let (ay, _, _) = civil_from_days(self.anchor_ms.div_euclid(MS_PER_DAY));
        let (ty, _, _) = civil_from_days(target.div_euclid(MS_PER_DAY));
        let mut k = ty.checked_sub(ay)?.max(0) / step;
        while k > 0 && self.occurrence(k - 1).is_some_and(|ts| ts >= target) {
          k -= 1;
        }
        while self.occurrence(k)? < target {
          k = k.checked_add(1)?;
        }
        self.occurrence(k)
      }
    }
  }
}
