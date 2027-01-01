//! Unified pluggable [`Trigger`] trait, [`CustomTrigger`], [`CalendarIntervalTrigger`], and [`DailyTimeIntervalTrigger`] (WASM-compatible).

macro_rules! impl_apply_timezone_options {
  () => {
    #[cfg(feature = "cron-tz")]
    fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Option<CustomTrigger>, CronError> {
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

mod daily;

#[cfg(feature = "cron-tz")]
use crate::cron::CronError;
use crate::cron::{SECS_PER_DAY, days_in_month_leap, is_leap_year};
#[cfg(feature = "cron-tz")]
use crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, LocalResolution, OffsetSegment};
use crate::{civil_from_days, days_from_civil};
pub use daily::{DailyIntervalUnit, DailyTimeIntervalTrigger, TimeOfDay};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

pub(super) const MS_PER_DAY: i64 = SECS_PER_DAY * 1_000;
#[cfg(feature = "cron-tz")]
pub(super) const MAX_DST_SKIP_ITERATIONS: usize = 400;

#[inline]
fn next_target_ms(ctx: &TriggerContext) -> Option<i64> {
  match ctx.last_scheduled_ms {
    Some(last) => last.checked_add(1),
    None => Some(ctx.now_ms),
  }
}

#[cfg(feature = "cron-tz")]
#[inline]
fn first_at_or_after(res: LocalResolution, target: i64) -> Option<i64> {
  match res {
    LocalResolution::Skipped => None,
    LocalResolution::Single(ts) => (ts >= target).then_some(ts),
    LocalResolution::Double(t1, t2) => {
      if t1 >= target {
        Some(t1)
      } else if t2 >= target {
        Some(t2)
      } else {
        None
      }
    }
  }
}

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

  /// Applies optional timezone and DST policy overrides, returning a new [`CustomTrigger`] if this
  /// trigger supports timezone binding or `Ok(None)` if it leaves the trigger unchanged.
  #[cfg(feature = "cron-tz")]
  fn apply_timezone_options(&self, _timezone: Option<&CronTimeZone>, _dst_policy: Option<DstPolicy>) -> Result<Option<CustomTrigger>, CronError> {
    Ok(None)
  }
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

  /// Applies optional timezone and DST policy overrides to the underlying [`Trigger`], returning an
  /// updated [`CustomTrigger`] or a clone of `self` if unchanged.
  #[cfg(feature = "cron-tz")]
  pub fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Self, CronError> {
    if let Some(tz) = timezone {
      let _ = tz.clone().validate()?;
    }
    Ok(self.0.apply_timezone_options(timezone, dst_policy)?.unwrap_or_else(|| self.clone()))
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

#[cfg(feature = "cron-tz")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZonedAnchorCache {
  local_anchor_ms: i128,
  anchor_tod_ms: i128,
  anchor_civil: (i64, u8, u8),
  anchor_segment: Option<OffsetSegment>,
}

/// Zero-dependency calendar-unit repeating [`Trigger`] supporting day, week, month, and year intervals.
///
/// Month and year intervals step from the original `anchor_ms` date and clamp the day of month
/// when a target month has fewer days (e.g. Jan 31 -> Feb 28 -> Mar 31, or Feb 29 -> Feb 28 -> Feb 29 on leap years).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "cron-tz"), derive(Copy))]
pub struct CalendarIntervalTrigger {
  anchor_ms: i64,
  step: u32,
  unit: CalendarIntervalUnit,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  #[cfg(feature = "cron-tz")]
  preserve_hour_of_day_across_dst: bool,
  #[cfg(feature = "cron-tz")]
  zoned_anchor: Option<ZonedAnchorCache>,
}

impl CalendarIntervalTrigger {
  /// Creates a calendar interval trigger anchored at `anchor_ms` (UTC epoch milliseconds).
  ///
  /// A `step` of `0` is clamped to `1`.
  pub const fn new(anchor_ms: i64, step: u32, unit: CalendarIntervalUnit) -> Self {
    Self {
      anchor_ms,
      step: if step == 0 { 1 } else { step },
      unit,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First),
      #[cfg(feature = "cron-tz")]
      preserve_hour_of_day_across_dst: true,
      #[cfg(feature = "cron-tz")]
      zoned_anchor: None,
    }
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

  /// Parses `tz` and binds this trigger to the resulting [`CronTimeZone`].
  #[cfg(feature = "cron-tz")]
  pub fn in_timezone(self, tz: &str) -> Result<Self, CronError> {
    self.with_timezone(CronTimeZone::parse(tz)?)
  }

  /// Validates and binds this trigger to `timezone`.
  #[cfg(feature = "cron-tz")]
  pub fn with_timezone(mut self, timezone: CronTimeZone) -> Result<Self, CronError> {
    self.timezone = timezone.validate()?;
    self.zoned_anchor = self.compute_zoned_anchor();
    Ok(self)
  }

  /// Sets the [`DstPolicy`] used to resolve DST spring-forward gaps and fall-back folds.
  #[cfg(feature = "cron-tz")]
  pub const fn with_dst_policy(mut self, dst_policy: DstPolicy) -> Self {
    self.dst_policy = dst_policy;
    self
  }

  /// Configures whether local wall-clock hour-of-day is preserved across DST transitions (defaults to `true`).
  ///
  /// When set to `false`, occurrences use exact UTC epoch arithmetic.
  #[cfg(feature = "cron-tz")]
  pub const fn preserve_hour_of_day_across_dst(mut self, preserve: bool) -> Self {
    self.preserve_hour_of_day_across_dst = preserve;
    self
  }

  /// Returns the configured [`CronTimeZone`].
  #[cfg(feature = "cron-tz")]
  pub const fn timezone(&self) -> &CronTimeZone {
    &self.timezone
  }

  /// Returns the configured [`DstPolicy`].
  #[cfg(feature = "cron-tz")]
  pub const fn dst_policy(&self) -> DstPolicy {
    self.dst_policy
  }

  /// Returns `true` if local wall-clock hour-of-day is preserved across DST transitions.
  #[cfg(feature = "cron-tz")]
  pub const fn is_preserve_hour_of_day_across_dst(&self) -> bool {
    self.preserve_hour_of_day_across_dst
  }

  /// Converts this trigger into a [`CustomTrigger`].
  pub fn into_custom(self) -> CustomTrigger {
    CustomTrigger::new(self)
  }

  #[cfg(feature = "cron-tz")]
  fn compute_zoned_anchor(&self) -> Option<ZonedAnchorCache> {
    ret_if!(matches!(self.timezone, CronTimeZone::Utc), None);
    let mut anchor_segment = None;
    let anchor_utc_secs = self.anchor_ms.div_euclid(1_000);
    let anchor_off = self.timezone.segment_at_utc_cached(anchor_utc_secs, &mut anchor_segment).map_or_else(|| self.timezone.offset_at_utc(anchor_utc_secs), |seg| seg.offset_secs);
    let local_anchor_ms = i128::from(self.anchor_ms) + i128::from(anchor_off) * 1_000;
    let anchor_day = i64::try_from(local_anchor_ms.div_euclid(i128::from(MS_PER_DAY))).ok()?;
    let anchor_tod_ms = local_anchor_ms.rem_euclid(i128::from(MS_PER_DAY));
    let anchor_civil = if matches!(self.unit, CalendarIntervalUnit::Month | CalendarIntervalUnit::Year) { civil_from_days(anchor_day) } else { (0, 1, 1) };
    Some(ZonedAnchorCache { local_anchor_ms, anchor_tod_ms, anchor_civil, anchor_segment })
  }

  fn step_ms(&self, k: i64, anchor_ms: i128, tod_ms: i128, civil: impl FnOnce() -> (i64, u8, u8)) -> Option<i128> {
    ret_if!(k < 0, None);
    let step = i64::from(self.step);
    match self.unit {
      CalendarIntervalUnit::Day | CalendarIntervalUnit::Week => {
        let mult = if matches!(self.unit, CalendarIntervalUnit::Week) { 7 } else { 1 };
        Some(anchor_ms + i128::from(k) * i128::from(step) * mult * i128::from(MS_PER_DAY))
      }
      CalendarIntervalUnit::Month | CalendarIntervalUnit::Year => {
        let (ay, am, ad) = civil();
        let (ty, tm) = if matches!(self.unit, CalendarIntervalUnit::Month) {
          let total_months = (i64::from(am) - 1).checked_add(k.checked_mul(step)?)?;
          (ay.checked_add(total_months.div_euclid(12))?, (total_months.rem_euclid(12) + 1) as u8)
        } else {
          (ay.checked_add(k.checked_mul(step)?)?, am)
        };
        let td = ad.min(days_in_month_leap(is_leap_year(ty), tm));
        Some(i128::from(days_from_civil(ty, u32::from(tm), u32::from(td))) * i128::from(MS_PER_DAY) + tod_ms)
      }
    }
  }

  fn estimate_k(&self, anchor_ms: i128, anchor_civil: impl FnOnce() -> (i64, u8, u8), target_ms: i128) -> Option<i64> {
    let step = i64::from(self.step);
    match self.unit {
      CalendarIntervalUnit::Day | CalendarIntervalUnit::Week => {
        let mult = if matches!(self.unit, CalendarIntervalUnit::Week) { 7i128 } else { 1i128 };
        let period_ms = i128::from(step) * mult * i128::from(MS_PER_DAY);
        let diff = target_ms - anchor_ms;
        if diff <= 0 { Some(0) } else { i64::try_from((diff - 1) / period_ms + 1).ok() }
      }
      CalendarIntervalUnit::Month | CalendarIntervalUnit::Year => {
        let target_day = i64::try_from(target_ms.div_euclid(i128::from(MS_PER_DAY))).ok()?;
        let (ty, tm, _) = civil_from_days(target_day);
        let (ay, am, _) = anchor_civil();
        let diff = if matches!(self.unit, CalendarIntervalUnit::Month) { ty.checked_sub(ay)?.checked_mul(12)?.checked_add(i64::from(tm) - i64::from(am))?.max(0) } else { ty.checked_sub(ay)?.max(0) };
        Some(diff / step)
      }
    }
  }

  #[cfg(feature = "cron-tz")]
  fn next_fire_ms_zoned(&self, target: i64) -> Option<i64> {
    let anchor = self.zoned_anchor?;
    let mut seg_cache = anchor.anchor_segment;
    let target_utc_secs = target.div_euclid(1_000);
    let target_off = self.timezone.segment_at_utc_cached(target_utc_secs, &mut seg_cache).map_or_else(|| self.timezone.offset_at_utc(target_utc_secs), |seg| seg.offset_secs);
    let target_local_ms = i128::from(target) + i128::from(target_off) * 1_000;
    let mut k = self.estimate_k(anchor.local_anchor_ms, || anchor.anchor_civil, target_local_ms)?;

    let mut resolve_k = |idx: i64| -> Option<LocalResolution> {
      let local_ms = self.step_ms(idx, anchor.local_anchor_ms, anchor.anchor_tod_ms, || anchor.anchor_civil)?;
      self.timezone.resolve_local_ms_cached(local_ms, self.dst_policy, &mut seg_cache)
    };

    while k > 0 && resolve_k(k - 1).and_then(|res| first_at_or_after(res, target)).is_some() {
      k -= 1;
    }
    for _ in 0..=MAX_DST_SKIP_ITERATIONS {
      let res = resolve_k(k)?;
      if let Some(ts) = first_at_or_after(res, target) {
        return Some(ts);
      }
      k = k.checked_add(1)?;
    }
    None
  }

  fn occurrence(&self, k: i64) -> Option<i64> {
    let tod_ms = i128::from(self.anchor_ms.rem_euclid(MS_PER_DAY));
    let ms = self.step_ms(k, i128::from(self.anchor_ms), tod_ms, || civil_from_days(self.anchor_ms.div_euclid(MS_PER_DAY)))?;
    i64::try_from(ms).ok()
  }
}

impl From<CalendarIntervalTrigger> for CustomTrigger {
  fn from(trigger: CalendarIntervalTrigger) -> Self {
    trigger.into_custom()
  }
}

impl Trigger for CalendarIntervalTrigger {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    let target = next_target_ms(ctx)?;
    #[cfg(feature = "cron-tz")]
    if self.preserve_hour_of_day_across_dst && !matches!(self.timezone, CronTimeZone::Utc) {
      return self.next_fire_ms_zoned(target.max(self.anchor_ms));
    }
    ret_if!(target <= self.anchor_ms, Some(self.anchor_ms));
    let mut k = self.estimate_k(i128::from(self.anchor_ms), || civil_from_days(self.anchor_ms.div_euclid(MS_PER_DAY)), i128::from(target))?;
    if matches!(self.unit, CalendarIntervalUnit::Month | CalendarIntervalUnit::Year) {
      while k > 0 && self.occurrence(k - 1).is_some_and(|ts| ts >= target) {
        k -= 1;
      }
      while self.occurrence(k)? < target {
        k = k.checked_add(1)?;
      }
    }
    self.occurrence(k)
  }

  impl_apply_timezone_options!();
}
