#[cfg(feature = "cron-tz")]
use super::MAX_DST_SKIP_ITERATIONS;
use super::{CustomTrigger, MS_PER_DAY, Trigger, TriggerContext};
#[cfg(not(feature = "cron-tz"))]
use crate::cron::check_utc_offset;
use crate::cron::{CronError, cron_err, dow_from_days, next_dow_delta};
#[cfg(feature = "cron-tz")]
use crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, LocalResolution};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Validated wall-clock time of day (`00:00:00` through `23:59:59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct TimeOfDay {
  hour: u8,
  minute: u8,
  second: u8,
}

#[derive(Deserialize)]
struct WireTimeOfDay {
  hour: u8,
  minute: u8,
  second: u8,
}

impl<'de> Deserialize<'de> for TimeOfDay {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = WireTimeOfDay::deserialize(d)?;
    Self::new(w.hour, w.minute, w.second).map_err(serde::de::Error::custom)
  }
}

impl TimeOfDay {
  /// Earliest valid time of day (`00:00:00`).
  pub const MIN: Self = Self { hour: 0, minute: 0, second: 0 };
  /// Latest valid time of day (`23:59:59`).
  pub const MAX: Self = Self { hour: 23, minute: 59, second: 59 };

  /// Creates a validated [`TimeOfDay`] (`hour` in `0..24`, `minute` in `0..60`, `second` in `0..60`).
  pub fn new(hour: u8, minute: u8, second: u8) -> Result<Self, CronError> {
    ensure!(hour < 24, cron_err(format!("hour {hour} out of range (0..24)")));
    ensure!(minute < 60, cron_err(format!("minute {minute} out of range (0..60)")));
    ensure!(second < 60, cron_err(format!("second {second} out of range (0..60)")));
    Ok(Self { hour, minute, second })
  }

  /// Returns the hour component (`0..24`).
  pub const fn hour(self) -> u8 {
    self.hour
  }

  /// Returns the minute component (`0..60`).
  pub const fn minute(self) -> u8 {
    self.minute
  }

  /// Returns the second component (`0..60`).
  pub const fn second(self) -> u8 {
    self.second
  }

  /// Returns the number of seconds elapsed since midnight (`0..86_400`).
  pub const fn seconds_since_midnight(self) -> u32 {
    self.hour as u32 * 3_600 + self.minute as u32 * 60 + self.second as u32
  }

  /// Returns the number of milliseconds elapsed since midnight (`0..86_400_000`).
  pub const fn ms_since_midnight(self) -> i64 {
    self.seconds_since_midnight() as i64 * 1_000
  }
}

impl fmt::Display for TimeOfDay {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
  }
}

/// Repeating step unit for [`DailyTimeIntervalTrigger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DailyIntervalUnit {
  Second,
  Minute,
  Hour,
}

impl DailyIntervalUnit {
  /// Returns the length of one unit in seconds.
  pub const fn as_secs(self) -> u32 {
    match self {
      Self::Second => 1,
      Self::Minute => 60,
      Self::Hour => 3_600,
    }
  }

  /// Returns the length of one unit in milliseconds.
  pub const fn as_ms(self) -> i64 {
    self.as_secs() as i64 * 1_000
  }
}

/// Sub-day repeating [`Trigger`] bounded by daily local start/end [`TimeOfDay`] and a 7-bit weekday mask.
///
/// Each active weekday fires at `start_time_of_day + k * step * unit` for every integer `k >= 0`
/// whose wall-clock time does not exceed `end_time_of_day`. Midnight-wrapping windows (`start > end`)
/// are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(not(feature = "cron-tz"), derive(Copy))]
pub struct DailyTimeIntervalTrigger {
  start_time_of_day: TimeOfDay,
  end_time_of_day: TimeOfDay,
  step: u32,
  unit: DailyIntervalUnit,
  days_of_week: u8,
  repeat_count: Option<u64>,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
}

#[derive(Deserialize)]
struct WireDailyTimeIntervalTrigger {
  start_time_of_day: TimeOfDay,
  end_time_of_day: TimeOfDay,
  step: u32,
  unit: DailyIntervalUnit,
  days_of_week: u8,
  repeat_count: Option<u64>,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
}

impl<'de> Deserialize<'de> for DailyTimeIntervalTrigger {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = WireDailyTimeIntervalTrigger::deserialize(d)?;
    let mut trigger = Self::new(w.start_time_of_day, w.end_time_of_day, w.step, w.unit).and_then(|t| t.with_days_of_week(w.days_of_week)).map_err(serde::de::Error::custom)?;
    if let Some(limit) = w.repeat_count {
      trigger = trigger.with_repeat_count(limit);
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      trigger = trigger.with_utc_offset_secs(w.utc_offset_secs).map_err(serde::de::Error::custom)?;
    }
    #[cfg(feature = "cron-tz")]
    {
      trigger = trigger.with_timezone(w.timezone).map_err(serde::de::Error::custom)?.with_dst_policy(w.dst_policy);
    }
    Ok(trigger)
  }
}

impl DailyTimeIntervalTrigger {
  /// Weekday mask enabling all seven days (Sunday through Saturday).
  pub const ALL_DAYS: u8 = 0x7F;
  /// Weekday mask enabling Monday through Friday (bits `1..=5`).
  pub const WEEKDAYS: u8 = 0b011_1110;
  /// Weekday mask enabling Sunday (`0`) and Saturday (`6`).
  pub const WEEKENDS: u8 = 0b100_0001;

  /// Creates a validated daily interval trigger firing every `step` `unit`s between
  /// `start_time_of_day` and `end_time_of_day` inclusive on all days of the week in UTC.
  pub fn new(start_time_of_day: TimeOfDay, end_time_of_day: TimeOfDay, step: u32, unit: DailyIntervalUnit) -> Result<Self, CronError> {
    ensure!(step > 0, cron_err("daily interval step must be >= 1".into()));
    ensure!(start_time_of_day <= end_time_of_day, cron_err(format!("start_time_of_day ({start_time_of_day}) must be <= end_time_of_day ({end_time_of_day})")));
    Ok(Self {
      start_time_of_day,
      end_time_of_day,
      step,
      unit,
      days_of_week: Self::ALL_DAYS,
      repeat_count: None,
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: 0,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::default(),
    })
  }

  /// Creates a trigger firing every `step` seconds within `[start_time_of_day, end_time_of_day]`.
  pub fn every_seconds(start_time_of_day: TimeOfDay, end_time_of_day: TimeOfDay, step: u32) -> Result<Self, CronError> {
    Self::new(start_time_of_day, end_time_of_day, step, DailyIntervalUnit::Second)
  }

  /// Creates a trigger firing every `step` minutes within `[start_time_of_day, end_time_of_day]`.
  pub fn every_minutes(start_time_of_day: TimeOfDay, end_time_of_day: TimeOfDay, step: u32) -> Result<Self, CronError> {
    Self::new(start_time_of_day, end_time_of_day, step, DailyIntervalUnit::Minute)
  }

  /// Creates a trigger firing every `step` hours within `[start_time_of_day, end_time_of_day]`.
  pub fn every_hours(start_time_of_day: TimeOfDay, end_time_of_day: TimeOfDay, step: u32) -> Result<Self, CronError> {
    Self::new(start_time_of_day, end_time_of_day, step, DailyIntervalUnit::Hour)
  }

  /// Restricts firing to weekdays in the non-empty 7-bit `mask` (bit `0` = Sunday .. bit `6` = Saturday).
  pub fn with_days_of_week(mut self, mask: u8) -> Result<Self, CronError> {
    ensure!(mask != 0 && (mask & !Self::ALL_DAYS) == 0, cron_err(format!("invalid days_of_week bitmask {mask:#x}: must be non-empty within bits 0..=6")));
    self.days_of_week = mask;
    Ok(self)
  }

  /// Restricts firing to Monday through Friday.
  pub const fn weekdays_only(mut self) -> Self {
    self.days_of_week = Self::WEEKDAYS;
    self
  }

  /// Restricts firing to Saturday and Sunday.
  pub const fn weekends_only(mut self) -> Self {
    self.days_of_week = Self::WEEKENDS;
    self
  }

  /// Limits the trigger to `repeat_count` repeats after the initial firing (`repeat_count + 1` total runs).
  pub const fn with_repeat_count(mut self, repeat_count: u64) -> Self {
    self.repeat_count = Some(repeat_count);
    self
  }

  /// Configures a fixed UTC offset in seconds (`MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS`).
  pub fn with_utc_offset_secs(mut self, utc_offset_secs: i32) -> Result<Self, CronError> {
    #[cfg(not(feature = "cron-tz"))]
    {
      self.utc_offset_secs = check_utc_offset(utc_offset_secs)?;
      Ok(self)
    }
    #[cfg(feature = "cron-tz")]
    {
      self.timezone = CronTimeZone::fixed_offset(utc_offset_secs)?;
      Ok(self)
    }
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
    Ok(self)
  }

  /// Sets the [`DstPolicy`] used to resolve DST spring-forward gaps and fall-back folds.
  #[cfg(feature = "cron-tz")]
  pub const fn with_dst_policy(mut self, dst_policy: DstPolicy) -> Self {
    self.dst_policy = dst_policy;
    self
  }

  /// Returns the daily window start time.
  pub const fn start_time_of_day(&self) -> TimeOfDay {
    self.start_time_of_day
  }

  /// Returns the daily window end time.
  pub const fn end_time_of_day(&self) -> TimeOfDay {
    self.end_time_of_day
  }

  /// Returns the positive interval step count.
  pub const fn step(&self) -> u32 {
    self.step
  }

  /// Returns the interval unit.
  pub const fn unit(&self) -> DailyIntervalUnit {
    self.unit
  }

  /// Returns the 7-bit active weekday mask (bit `0` = Sunday .. bit `6` = Saturday).
  pub const fn days_of_week(&self) -> u8 {
    self.days_of_week
  }

  /// Returns the optional repeat limit (number of repeats after the initial firing).
  pub const fn repeat_count(&self) -> Option<u64> {
    self.repeat_count
  }

  /// Returns the configured fixed UTC offset in seconds.
  #[cfg(not(feature = "cron-tz"))]
  pub const fn utc_offset_secs(&self) -> i32 {
    self.utc_offset_secs
  }

  /// Returns the standard UTC offset in seconds for the configured timezone.
  #[cfg(feature = "cron-tz")]
  pub fn utc_offset_secs(&self) -> i32 {
    self.timezone.std_offset_secs()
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

  /// Converts this trigger into a [`CustomTrigger`].
  pub fn into_custom(self) -> CustomTrigger {
    CustomTrigger::new(self)
  }

  #[inline]
  const fn step_ms(&self) -> i128 {
    self.step as i128 * self.unit.as_ms() as i128
  }

  #[inline]
  const fn max_slot(&self) -> i128 {
    (self.end_time_of_day.ms_since_midnight() - self.start_time_of_day.ms_since_midnight()) as i128 / self.step_ms()
  }

  #[inline]
  const fn local_ms_for(&self, day: i64, slot: i128) -> i128 {
    day as i128 * MS_PER_DAY as i128 + self.start_time_of_day.ms_since_midnight() as i128 + slot * self.step_ms()
  }

  #[inline]
  fn next_local_slot_at_or_after(&self, local_ms: i128) -> Option<(i64, i128)> {
    let day = i64::try_from(local_ms.div_euclid(i128::from(MS_PER_DAY))).ok()?;
    let tod_ms = local_ms.rem_euclid(i128::from(MS_PER_DAY)) as i64;
    let dow = dow_from_days(day);
    let start_ms = self.start_time_of_day.ms_since_midnight();
    let end_ms = self.end_time_of_day.ms_since_midnight();
    if (self.days_of_week & (1u8 << dow)) != 0 {
      if tod_ms <= start_ms {
        return Some((day, 0));
      }
      if tod_ms <= end_ms {
        let step_ms = self.step_ms();
        let slot = (i128::from(tod_ms - start_ms) - 1) / step_ms + 1;
        if slot <= self.max_slot() {
          return Some((day, slot));
        }
      }
    }
    let next_day = day.checked_add(next_dow_delta(self.days_of_week, dow))?;
    Some((next_day, 0))
  }

  #[cfg(feature = "cron-tz")]
  #[inline]
  fn advance_slot(&self, day: i64, slot: i128) -> Option<(i64, i128)> {
    if slot < self.max_slot() {
      Some((day, slot + 1))
    } else {
      let next_day = day.checked_add(next_dow_delta(self.days_of_week, dow_from_days(day)))?;
      Some((next_day, 0))
    }
  }

  #[inline]
  fn next_fire_ms_fixed(&self, target: i64, utc_offset_secs: i32) -> Option<i64> {
    let off_ms = i128::from(utc_offset_secs) * 1_000;
    let (day, slot) = self.next_local_slot_at_or_after(i128::from(target) + off_ms)?;
    i64::try_from(self.local_ms_for(day, slot) - off_ms).ok()
  }

  #[cfg(feature = "cron-tz")]
  fn next_fire_ms_zoned(&self, target: i64) -> Option<i64> {
    let mut seg_cache = None;
    let target_utc_secs = target.div_euclid(1_000);
    let init_seg = self.timezone.segment_at_utc_cached(target_utc_secs, &mut seg_cache)?;
    let target_local_ms = i128::from(target) + i128::from(init_seg.offset_secs) * 1_000;

    let first_at_or_after = |res: LocalResolution| -> Option<i64> {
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
    };

    let mut best: Option<i64> = None;

    // 1. Primary search from target_local_ms, jumping O(1) over DST gaps and first-pass folds.
    let mut cursor_local = target_local_ms;
    for _ in 0..=MAX_DST_SKIP_ITERATIONS {
      let (day, slot) = self.next_local_slot_at_or_after(cursor_local)?;
      let local_ms = self.local_ms_for(day, slot);
      let res = self.timezone.resolve_local_ms_cached(local_ms, self.dst_policy, &mut seg_cache)?;
      if let Some(ts) = first_at_or_after(res) {
        best = Some(ts);
        break;
      }
      let jump = seg_cache.and_then(|seg| {
        let (off, prev, next) = (i128::from(seg.offset_secs) * 1_000, i128::from(seg.prev_offset_secs) * 1_000, i128::from(seg.next_offset_secs) * 1_000);
        let start_gap_end = i128::from(seg.start_utc) * 1_000 + off;
        let end_gap_start = i128::from(seg.end_utc) * 1_000 + off;
        let end_gap_end = i128::from(seg.end_utc) * 1_000 + next;
        let start_fold_end = i128::from(seg.start_utc) * 1_000 + prev;
        if off > prev && local_ms < start_gap_end {
          Some(start_gap_end)
        } else if next > off && local_ms >= end_gap_start && local_ms < end_gap_end {
          Some(end_gap_end)
        } else if off < prev && local_ms < start_fold_end {
          Some(start_fold_end)
        } else {
          None
        }
      });
      cursor_local = match jump {
        Some(j) if j > local_ms => j,
        _ => {
          let (nd, ns) = self.advance_slot(day, slot)?;
          self.local_ms_for(nd, ns)
        }
      };
    }

    // 2. Fall-back fold approaching: check earliest slot in the fold whose second pass is >= target.
    if init_seg.next_offset_secs < init_seg.offset_secs && self.dst_policy.fold != DstFoldPolicy::First && best.is_none_or(|b| i128::from(b) > i128::from(init_seg.end_utc) * 1_000) {
      let fold_start_local = i128::from(init_seg.end_utc) * 1_000 + i128::from(init_seg.next_offset_secs) * 1_000;
      let fold_end_local = i128::from(init_seg.end_utc) * 1_000 + i128::from(init_seg.offset_secs) * 1_000;
      let search_start = (i128::from(target) + i128::from(init_seg.next_offset_secs) * 1_000).max(fold_start_local);
      if search_start < fold_end_local
        && let Some((d, s)) = self.next_local_slot_at_or_after(search_start)
      {
        let lms = self.local_ms_for(d, s);
        if lms < fold_end_local
          && let Some(ts) = self.timezone.resolve_local_ms_cached(lms, self.dst_policy, &mut seg_cache).and_then(first_at_or_after)
        {
          best = Some(best.map_or(ts, |b| b.min(ts)));
        }
      }
    }

    // 3. Exact spring-forward transition instant with ShiftForward: check if any slot fell in the gap.
    if init_seg.offset_secs > init_seg.prev_offset_secs && self.dst_policy.gap == DstGapPolicy::ShiftForward && i128::from(target) == i128::from(init_seg.start_utc) * 1_000 {
      let gap_start_local = i128::from(init_seg.start_utc) * 1_000 + i128::from(init_seg.prev_offset_secs) * 1_000;
      let gap_end_local = i128::from(init_seg.start_utc) * 1_000 + i128::from(init_seg.offset_secs) * 1_000;
      if let Some((d, s)) = self.next_local_slot_at_or_after(gap_start_local) {
        let lms = self.local_ms_for(d, s);
        if lms < gap_end_local
          && let Some(ts) = self.timezone.resolve_local_ms_cached(lms, self.dst_policy, &mut seg_cache).and_then(first_at_or_after)
        {
          best = Some(best.map_or(ts, |b| b.min(ts)));
        }
      }
    }

    best
  }
}

impl From<DailyTimeIntervalTrigger> for CustomTrigger {
  fn from(trigger: DailyTimeIntervalTrigger) -> Self {
    trigger.into_custom()
  }
}

impl Trigger for DailyTimeIntervalTrigger {
  fn next_fire_ms(&self, ctx: &TriggerContext) -> Option<i64> {
    ret_if!(self.repeat_count.is_some_and(|limit| ctx.runs > limit), None);
    let target = match ctx.last_scheduled_ms {
      Some(last) => last.checked_add(1)?,
      None => ctx.now_ms,
    };
    #[cfg(feature = "cron-tz")]
    {
      match &self.timezone {
        CronTimeZone::Utc => self.next_fire_ms_fixed(target, 0),
        CronTimeZone::FixedOffset(off) => self.next_fire_ms_fixed(target, *off),
        CronTimeZone::Dst(_) | CronTimeZone::Iana(_) => self.next_fire_ms_zoned(target),
      }
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      self.next_fire_ms_fixed(target, self.utc_offset_secs)
    }
  }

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
}
