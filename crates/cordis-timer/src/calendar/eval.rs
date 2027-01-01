use crate::cron::{CronSchedule, div_euclid_pos, dow_from_days, next_dow_delta};
use crate::trigger::{CustomTrigger, TriggerContext};
#[cfg(feature = "cron-tz")]
use crate::tz::OffsetSegment;

#[cfg(feature = "cron-tz")]
use super::MAX_CALENDAR_CRON_RULES;
use super::{ExclusionCalendar, MAX_CALENDAR_SKIP_ITERATIONS, MS_PER_DAY, SECS_PER_DAY_U32};

#[cfg(feature = "cron-tz")]
type SegCache = Option<OffsetSegment>;
#[cfg(not(feature = "cron-tz"))]
struct SegCache;

#[inline]
const fn new_seg_cache() -> SegCache {
  #[cfg(feature = "cron-tz")]
  {
    None
  }
  #[cfg(not(feature = "cron-tz"))]
  {
    SegCache
  }
}

#[inline]
const fn local_sod_sec(local_ms: i64, local_day: i64) -> u32 {
  (local_ms.wrapping_sub(local_day.wrapping_mul(MS_PER_DAY)) / 1_000) as u32
}

impl ExclusionCalendar {
  #[inline]
  fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    #[cfg(not(feature = "cron-tz"))]
    {
      let _ = utc_secs;
      self.utc_offset_secs
    }
    #[cfg(feature = "cron-tz")]
    {
      self.timezone.offset_at_utc(utc_secs)
    }
  }

  #[inline]
  fn local_to_utc_ms(&self, target_local_ms: i64, hint_off_secs: i32, min_utc_ms: i64, seg_cache: &mut SegCache) -> Option<i64> {
    let approx = target_local_ms.checked_sub(i64::from(hint_off_secs) * 1_000)?;
    #[cfg(not(feature = "cron-tz"))]
    {
      let _ = (min_utc_ms, seg_cache);
      Some(approx)
    }
    #[cfg(feature = "cron-tz")]
    {
      let Some(seg) = self.timezone.segment_at_utc_cached(div_euclid_pos(approx, 1_000), seg_cache) else {
        return Some(approx);
      };
      let (s0_ms, s1_ms) = (seg.start_utc.saturating_mul(1_000), seg.end_utc.saturating_mul(1_000));
      let (off, prev_off, next_off) = (seg.offset_secs, seg.prev_offset_secs, seg.next_offset_secs);
      let mut utc = target_local_ms.checked_sub(i64::from(off) * 1_000)?;
      if utc < s0_ms {
        utc = if off > prev_off && target_local_ms >= seg.start_utc.checked_add(i64::from(prev_off))?.checked_mul(1_000)? {
          seg.start_utc.checked_mul(1_000)?
        } else {
          target_local_ms.checked_sub(i64::from(prev_off) * 1_000)?
        };
      } else if utc >= s1_ms {
        utc = if next_off > off && target_local_ms < seg.end_utc.checked_add(i64::from(next_off))?.checked_mul(1_000)? {
          seg.end_utc.checked_mul(1_000)?
        } else {
          target_local_ms.checked_sub(i64::from(next_off) * 1_000)?
        };
      } else if off < prev_off {
        let early = target_local_ms.checked_sub(i64::from(prev_off) * 1_000)?;
        if early < s0_ms && early > min_utc_ms {
          utc = early;
        }
      }
      if utc <= min_utc_ms && next_off < off {
        let late = target_local_ms.checked_sub(i64::from(next_off) * 1_000)?;
        if late >= s1_ms {
          utc = late;
        }
      }
      Some(if utc > min_utc_ms { utc } else { min_utc_ms.saturating_add(1_000) })
    }
  }

  /// Returns `true` if `ts_ms` (UTC epoch milliseconds) is excluded by any rule in this calendar.
  #[inline]
  pub fn is_excluded_ms(&self, ts_ms: i64) -> bool {
    self.exclusion_end_ms(ts_ms).is_some()
  }

  /// If `ts_ms` is excluded, returns `Some(end_ms)` with `end_ms > ts_ms` representing the end
  /// of the blocking interval (or `Some(i64::MAX)` when all timestamps are statically blocked).
  /// Returns `None` if `ts_ms` is allowed.
  pub fn exclusion_end_ms(&self, ts_ms: i64) -> Option<i64> {
    let mut seg_cache = new_seg_cache();
    #[cfg(feature = "cron-tz")]
    {
      self.exclusion_end_ms_cached(ts_ms, &mut seg_cache, &mut [])
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      self.exclusion_end_ms_cached(ts_ms, &mut seg_cache)
    }
  }

  fn exclusion_end_ms_cached(&self, ts_ms: i64, seg_cache: &mut SegCache, #[cfg(feature = "cron-tz")] rule_segs: &mut [Option<OffsetSegment>]) -> Option<i64> {
    if !self.ranges_ms.is_empty() {
      let idx = self.ranges_ms.partition_point(|&(s, _)| s <= ts_ms);
      if idx > 0 && ts_ms < self.ranges_ms[idx - 1].1 {
        return Some(self.ranges_ms[idx - 1].1);
      }
    }

    let ts_sec = div_euclid_pos(ts_ms, 1_000);
    if self.excluded_weekdays != 0 || !self.holidays.is_empty() || !self.daily_windows.is_empty() {
      #[cfg(feature = "cron-tz")]
      let seg = self.timezone.segment_at_utc_cached(ts_sec, seg_cache);
      #[cfg(feature = "cron-tz")]
      let off_secs = seg.map_or_else(|| self.offset_at_utc(ts_sec), |s| s.offset_secs);
      #[cfg(not(feature = "cron-tz"))]
      let off_secs = self.offset_at_utc(ts_sec);
      #[cfg(feature = "cron-tz")]
      let fallback_end_ms = seg.filter(|s| s.next_offset_secs < s.offset_secs).and_then(|s| s.end_utc.checked_mul(1_000)).filter(|&s1_ms| s1_ms > ts_ms);
      let local_ms = ts_ms.checked_add(i64::from(off_secs) * 1_000)?;
      let local_day = div_euclid_pos(local_ms, MS_PER_DAY);
      let mut target_local_ms = None;

      if self.excluded_weekdays != 0 {
        let dow = dow_from_days(local_day);
        if (self.excluded_weekdays & (1u8 << dow)) != 0 {
          let allowed = !self.excluded_weekdays & 0x7F;
          ret_if!(allowed == 0, Some(i64::MAX));
          target_local_ms = Some(local_day.checked_add(next_dow_delta(allowed, dow))?.checked_mul(MS_PER_DAY)?);
        }
      }

      if target_local_ms.is_none()
        && !self.holidays.is_empty()
        && let Ok(idx) = self.holidays.binary_search(&local_day)
      {
        // Skip the entire contiguous holiday run in O(log N) using invariant `holidays[i] - i == base`.
        let base = local_day.wrapping_sub(idx as i64);
        let (mut lo, mut hi) = (idx, self.holidays.len());
        while lo < hi {
          let mid = lo + (hi - lo) / 2;
          if self.holidays[mid].wrapping_sub(mid as i64) == base {
            lo = mid + 1;
          } else {
            hi = mid;
          }
        }
        let end_day = self.holidays[lo - 1].checked_add(1)?;
        target_local_ms = Some(end_day.checked_mul(MS_PER_DAY)?);
      }

      if target_local_ms.is_none() && !self.daily_windows.is_empty() {
        let local_sod_sec = local_sod_sec(local_ms, local_day);
        let idx = self.daily_windows.partition_point(|&(s, _)| s <= local_sod_sec);
        if idx > 0 && local_sod_sec < self.daily_windows[idx - 1].1 {
          let win_end = self.daily_windows[idx - 1].1;
          ret_if!(win_end == SECS_PER_DAY_U32 && self.daily_windows[0] == (0, SECS_PER_DAY_U32), Some(i64::MAX));
          target_local_ms = Some(local_day.checked_mul(MS_PER_DAY)?.checked_add(i64::from(win_end) * 1_000)?);
        }
      }

      if let Some(target_local_ms) = target_local_ms {
        let end_ms = self.local_to_utc_ms(target_local_ms, off_secs, ts_ms, seg_cache)?;
        #[cfg(feature = "cron-tz")]
        let end_ms = fallback_end_ms.map_or(end_ms, |s1_ms| end_ms.min(s1_ms));
        return Some(end_ms);
      }
    }

    #[cfg(feature = "cron-tz")]
    for (idx, rule) in self.cron_rules.iter().enumerate() {
      let end_sec = match rule_segs.get_mut(idx) {
        Some(slot) => rule.match_end_utc_secs_cached(ts_sec, slot),
        None => rule.match_end_utc_secs(ts_sec),
      };
      if let Some(end_sec) = end_sec {
        return if end_sec == i64::MAX { Some(i64::MAX) } else { end_sec.checked_mul(1_000) };
      }
    }
    #[cfg(not(feature = "cron-tz"))]
    for rule in &self.cron_rules {
      if let Some(end_sec) = rule.match_end_utc_secs(ts_sec) {
        return if end_sec == i64::MAX { Some(i64::MAX) } else { end_sec.checked_mul(1_000) };
      }
    }

    None
  }

  fn skip_excluded_loop(&self, end_at_ms: Option<i64>, mut cand: i64, mut advance: impl FnMut(i64, i64) -> Option<i64>) -> Option<i64> {
    let mut seg_cache = new_seg_cache();
    #[cfg(feature = "cron-tz")]
    let mut rule_segs = [None; MAX_CALENDAR_CRON_RULES];
    for _ in 0..=MAX_CALENDAR_SKIP_ITERATIONS {
      ret_if!(end_at_ms.is_some_and(|e| cand > e), None);
      #[cfg(feature = "cron-tz")]
      let excl = self.exclusion_end_ms_cached(cand, &mut seg_cache, &mut rule_segs);
      #[cfg(not(feature = "cron-tz"))]
      let excl = self.exclusion_end_ms_cached(cand, &mut seg_cache);
      match excl {
        None => return Some(cand),
        Some(i64::MAX) => return None,
        Some(excl_end) if excl_end > cand => {
          ret_if!(end_at_ms.is_some_and(|e| excl_end > e), None);
          cand = advance(cand, excl_end)?;
        }
        Some(_) => return None,
      }
    }
    None
  }

  /// Advances `start_ms` past any blocking rules in bounded iterations, returning the earliest
  /// non-excluded timestamp `>= start_ms` (and `<= end_at_ms` if provided).
  pub fn next_allowed_ms(&self, cur_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    self.skip_excluded_loop(end_at_ms, cur_ms, |_, next| Some(next))
  }

  /// Advances a periodic candidate `cand_ms` by whole multiples of `period_ms` past any blocking
  /// rules in bounded iterations, returning the earliest non-excluded tick `<= end_at_ms`.
  pub fn next_allowed_every_ms(&self, cand_ms: i64, period_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    ret_if!(period_ms <= 0, None);
    let period = i128::from(period_ms);
    self.skip_excluded_loop(end_at_ms, cand_ms, |cur, excl_end| {
      let cur = i128::from(cur);
      let steps = (i128::from(excl_end) - cur - 1) / period + 1;
      i64::try_from(cur + steps * period).ok()
    })
  }

  /// Computes the next non-excluded cron fire timestamp strictly after `cursor_ms` (and `<= end_at_ms`)
  /// using bounded skip-jumping past blocking ranges, windows, and excluded days.
  pub fn next_allowed_cron_ms(&self, schedule: &CronSchedule, cursor_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    #[cfg(feature = "cron-tz")]
    {
      let mut sched_seg = None;
      let first = schedule.next_utc_millis_after_cached(cursor_ms, &mut sched_seg)?;
      self.skip_excluded_loop(end_at_ms, first, |_, excl_end| schedule.next_utc_millis_after_cached(excl_end.saturating_sub(1), &mut sched_seg))
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      let first = schedule.next_utc_millis_after(cursor_ms)?;
      self.skip_excluded_loop(end_at_ms, first, |_, excl_end| schedule.next_utc_millis_after(excl_end.saturating_sub(1)))
    }
  }

  /// Computes the next non-excluded fire timestamp from a custom [`crate::Trigger`] (and `<= end_at_ms`)
  /// using bounded skip-jumping and a strict monotonic progress check.
  pub fn next_allowed_trigger_ms(&self, trigger: &CustomTrigger, mut ctx: TriggerContext, min_exclusive_ms: Option<i64>, end_at_ms: Option<i64>) -> Option<i64> {
    let first = trigger.safe_next_fire_ms(&ctx)?;
    ret_if!(min_exclusive_ms.is_some_and(|min_ex| first <= min_ex), None);
    self.skip_excluded_loop(end_at_ms, first, |cand, excl_end| {
      ctx.last_scheduled_ms = Some(excl_end.saturating_sub(1));
      ctx.now_ms = ctx.now_ms.max(excl_end);
      trigger.safe_next_fire_ms(&ctx).filter(|&next| next > cand)
    })
  }

  #[inline]
  fn next_daily_window_utc_ms(&self, day: i64, idx: usize, off_secs: i32, min_utc_ms: i64, seg_cache: &mut SegCache) -> Option<i64> {
    let (target_day, start_sec) = match self.daily_windows.get(idx) {
      Some(&(s, _)) => (day, s),
      None => (day.checked_add(1)?, self.daily_windows.first()?.0),
    };
    let local_target = target_day.checked_mul(MS_PER_DAY)?.checked_add(i64::from(start_sec) * 1_000)?;
    self.local_to_utc_ms(local_target, off_secs, min_utc_ms, seg_cache)
  }

  /// Returns the earliest timestamp in `(ts_ms, limit_ms]` at which an exclusion begins,
  /// used to clamp jitter so a valid fire time is never pushed into an excluded window.
  pub fn next_exclusion_start_after(&self, ts_ms: i64, limit_ms: i64) -> Option<i64> {
    ret_if!(limit_ms <= ts_ms || self.is_empty(), None);
    let mut earliest: Option<i64> = None;
    let mut consider = |cand: i64| {
      if cand > ts_ms && cand <= limit_ms {
        earliest = Some(earliest.map_or(cand, |cur| cur.min(cand)));
      }
    };

    if !self.ranges_ms.is_empty() {
      let idx = self.ranges_ms.partition_point(|&(s, _)| s <= ts_ms);
      if let Some(&(s, _)) = self.ranges_ms.get(idx) {
        consider(s);
      }
    }

    let ts_sec = div_euclid_pos(ts_ms, 1_000);
    if self.excluded_weekdays != 0 || !self.holidays.is_empty() || !self.daily_windows.is_empty() {
      let mut seg_cache = new_seg_cache();
      #[cfg(feature = "cron-tz")]
      let seg = self.timezone.segment_at_utc_cached(ts_sec, &mut seg_cache);
      #[cfg(feature = "cron-tz")]
      let off_secs = seg.map_or_else(|| self.offset_at_utc(ts_sec), |s| s.offset_secs);
      #[cfg(not(feature = "cron-tz"))]
      let off_secs = self.offset_at_utc(ts_sec);
      if let Some(local_ms) = ts_ms.checked_add(i64::from(off_secs) * 1_000) {
        let local_day = div_euclid_pos(local_ms, MS_PER_DAY);
        let local_sod_sec = local_sod_sec(local_ms, local_day);

        if !self.daily_windows.is_empty() {
          let idx = self.daily_windows.partition_point(|&(s, _)| s <= local_sod_sec);
          if let Some(utc) = self.next_daily_window_utc_ms(local_day, idx, off_secs, ts_ms, &mut seg_cache) {
            consider(utc);
          }
        }

        if self.excluded_weekdays != 0 {
          let delta_days = next_dow_delta(self.excluded_weekdays, dow_from_days(local_day));
          if let Some(local_target) = local_day.checked_add(delta_days).and_then(|d| d.checked_mul(MS_PER_DAY))
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms, &mut seg_cache)
          {
            consider(utc);
          }
        }

        if !self.holidays.is_empty() {
          let idx = self.holidays.partition_point(|&d| d <= local_day);
          if let Some(&hday) = self.holidays.get(idx)
            && let Some(local_target) = hday.checked_mul(MS_PER_DAY)
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms, &mut seg_cache)
          {
            consider(utc);
          }
        }
      }

      #[cfg(feature = "cron-tz")]
      if let Some(seg) = seg
        && seg.next_offset_secs < seg.offset_secs
        && let Some(s1_ms) = seg.end_utc.checked_mul(1_000)
        && s1_ms > ts_ms
        && s1_ms <= limit_ms
        && let Some(post_local_ms) = s1_ms.checked_add(i64::from(seg.next_offset_secs) * 1_000)
      {
        let post_day = div_euclid_pos(post_local_ms, MS_PER_DAY);
        let post_sod_sec = local_sod_sec(post_local_ms, post_day);
        let post_day_excluded =
          (self.excluded_weekdays != 0 && (self.excluded_weekdays & (1u8 << dow_from_days(post_day))) != 0) || (!self.holidays.is_empty() && self.holidays.binary_search(&post_day).is_ok());
        if post_day_excluded {
          consider(s1_ms);
        } else if !self.daily_windows.is_empty() {
          let idx = self.daily_windows.partition_point(|&(s, _)| s <= post_sod_sec);
          if idx > 0 && post_sod_sec < self.daily_windows[idx - 1].1 {
            consider(s1_ms);
          } else if let Some(utc) = self.next_daily_window_utc_ms(post_day, idx, seg.next_offset_secs, s1_ms.saturating_sub(1), &mut seg_cache) {
            consider(utc);
          }
        }
      }
    }

    for rule in &self.cron_rules {
      if let Some(next_ms) = rule.next_utc_millis_after(ts_ms) {
        consider(next_ms);
      }
    }

    earliest
  }
}
