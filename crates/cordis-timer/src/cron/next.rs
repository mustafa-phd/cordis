use crate::{civil_from_days, days_from_civil};

use super::{
  ALL_24_MASK, ALL_60_MASK, ALL_MONTHS_MASK, CUM_DAYS, CronSchedule, DOM_LW, DOM_WILD, DOW_WILD, FLAG_ALL_WILD, FLAG_DOM_SIMPLE, FLAG_DOW_ONLY, FLAG_EVERY_SEC, FLAG_SINGLE_TOD, SECS_PER_DAY,
  YEAR_MAX, YEAR_MIN, days_in_month_leap, div_euclid_pos, dow_from_days, is_leap_year, valid_days,
};
#[cfg(feature = "cron-tz")]
use super::{CronTimeZone, DstFoldPolicy, DstGapPolicy};

struct MatchedCalendarDay {
  year: i64,
  month: u8,
  day: u8,
  leap: bool,
  month_start: i64,
  day_mask: u32,
}

#[inline]
fn has_year(mask: [u64; 3], y: i64) -> bool {
  if !(i64::from(YEAR_MIN)..=i64::from(YEAR_MAX)).contains(&y) {
    return false;
  }
  let bit = (y - i64::from(YEAR_MIN)) as usize;
  (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

#[inline]
fn next_year(mask: [u64; 3], from: i64) -> Option<i64> {
  ret_if!(from > i64::from(YEAR_MAX), None);
  let start = (from.max(i64::from(YEAR_MIN)) - i64::from(YEAR_MIN)) as usize;
  let (mut w, mut b) = (start >> 6, start & 63);
  while w < 3 {
    let bits = mask[w] >> b;
    if bits != 0 {
      return Some(i64::from(YEAR_MIN) + ((w << 6) + b + bits.trailing_zeros() as usize) as i64);
    }
    w += 1;
    b = 0;
  }
  None
}

#[inline]
const fn days_from_year_start(year: i64) -> i64 {
  days_from_civil(year, 1, 1)
}

#[inline(always)]
fn rot7(dw: u8, first: u8) -> u32 {
  u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F)
}

#[inline(always)]
fn dow_days(first: u8, valid: u32, dw: u8) -> u32 {
  let r = rot7(dw, first);
  ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid
}

#[inline(always)]
fn next_bit(mask: u64, from: u8) -> Option<u8> {
  let s = mask >> from;
  (s != 0).then(|| from + s.trailing_zeros() as u8)
}

#[inline(always)]
fn run_end_bit(mask: u64, from: u8, limit: u8) -> u8 {
  from.saturating_add((mask >> from).trailing_ones() as u8).min(limit)
}

#[inline(always)]
const fn fastmod_u32(n: u32, d: u32, recip: u64) -> u32 {
  (((recip.wrapping_mul(n as u64) as u128) * (d as u128)) >> 64) as u32
}

impl CronSchedule {
  #[inline]
  pub(crate) fn match_end_utc_secs(&self, utc_secs: i64) -> Option<i64> {
    #[cfg(feature = "cron-tz")]
    {
      let off = match &self.timezone {
        CronTimeZone::Utc => 0i64,
        CronTimeZone::FixedOffset(o) => i64::from(*o),
        CronTimeZone::Dst(_) | CronTimeZone::Iana(_) => {
          let mut seg_cache = None;
          ret_if!(self.next_utc_secs_after_cached(utc_secs.checked_sub(1)?, &mut seg_cache) != Some(utc_secs), None);
          let Some(seg) = self.timezone.segment_at_utc_cached(utc_secs, &mut seg_cache) else {
            return utc_secs.checked_add(1);
          };
          let (off, next_off) = (i64::from(seg.offset_secs), i64::from(seg.next_offset_secs));
          let local_secs = utc_secs.checked_add(off)?;
          let mut end_utc = match self.match_end_local_secs(local_secs) {
            Some(i64::MAX) => seg.end_utc,
            Some(end_local) => end_local.checked_sub(off)?.min(seg.end_utc),
            None => utc_secs.checked_add(1)?,
          };
          if next_off < off
            && self.dst_policy.fold == DstFoldPolicy::Second
            && let Some(fold_start) = seg.end_utc.checked_sub(off - next_off)
            && utc_secs < fold_start
          {
            end_utc = end_utc.min(fold_start);
          }
          return if end_utc > utc_secs { Some(end_utc) } else { utc_secs.checked_add(1) };
        }
      };
      let end_local = self.match_end_local_secs(utc_secs.checked_add(off)?)?;
      if end_local == i64::MAX { Some(i64::MAX) } else { end_local.checked_sub(off) }
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      let off = i64::from(self.utc_offset_secs);
      let end_local = self.match_end_local_secs(utc_secs.checked_add(off)?)?;
      if end_local == i64::MAX { Some(i64::MAX) } else { end_local.checked_sub(off) }
    }
  }

  fn match_end_local_secs(&self, local_secs: i64) -> Option<i64> {
    let days = div_euclid_pos(local_secs, SECS_PER_DAY);
    let sod = local_secs.wrapping_sub(days.wrapping_mul(SECS_PER_DAY)) as u32;
    let (h, m, s) = ((sod / 3600) as u8, ((sod % 3600) / 60) as u8, (sod % 60) as u8);
    ret_if!((self.m.second & (1u64 << s)) == 0 || (self.m.minute & (1u64 << m)) == 0 || (self.m.hour & (1u32 << h)) == 0, None);
    let (all_wild, dow_only) = ((self.f.flags & FLAG_ALL_WILD) != 0, (self.f.flags & FLAG_DOW_ONLY) != 0);
    let year_constrained = self.year != [0; 3];
    let cal_info = if all_wild {
      None
    } else if dow_only {
      ret_if!((self.m.dow[0] & (1u8 << dow_from_days(days))) == 0, None);
      None
    } else {
      let (year, month, day) = civil_from_days(days);
      ret_if!((year_constrained && !has_year(self.year, year)) || (self.m.month & (1u16 << month)) == 0, None);
      let leap = is_leap_year(year);
      let month_start = days - i64::from(day - 1);
      let day_mask = self.day_mask_with_start(leap, month, month_start);
      ret_if!((day_mask & (1u32 << day)) == 0, None);
      Some(MatchedCalendarDay { year, month, day, leap, month_start, day_mask })
    };

    let sec_end = run_end_bit(self.m.second, s, 60);
    if sec_end < 60 || self.m.second != ALL_60_MASK {
      return local_secs.checked_add(i64::from(sec_end - s));
    }
    let min_end = run_end_bit(self.m.minute, m, 60);
    if min_end < 60 || self.m.minute != ALL_60_MASK {
      return days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(h) * 3600 + i64::from(min_end) * 60);
    }
    let hour_end = run_end_bit(u64::from(self.m.hour), h, 24);
    if hour_end < 24 || self.m.hour != ALL_24_MASK {
      return days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(hour_end) * 3600);
    }
    ret_if!((self.f.flags & FLAG_EVERY_SEC) != 0, Some(i64::MAX));
    if dow_only {
      let dow_mask = self.m.dow[0] & 0x7F;
      ret_if!(dow_mask == 0x7F, Some(i64::MAX));
      let not_mask = !dow_mask & 0x7F;
      let delta_days = i64::from(((u32::from(not_mask) | (u32::from(not_mask) << 7)) >> (dow_from_days(days) + 1)).trailing_zeros()) + 1;
      return days.checked_add(delta_days)?.checked_mul(SECS_PER_DAY);
    }
    let Some(MatchedCalendarDay { year: mut y, month: mut mon, day: dom, leap, month_start, day_mask: dm }) = cal_info else {
      return Some(i64::MAX);
    };
    let dim = days_in_month_leap(leap, mon);
    let dom_end = run_end_bit(u64::from(dm), dom, dim + 1);
    if dom_end <= dim {
      return days.checked_add(i64::from(dom_end - dom))?.checked_mul(SECS_PER_DAY);
    }
    let mut cur_days = month_start.checked_add(i64::from(dim))?;
    let max_months = if year_constrained { (YEAR_MAX - YEAR_MIN + 2) * 12 } else { 40 * 12 };
    for _ in 0..max_months {
      if mon == 12 {
        y = y.checked_add(1)?;
        mon = 1;
      } else {
        mon += 1;
      }
      if (year_constrained && !has_year(self.year, y)) || (self.m.month & (1u16 << mon)) == 0 {
        return cur_days.checked_mul(SECS_PER_DAY);
      }
      let dim_m = days_in_month_leap(is_leap_year(y), mon);
      let dm_m = self.day_mask_with_start(is_leap_year(y), mon, cur_days);
      let end_d = run_end_bit(u64::from(dm_m), 1, dim_m + 1);
      if end_d <= dim_m {
        return cur_days.checked_add(i64::from(end_d - 1))?.checked_mul(SECS_PER_DAY);
      }
      cur_days = cur_days.checked_add(i64::from(dim_m))?;
    }
    if !year_constrained && self.m.month == ALL_MONTHS_MASK { Some(i64::MAX) } else { cur_days.checked_mul(SECS_PER_DAY) }
  }

  #[inline]
  pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
    let next = after_unix_secs.checked_add(1)?;
    #[cfg(feature = "cron-tz")]
    match &self.timezone {
      CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
      CronTimeZone::FixedOffset(off) => self.next_local_secs_at_or_after(next.checked_add(i64::from(*off))?)?.checked_sub(i64::from(*off)),
      CronTimeZone::Dst(rule) => self.next_utc_secs_segmented(next, i64::from(rule.max_offset_secs()), None, |u| rule.segment_at_utc(u)),
      CronTimeZone::Iana(tz) => self.next_utc_secs_segmented(next, i64::from(tz.max_offset_secs()), None, |u| tz.segment_at_utc(u)),
    }
    #[cfg(not(feature = "cron-tz"))]
    if self.utc_offset_secs == 0 {
      self.next_local_secs_at_or_after(next)
    } else {
      let off = i64::from(self.utc_offset_secs);
      self.next_local_secs_at_or_after(next.checked_add(off)?)?.checked_sub(off)
    }
  }

  #[cfg(feature = "cron-tz")]
  #[inline]
  fn next_utc_secs_after_cached(&self, after_unix_secs: i64, seg_cache: &mut Option<crate::tz::OffsetSegment>) -> Option<i64> {
    let next = after_unix_secs.checked_add(1)?;
    match &self.timezone {
      CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
      CronTimeZone::FixedOffset(off) => self.next_local_secs_at_or_after(next.checked_add(i64::from(*off))?)?.checked_sub(i64::from(*off)),
      CronTimeZone::Dst(rule) => self.next_utc_secs_segmented(next, i64::from(rule.max_offset_secs()), Some(seg_cache), |u| rule.segment_at_utc(u)),
      CronTimeZone::Iana(tz) => self.next_utc_secs_segmented(next, i64::from(tz.max_offset_secs()), Some(seg_cache), |u| tz.segment_at_utc(u)),
    }
  }

  #[cfg(feature = "cron-tz")]
  #[inline]
  pub(crate) fn next_utc_millis_after_cached(&self, after_unix_millis: i64, seg_cache: &mut Option<crate::tz::OffsetSegment>) -> Option<i64> {
    self.next_utc_secs_after_cached(div_euclid_pos(after_unix_millis, 1_000), seg_cache)?.checked_mul(1_000)
  }

  #[cfg(feature = "cron-tz")]
  fn next_utc_secs_segmented(
    &self, mut cur_utc: i64, max_off: i64, mut seg_cache: Option<&mut Option<crate::tz::OffsetSegment>>, segment_at: impl Fn(i64) -> Option<crate::tz::OffsetSegment>,
  ) -> Option<i64> {
    for _ in 0..128 {
      let seg = match seg_cache.as_deref().and_then(|c| *c) {
        Some(s) if cur_utc >= s.start_utc && cur_utc < s.end_utc => s,
        _ => {
          let s = segment_at(cur_utc)?;
          if let Some(c) = seg_cache.as_deref_mut() {
            *c = Some(s);
          }
          s
        }
      };
      let (off, prev_off, next_off) = (i64::from(seg.offset_secs), i64::from(seg.prev_offset_secs), i64::from(seg.next_offset_secs));
      if cur_utc == seg.start_utc && off > prev_off && self.dst_policy.gap == DstGapPolicy::ShiftForward {
        ret_if!(self.next_local_secs_at_or_after(seg.start_utc.checked_add(prev_off)?)?.lt(&seg.start_utc.checked_add(off)?), Some(seg.start_utc));
      }
      let fold_second = self.dst_policy.fold == DstFoldPolicy::Second;
      let fold_start = (next_off < off).then(|| seg.end_utc.checked_sub(off - next_off)).flatten();
      if fold_second && fold_start.is_some_and(|s| cur_utc >= s) {
        cur_utc = seg.end_utc;
        continue;
      }
      let local_start = if off < prev_off && cur_utc < seg.start_utc.checked_add(prev_off - off)? && self.dst_policy.fold == DstFoldPolicy::First {
        seg.start_utc.checked_add(prev_off)?
      } else {
        cur_utc.checked_add(off)?
      };
      let cand_local = self.next_local_secs_at_or_after(local_start)?;
      let cand_utc = cand_local.checked_sub(off)?;
      ret_if!(cand_utc < seg.end_utc, if fold_second && fold_start.is_some_and(|s| cand_utc >= s) { cand_local.checked_sub(next_off) } else { Some(cand_utc) });
      ret_if!(next_off > off && cand_local < seg.end_utc.checked_add(next_off)? && self.dst_policy.gap == DstGapPolicy::ShiftForward, Some(seg.end_utc));
      cur_utc = if next_off >= off && cand_local >= seg.end_utc.checked_add(next_off)? { cand_local.checked_sub(max_off)?.max(seg.end_utc) } else { seg.end_utc };
    }
    None
  }

  #[inline]
  pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
    self.next_utc_secs_after(div_euclid_pos(after_unix_millis, 1_000))?.checked_mul(1_000)
  }

  #[inline(always)]
  fn next_sod_delta(&self, sod: u32) -> Option<u32> {
    ret_if!((self.f.flags & FLAG_SINGLE_TOD) != 0, (sod <= self.f.first_sod).then(|| self.f.first_sod - sod));
    let p = self.f.uniform_period;
    if p != 0 && p < SECS_PER_DAY as u32 {
      ret_if!(sod <= self.f.first_sod, Some(self.f.first_sod - sod));
      let rem = fastmod_u32(sod - self.f.first_sod, p, self.f.uniform_recip);
      let delta = if rem == 0 { 0 } else { p - rem };
      return (sod + delta < SECS_PER_DAY as u32).then_some(delta);
    }
    let ((h, rem), (m, s)) = (((sod / 3600) as u8, sod % 3600), (((sod % 3600) / 60) as u8, (sod % 60) as u8));
    if (self.m.hour & (1u32 << h)) != 0 {
      if (self.m.minute & (1u64 << m)) != 0
        && let Some(ns) = next_bit(self.m.second, s)
      {
        return Some(u32::from(ns - s));
      }
      if let Some(nm) = next_bit(self.m.minute, m + 1) {
        return Some(u32::from(nm) * 60 + u32::from(self.f.first_sec) - rem);
      }
    }
    next_bit(u64::from(self.m.hour), h + 1).map(|nh| u32::from(nh) * 3600 + self.f.first_ms - sod)
  }

  #[inline]
  fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
    if (self.f.flags & FLAG_ALL_WILD) != 0 {
      ret_if!((self.f.flags & FLAG_EVERY_SEC) != 0, Some(local_secs));
      let sod = if local_secs >= 0 { (local_secs as u64 % SECS_PER_DAY as u64) as u32 } else { local_secs.rem_euclid(SECS_PER_DAY) as u32 };
      let p = self.f.uniform_period;
      let delta = if p == SECS_PER_DAY as u32 {
        if sod <= self.f.first_sod { self.f.first_sod - sod } else { SECS_PER_DAY as u32 + self.f.first_sod - sod }
      } else if p != 0 {
        let rem = fastmod_u32(if sod >= self.f.first_sod { sod - self.f.first_sod } else { sod + (SECS_PER_DAY as u32 - self.f.first_sod) }, p, self.f.uniform_recip);
        if rem == 0 { 0 } else { p - rem }
      } else {
        self.next_sod_delta(sod).unwrap_or(SECS_PER_DAY as u32 + self.f.first_sod - sod)
      };
      return local_secs.checked_add(i64::from(delta));
    }
    self.next_local_secs_calendar(local_secs)
  }

  fn next_local_secs_calendar(&self, local_secs: i64) -> Option<i64> {
    let days = div_euclid_pos(local_secs, SECS_PER_DAY);
    let sod = local_secs.wrapping_sub(days.wrapping_mul(SECS_PER_DAY)) as u32;
    if (self.f.flags & FLAG_DOW_ONLY) != 0 {
      let (dow, dow_mask) = (dow_from_days(days), self.m.dow[0] & 0x7F);
      if (dow_mask & (1u8 << dow)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let delta_days = i64::from(((u32::from(dow_mask) | (u32::from(dow_mask) << 7)) >> (dow + 1)).trailing_zeros()) + 1;
      return local_secs.checked_add(delta_days * SECS_PER_DAY + i64::from(self.f.first_sod) - i64::from(sod));
    }
    let (y0, mon, dom) = civil_from_days(days);
    let year_constrained = self.year != [0; 3];
    let (leap0, month_start_days) = (is_leap_year(y0), days - i64::from(dom - 1));
    if (!year_constrained || has_year(self.year, y0)) && (self.m.month & (1 << mon)) != 0 {
      let simple = (self.f.flags & FLAG_DOM_SIMPLE) != 0;
      let dm = if simple { self.m.dom[0] } else { self.day_mask_with_start(leap0, mon, month_start_days) };
      if (dm & (1 << dom)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let dm = if simple && dm >= (1u32 << 29) { dm & valid_days(days_in_month_leap(leap0, mon)) } else { dm };
      if let Some(d) = next_bit(u64::from(dm), dom + 1) {
        return (month_start_days + i64::from(d - 1)).checked_mul(SECS_PER_DAY)?.checked_add(i64::from(self.f.first_sod));
      }
    }
    let y0_start = month_start_days - i64::from(CUM_DAYS[usize::from(leap0)][usize::from(mon - 1)]);
    let (sy, sm, mut year_start) = if year_constrained && !has_year(self.year, y0) {
      let y = next_year(self.year, y0)?;
      (y, 1, days_from_year_start(y))
    } else if (self.m.month & (1 << mon)) != 0 {
      if mon < 12 { (y0, mon + 1, y0_start) } else { (y0.checked_add(1)?, 1, y0_start.checked_add(365 + i64::from(leap0))?) }
    } else {
      (y0, mon, y0_start)
    };
    let mut y = if year_constrained { next_year(self.year, sy)? } else { sy };
    let y_limit = sy.saturating_add(40);
    while year_constrained || y <= y_limit {
      let leap = is_leap_year(y);
      let ys = if year_constrained { if y == y0 { y0_start } else { days_from_year_start(y) } } else { year_start };
      let (cum, mut mc) = (&CUM_DAYS[usize::from(leap)], if y == sy { sm } else { 1 });
      while let Some(mo) = next_bit(u64::from(self.m.month), mc) {
        let d1 = ys.checked_add(i64::from(cum[usize::from(mo - 1)]))?;
        let dm = self.day_mask_with_start(leap, mo, d1);
        ret_if!(dm != 0, d1.checked_add(i64::from(dm.trailing_zeros() as u8 - 1))?.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(self.f.first_sod)));
        mc = mo + 1;
      }
      if year_constrained {
        y = next_year(self.year, y + 1)?;
      } else {
        year_start = year_start.checked_add(365 + i64::from(leap))?;
        y += 1;
      }
    }
    None
  }

  #[inline]
  fn day_mask_with_start(&self, leap: bool, m: u8, first_day: i64) -> u32 {
    let dim = days_in_month_leap(leap, m);
    let valid = valid_days(dim);
    ret_if!((self.f.flags & FLAG_DOM_SIMPLE) != 0, self.m.dom[0] & valid);
    let (dom_w, dow_w) = (self.f.flags & DOM_WILD != 0, self.f.flags & DOW_WILD != 0);
    ret_if!(dom_w && dow_w, valid);
    let first = if !dow_w || self.f.flags & DOM_LW != 0 || self.m.dom[2] != 0 { dow_from_days(first_day) } else { 0 };
    let dom = if dom_w {
      0
    } else {
      let w = self.m.dom[2] & valid;
      (self.m.dom[0] & valid)
        | if self.m.dom[1] != 0 { (self.m.dom[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
        | if self.f.flags & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][usize::from((first + dim - 1) % 7)]) } else { 0 }
        | if w != 0 {
          let (last, sats, suns) = (1u32 << dim, w & dow_days(first, valid, 0x40), w & dow_days(first, valid, 0x01));
          (w & dow_days(first, valid, 0x3E)) | ((sats & 2) << 2) | ((sats & !2) >> 1) | ((suns & last) >> 2) | ((suns & !last) << 1)
        } else {
          0
        }
    };
    ret_if!(dow_w, dom);
    let nth = if self.m.dow_nth == 0 { 0 } else { (0..5u32).fold(0u32, |a, k| a | (rot7(((self.m.dow_nth >> (k * 7)) & 0x7F) as u8, first) << (k * 7 + 1))) & valid };
    let dow = dow_days(first, valid, self.m.dow[0] & 0x7F) | if self.m.dow[1] != 0 { dow_days(first, valid, self.m.dow[1] & 0x7F) & (0x7Fu32 << (dim - 6)) } else { 0 } | nth;
    if dom_w { dow } else { (dom | dow) & valid }
  }
}
