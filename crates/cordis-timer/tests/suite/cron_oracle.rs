use cordis_timer::{CronSchedule, ExclusionCalendar};
#[cfg(feature = "cron-tz")]
use cordis_timer::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition};

struct SplitMix64(u64);
impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }
  fn range(&mut self, lo: u64, hi: u64) -> u64 {
    lo + (self.next_u64() % (hi - lo))
  }
}

fn is_leap(y: i64) -> bool {
  (y % 4 == 0) && (y % 100 != 0 || y % 400 == 0)
}

fn days_in_month(y: i64, m: u8) -> u8 {
  match m {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => {
      if is_leap(y) {
        29
      } else {
        28
      }
    }
    _ => unreachable!(),
  }
}

// Howard Hinnant's civil calendar algorithm (1970-01-01 = day 0, Thursday = dow 4).
fn civil_from_days(z: i64) -> (i64, u8, u8) {
  let z = z + 719_468;
  let era = z.div_euclid(146_097);
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe as i64 + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  (y + i64::from(m <= 2), m as u8, d as u8)
}

fn days_from_civil(y: i64, m: u8, d: u8) -> i64 {
  let y = y - i64::from(m <= 2);
  let era = y.div_euclid(400);
  let yoe = (y - era * 400) as u64;
  let mp = if m > 2 { u64::from(m - 3) } else { u64::from(m + 9) };
  let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe as i64 - 719_468
}

fn dow_from_days(days: i64) -> u8 {
  (days + 4).rem_euclid(7) as u8
}

fn utc_secs(y: i64, m: u8, d: u8, hh: u8, mm: u8, ss: u8) -> i64 {
  days_from_civil(y, m, d) * 86_400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss)
}

fn nearest_weekday(y: i64, m: u8, target: u8) -> Option<u8> {
  let dim = days_in_month(y, m);
  if target == 0 || target > dim {
    return None;
  }
  let dow = dow_from_days(days_from_civil(y, m, target));
  match dow {
    6 => Some(if target == 1 { 3 } else { target - 1 }),
    0 => Some(if target == dim { dim - 2 } else { target + 1 }),
    _ => Some(target),
  }
}

fn last_weekday_of_month(y: i64, m: u8) -> u8 {
  let dim = days_in_month(y, m);
  match dow_from_days(days_from_civil(y, m, dim)) {
    6 => dim - 1,
    0 => dim - 2,
    _ => dim,
  }
}

#[derive(Clone)]
enum DomSpec {
  Wild,
  Mask(u32),
  Last(u8),
  LastWeekday,
  NearestWeekday(u8),
}

#[derive(Clone)]
enum DowSpec {
  Wild,
  Mask(u8),
  Last(u8),
  Nth(u8, u8),
}

struct RefCron {
  sec: u64,
  min: u64,
  hour: u32,
  dom: DomSpec,
  month: u16,
  dow: DowSpec,
}

impl RefCron {
  fn matches_local(&self, local_secs: i64) -> bool {
    let days = local_secs.div_euclid(86_400);
    let sod = local_secs.rem_euclid(86_400) as u32;
    let sec = sod % 60;
    let min = (sod / 60) % 60;
    let hour = sod / 3600;
    if (self.sec & (1u64 << sec)) == 0 || (self.min & (1u64 << min)) == 0 || (self.hour & (1u32 << hour)) == 0 {
      return false;
    }
    let (y, m, d) = civil_from_days(days);
    if (self.month & (1u16 << m)) == 0 {
      return false;
    }
    let dow = dow_from_days(days);
    let dim = days_in_month(y, m);
    let dom_match = match self.dom {
      DomSpec::Wild => true,
      DomSpec::Mask(mask) => (mask & (1u32 << d)) != 0,
      DomSpec::Last(off) => dim.checked_sub(off).is_some_and(|target| d == target),
      DomSpec::LastWeekday => d == last_weekday_of_month(y, m),
      DomSpec::NearestWeekday(target) => nearest_weekday(y, m, target) == Some(d),
    };
    let dow_match = match self.dow {
      DowSpec::Wild => true,
      DowSpec::Mask(mask) => (mask & (1u8 << dow)) != 0,
      DowSpec::Last(w) => dow == w && d + 7 > dim,
      DowSpec::Nth(w, n) => dow == w && (d - 1) / 7 + 1 == n,
    };
    match (&self.dom, &self.dow) {
      (DomSpec::Wild, DowSpec::Wild) => true,
      (DomSpec::Wild, _) => dow_match,
      (_, DowSpec::Wild) => dom_match,
      _ => dom_match || dow_match,
    }
  }

  fn brute_next_day_based(&self, after_utc: i64, max_days: i64) -> Option<i64> {
    let start_day = (after_utc + 1).div_euclid(86_400);
    let first_sec = self.sec.trailing_zeros() as i64;
    let first_min = self.min.trailing_zeros() as i64;
    let first_hour = self.hour.trailing_zeros() as i64;
    for day in start_day..=(start_day + max_days) {
      let base = day * 86_400;
      let sample = base + first_hour * 3600 + first_min * 60 + first_sec;
      if !self.matches_local(sample) {
        continue;
      }
      if sample > after_utc {
        return Some(sample);
      }
      for sod in (after_utc - base + 1)..86_400 {
        if self.matches_local(base + sod) {
          return Some(base + sod);
        }
      }
    }
    None
  }
}

fn format_mask(mask: u64, lo: u8, hi: u8) -> String {
  let mut parts = Vec::new();
  for v in lo..=hi {
    if (mask & (1u64 << v)) != 0 {
      parts.push(v.to_string());
    }
  }
  parts.join(",")
}

#[test]
fn seeded_bitmask_cron_oracle_matches_brute_force_stepper() {
  let mut rng = SplitMix64::new(0xC04D_1501_2026_0001);
  for case in 0..48 {
    let mut sec = 0u64;
    let mut min = 0u64;
    let mut hour = 0u32;
    for _ in 0..rng.range(1, 5) {
      sec |= 1u64 << rng.range(0, 60);
    }
    for _ in 0..rng.range(1, 5) {
      min |= 1u64 << rng.range(0, 60);
    }
    for _ in 0..rng.range(1, 5) {
      hour |= 1u32 << rng.range(0, 24);
    }
    let dom_wild = rng.range(0, 3) == 0;
    let dow_wild = rng.range(0, 3) == 0;
    let (dom, dom_str) = if dom_wild {
      (DomSpec::Wild, "*".to_owned())
    } else {
      let mut m = 0u32;
      for _ in 0..rng.range(1, 5) {
        m |= 1u32 << rng.range(1, 32);
      }
      (DomSpec::Mask(m), format_mask(u64::from(m), 1, 31))
    };
    let (dow, dow_str) = if dow_wild {
      (DowSpec::Wild, "*".to_owned())
    } else {
      let mut m = 0u8;
      for _ in 0..rng.range(1, 4) {
        m |= 1u8 << rng.range(0, 7);
      }
      (DowSpec::Mask(m), format_mask(u64::from(m), 0, 6))
    };
    let month = if rng.range(0, 2) == 0 {
      0x1FFEu16
    } else {
      let mut m = 0u16;
      for _ in 0..rng.range(1, 5) {
        m |= 1u16 << rng.range(1, 13);
      }
      m
    };
    let month_str = if month == 0x1FFE { "*".to_owned() } else { format_mask(u64::from(month), 1, 12) };
    let expr = format!("{} {} {} {} {} {}", format_mask(sec, 0, 59), format_mask(min, 0, 59), format_mask(u64::from(hour), 0, 23), dom_str, month_str, dow_str);
    let sched = CronSchedule::parse(&expr).unwrap_or_else(|e| panic!("case {case} parse {expr:?}: {e}"));
    let oracle = RefCron { sec, min, hour, dom, month, dow };

    let year = rng.range(2023, 2029) as i64;
    let m = rng.range(1, 13) as u8;
    let d = rng.range(1, u64::from(days_in_month(year, m)) + 1) as u8;
    let start = utc_secs(year, m, d, rng.range(0, 24) as u8, rng.range(0, 60) as u8, rng.range(0, 60) as u8);
    let mut cur = start;
    for step in 0..4 {
      let got = sched.next_utc_secs_after(cur);
      let exp = oracle.brute_next_day_based(cur, 4 * 366);
      assert_eq!(got, exp, "case {case} step {step} expr={expr:?} after={cur}");
      cur = got.expect("next tick");
    }
  }
}

#[test]
fn seeded_lw_hash_and_leap_year_cron_oracle() {
  let cases: &[(&str, DomSpec, DowSpec, u16)] = &[
    ("0 15 9 L * ?", DomSpec::Last(0), DowSpec::Wild, 0x1FFE),
    ("30 0 12 L-3 * ?", DomSpec::Last(3), DowSpec::Wild, 0x1FFE),
    ("0 0 8 LW * ?", DomSpec::LastWeekday, DowSpec::Wild, 0x1FFE),
    ("0 30 7 1W * ?", DomSpec::NearestWeekday(1), DowSpec::Wild, 0x1FFE),
    ("0 30 7 15W * ?", DomSpec::NearestWeekday(15), DowSpec::Wild, 0x1FFE),
    ("0 30 7 31W * ?", DomSpec::NearestWeekday(31), DowSpec::Wild, 0x1FFE),
    ("0 0 10 ? * 5L", DomSpec::Wild, DowSpec::Last(5), 0x1FFE),
    ("0 0 10 ? * 1#1", DomSpec::Wild, DowSpec::Nth(1, 1), 0x1FFE),
    ("0 0 10 ? * 5#3", DomSpec::Wild, DowSpec::Nth(5, 3), 0x1FFE),
    ("0 0 10 ? * 0#5", DomSpec::Wild, DowSpec::Nth(0, 5), 0x1FFE),
    // Leap-year edge cases (Feb 29, Feb L, Feb 29W, Feb LW)
    ("0 0 0 29 2 ?", DomSpec::Mask(1u32 << 29), DowSpec::Wild, 1u16 << 2),
    ("0 0 0 L 2 ?", DomSpec::Last(0), DowSpec::Wild, 1u16 << 2),
    ("0 0 0 29W 2 ?", DomSpec::NearestWeekday(29), DowSpec::Wild, 1u16 << 2),
    ("0 0 0 LW 2 ?", DomSpec::LastWeekday, DowSpec::Wild, 1u16 << 2),
  ];

  let mut rng = SplitMix64::new(0xC04D_1502_2026_0002);
  let anchor_dates = [utc_secs(2023, 2, 27, 23, 59, 59), utc_secs(2024, 2, 28, 0, 0, 0), utc_secs(2024, 2, 29, 0, 0, 0), utc_secs(2026, 1, 30, 12, 0, 0), utc_secs(2096, 2, 28, 23, 0, 0)];

  for (idx, (expr, dom, dow, month)) in cases.iter().enumerate() {
    let sched = CronSchedule::parse(expr).unwrap_or_else(|e| panic!("parse {expr:?}: {e}"));
    let parts: Vec<&str> = expr.split_whitespace().collect();
    let sec = 1u64 << parts[0].parse::<u32>().unwrap();
    let min = 1u64 << parts[1].parse::<u32>().unwrap();
    let hour = 1u32 << parts[2].parse::<u32>().unwrap();
    let oracle = RefCron { sec, min, hour, dom: dom.clone(), month: *month, dow: dow.clone() };

    for &anchor in &anchor_dates {
      let jitter = (rng.range(0, 86_400) as i64) - 43_200;
      let mut cur = anchor + jitter;
      for step in 0..3 {
        let got = sched.next_utc_secs_after(cur);
        // Leap-year Feb 29 across 2096 -> 2100 (non-leap) -> 2104 spans 8 years
        let exp = oracle.brute_next_day_based(cur, 9 * 366);
        assert_eq!(got, exp, "case {idx} expr={expr:?} anchor={anchor} step={step} cur={cur}");
        let Some(next) = got else { break };
        cur = next;
      }
    }
  }
}

#[cfg(feature = "cron-tz")]
#[test]
fn seeded_dst_gap_and_fold_cron_oracle_matches_brute_force() {
  // Synthetic US-like DST rule: UTC-5 standard, UTC-4 DST; spring forward 2nd Sun Mar 02:00, fall back 1st Sun Nov 02:00.
  let rule = DstRule::new(
    -5 * 3600,
    -4 * 3600,
    DstTransition::MonthWeekDay { month: 3, week: 2, weekday: 0, time_secs: 2 * 3600 },
    DstTransition::MonthWeekDay { month: 11, week: 1, weekday: 0, time_secs: 2 * 3600 },
  )
  .unwrap();
  let tz = CronTimeZone::dst(rule);

  let ref_dst_matches = |sched: &CronSchedule, tz: &CronTimeZone, policy: DstPolicy, oracle: &RefCron, after_utc: i64, window_secs: i64| -> Option<i64> {
    // Brute-force second-by-second UTC scan that mirrors DstGapPolicy / DstFoldPolicy semantics.
    for u in (after_utc + 1)..=(after_utc + window_secs) {
      let off = i64::from(tz.offset_at_utc(u));
      let prev_off = i64::from(tz.offset_at_utc(u - 1));
      let local = u + off;

      // 1. Gap transition at `u` (offset jumped forward: off > prev_off).
      if off > prev_off && policy.gap == DstGapPolicy::ShiftForward {
        let gap_start_local = u + prev_off;
        let gap_end_local = u + off;
        for l in gap_start_local..gap_end_local {
          if oracle.matches_local(l) {
            return Some(u);
          }
        }
      }

      // 2. Normal / fold local match at `u`.
      if oracle.matches_local(local) {
        let delta = i64::from(rule.dst_offset_secs() - rule.std_offset_secs());
        let is_first_of_fold = off == i64::from(rule.dst_offset_secs()) && i64::from(tz.offset_at_utc(u + delta)) == i64::from(rule.std_offset_secs());
        let is_second_of_fold = off == i64::from(rule.std_offset_secs()) && i64::from(tz.offset_at_utc(u - delta)) == i64::from(rule.dst_offset_secs());
        let allow = if is_first_of_fold {
          matches!(policy.fold, DstFoldPolicy::First | DstFoldPolicy::Both)
        } else if is_second_of_fold {
          matches!(policy.fold, DstFoldPolicy::Second | DstFoldPolicy::Both)
        } else {
          true
        };
        if allow {
          let _ = sched;
          return Some(u);
        }
      }
    }
    None
  };

  let mut rng = SplitMix64::new(0xC04D_1503_2026_0003);
  // 2026-03-08 (2nd Sun Mar) spring forward at 07:00 UTC (02:00 EST -> 03:00 EDT)
  // 2026-11-01 (1st Sun Nov) fall back at 06:00 UTC (02:00 EDT -> 01:00 EST)
  let anchors = [utc_secs(2026, 3, 8, 6, 30, 0), utc_secs(2026, 3, 8, 6, 59, 59), utc_secs(2026, 11, 1, 4, 30, 0), utc_secs(2026, 11, 1, 5, 15, 0), utc_secs(2026, 11, 1, 5, 59, 59)];

  for gap in [DstGapPolicy::Skip, DstGapPolicy::ShiftForward] {
    for fold in [DstFoldPolicy::First, DstFoldPolicy::Second, DstFoldPolicy::Both] {
      let policy = DstPolicy { gap, fold };
      for _ in 0..8 {
        let min = rng.range(0, 60) as u8;
        let sec = rng.range(0, 60) as u8;
        let hour = rng.range(1, 3) as u8; // 1 (fold) or 2 (gap)
        let expr = format!("{sec} {min} {hour} * * *");
        let sched = CronSchedule::parse_with_timezone(&expr, tz.clone()).unwrap().with_dst_policy(policy);
        let oracle = RefCron { sec: 1u64 << sec, min: 1u64 << min, hour: 1u32 << hour, dom: DomSpec::Wild, month: 0x1FFE, dow: DowSpec::Wild };
        for &anchor in &anchors {
          let got = sched.next_utc_secs_after(anchor);
          let exp = ref_dst_matches(&sched, &tz, policy, &oracle, anchor, 48 * 3600);
          assert_eq!(got, exp, "expr={expr:?} policy={policy:?} anchor={anchor}");
        }
      }
    }
  }
}

#[test]
fn seeded_exclusion_calendar_oracle_matches_step_by_step() {
  let mut rng = SplitMix64::new(0xC04D_1504_2026_0004);
  for case in 0..24 {
    let mut cal = ExclusionCalendar::new();
    if rng.range(0, 2) == 0 {
      cal = cal.exclude_weekends();
    }
    for _ in 0..rng.range(1, 4) {
      let day = rng.range(1, 28) as u8;
      cal = cal.exclude_date(2026, 3, day).unwrap();
    }
    let w_start = (rng.range(0, 24) as u32) * 3600;
    let w_end = (rng.range(0, 24) as u32) * 3600;
    if w_start != w_end {
      cal = cal.exclude_daily_window(w_start, w_end).unwrap();
    }
    let r_start = utc_secs(2026, 3, rng.range(1, 20) as u8, 0, 0, 0) * 1000;
    cal = cal.exclude_range_ms(r_start, r_start + (rng.range(1, 36) as i64) * 3_600_000).unwrap();
    let ex_hour = rng.range(0, 24);
    cal = cal.exclude_cron(CronSchedule::parse(&format!("0 0 {ex_hour} * * *")).unwrap()).unwrap();

    let min = rng.range(0, 60);
    let step_h = rng.range(1, 5);
    let sched = CronSchedule::parse(&format!("0 {min} */{step_h} * * *")).unwrap();
    let mut cur = utc_secs(2026, 3, 1, 0, 0, 0) * 1000 + (rng.range(0, 86_400) as i64) * 1000;

    for iter in 0..5 {
      let got = cal.next_allowed_cron_ms(&sched, cur, None);
      // Brute-force oracle: step cron one fire at a time until not excluded.
      let mut probe = cur;
      let mut exp = None;
      for _ in 0..500 {
        let Some(cand) = sched.next_utc_millis_after(probe) else { break };
        if !cal.is_excluded_ms(cand) {
          exp = Some(cand);
          break;
        }
        probe = cand;
      }
      assert_eq!(got, exp, "case {case} iter {iter} cur={cur}");
      let Some(next) = got else { break };
      cur = next;
    }
  }
}
