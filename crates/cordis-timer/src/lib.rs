//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron {
  //! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

  use std::{borrow::Cow, fmt, str::FromStr, sync::Arc};

  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  const SECS_PER_DAY: i64 = 86_400;
  const MAX_DST_CANDIDATES: usize = 100_000;
  pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
  pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
  pub const MAX_CRON_EXPR_BYTES: usize = 1024;
  pub const MAX_CRON_FIELD_SEGMENTS: usize = 64;
  const MAX_CRON_ERROR_BYTES: usize = 4096;
  const DOM_WILD: u8 = 1;
  const DOW_WILD: u8 = 2;
  const DOM_LW: u8 = 4;
  const MONTHS: [[u8; 3]; 12] = [*b"JAN", *b"FEB", *b"MAR", *b"APR", *b"MAY", *b"JUN", *b"JUL", *b"AUG", *b"SEP", *b"OCT", *b"NOV", *b"DEC"];
  const DAYS: [[u8; 3]; 7] = [*b"SUN", *b"MON", *b"TUE", *b"WED", *b"THU", *b"FRI", *b"SAT"];
  const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const PRESETS: [(&str, &str); 7] =
    [("yearly", "0 0 0 1 1 *"), ("annually", "0 0 0 1 1 *"), ("monthly", "0 0 0 1 * *"), ("weekly", "0 0 0 * * 0"), ("daily", "0 0 0 * * *"), ("midnight", "0 0 0 * * *"), ("hourly", "0 0 * * * *")];

  struct BoundedStr<'a, const MAX: usize>(Cow<'a, str>);
  impl<'a, const MAX: usize> BoundedStr<'a, MAX> {
    fn from_cow<E: serde::de::Error>(v: Cow<'a, str>) -> Result<Self, E> {
      if v.len() > MAX {
        return Err(E::custom(format!("string length {} exceeds maximum of {MAX} bytes", v.len())));
      }
      Ok(Self(v))
    }
  }
  impl<'de: 'a, 'a, const MAX: usize> Deserialize<'de> for BoundedStr<'a, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      struct BoundedStrVisitor<const MAX: usize>;
      impl<'de, const MAX: usize> serde::de::Visitor<'de> for BoundedStrVisitor<MAX> {
        type Value = BoundedStr<'de, MAX>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          write!(f, "a string of at most {MAX} bytes")
        }
        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
          BoundedStr::from_cow(Cow::Borrowed(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
          BoundedStr::from_cow(Cow::Owned(v.to_owned()))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
          BoundedStr::from_cow(Cow::Owned(v))
        }
      }
      d.deserialize_str(BoundedStrVisitor::<MAX>)
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CronError(String);
  impl<'de> Deserialize<'de> for CronError {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      BoundedStr::<'de, MAX_CRON_ERROR_BYTES>::deserialize(d).map(|s| Self(s.0.into_owned()))
    }
  }
  impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for CronError {}

  /// Calendar date and wall-clock time without a timezone offset.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
  pub struct CivilDateTime {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
  }

  /// Resolution of a local civil date-time to UTC offset(s) in seconds.
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum LocalOffset {
    /// Unambiguous local time with a single UTC offset in seconds.
    Unique(i32),
    /// Repeated local time during a fall-back transition, with the earlier and later UTC offsets in seconds.
    Ambiguous { earlier: i32, later: i32 },
    /// Non-existent local time during a spring-forward gap, with the UTC Unix timestamp (seconds) of the transition instant.
    Skipped { transition_utc_secs: i64 },
  }

  /// Policy governing how DST spring-forward gaps and fall-back overlaps are resolved.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
  pub enum DstPolicy {
    /// Spring-forward skipped times fire at the transition instant; fall-back ambiguous times fire once at the earlier offset.
    #[default]
    ShiftEarlier,
    /// Spring-forward skipped times fire at the transition instant; fall-back ambiguous times fire once at the later offset.
    ShiftLater,
    /// Spring-forward skipped times fire at the transition instant; fall-back ambiguous times fire on both occurrences.
    ShiftBoth,
    /// Spring-forward skipped times are skipped; fall-back ambiguous times fire once at the earlier offset.
    SkipEarlier,
    /// Spring-forward skipped times are skipped; fall-back ambiguous times fire once at the later offset.
    SkipLater,
    /// Spring-forward skipped times are skipped; fall-back ambiguous times fire on both occurrences.
    SkipBoth,
  }

  /// Zero-dependency timezone offset resolver for DST-aware cron scheduling.
  pub trait TzOffsetResolver {
    /// Returns the UTC offset in seconds in effect at the given UTC Unix timestamp.
    fn offset_at_utc(&self, utc_secs: i64) -> i32;
    /// Resolves a local civil date-time to its UTC offset(s), or indicates a spring-forward gap.
    fn resolve_local(&self, local: CivilDateTime) -> LocalOffset;
  }

  impl<T: TzOffsetResolver + ?Sized> TzOffsetResolver for &T {
    fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      (**self).offset_at_utc(utc_secs)
    }
    fn resolve_local(&self, local: CivilDateTime) -> LocalOffset {
      (**self).resolve_local(local)
    }
  }

  impl<T: TzOffsetResolver + ?Sized> TzOffsetResolver for Arc<T> {
    fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      (**self).offset_at_utc(utc_secs)
    }
    fn resolve_local(&self, local: CivilDateTime) -> LocalOffset {
      (**self).resolve_local(local)
    }
  }

  /// Built-in fixed UTC offset resolver with no DST transitions.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
  pub struct FixedOffset(i32);

  impl FixedOffset {
    /// Creates a fixed UTC offset resolver validated against `MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS`.
    pub fn new(utc_offset_secs: i32) -> Result<Self, CronError> {
      if !(MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&utc_offset_secs) {
        return Err(CronError(format!("UTC offset {utc_offset_secs}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")));
      }
      Ok(Self(utc_offset_secs))
    }
    /// UTC (`+00:00`).
    pub const fn utc() -> Self {
      Self(0)
    }
    /// Returns the fixed UTC offset in seconds.
    pub const fn utc_offset_secs(self) -> i32 {
      self.0
    }
  }

  impl TzOffsetResolver for FixedOffset {
    fn offset_at_utc(&self, _utc_secs: i64) -> i32 {
      self.0
    }
    fn resolve_local(&self, _local: CivilDateTime) -> LocalOffset {
      LocalOffset::Unique(self.0)
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct CronSchedule {
    expression: String,
    second: u64,
    minute: u64,
    dow_nth: u64,
    hour: u32,
    dom: [u32; 3], // [exact, last_offsets, nearest_weekday]
    utc_offset_secs: i32,
    month: u16,
    dow: [u8; 2], // [exact, last]
    flags: u8,
  }

  impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, CronError> {
      if expr.len() > MAX_CRON_EXPR_BYTES {
        return Err(CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
      }
      let trimmed = expr.trim();
      let expanded = match trimmed.strip_prefix('@') {
        _ if trimmed.is_empty() => return Err(CronError("cron expression is empty".into())),
        Some(p) => PRESETS.iter().find(|(k, _)| k.eq_ignore_ascii_case(p)).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?.1,
        None => trimmed,
      };
      let mut it = expanded.split_whitespace();
      let [s, m, h, d, mo, dw] = match std::array::from_fn::<_, 7, _>(|_| it.next()) {
        [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => ["0", m, h, d, mo, dw],
        [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None] => [s, m, h, d, mo, dw],
        _ => return Err(CronError(format!("expected 5 or 6 cron fields, found {}", expanded.split_whitespace().count()))),
      };
      let (second, minute) = (parse_mask(s, "second", 0, 59)?, parse_mask(m, "minute", 0, 59)?);
      let (hour, month) = (parse_mask(h, "hour", 0, 23)? as u32, parse_mask(mo, "month", 1, 12)? as u16);
      let ((dom, dom_flags), (dow, dow_nth, dow_flags)) = (parse_dom(d)?, parse_dow(dw)?);
      let flags = dom_flags | dow_flags;
      if flags & DOM_WILD == 0
        && flags & DOW_WILD != 0
        && !MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0))
      {
        return Err(CronError("cron month and day-of-month combination can never occur".into()));
      }
      Ok(Self { expression: trimmed.to_owned(), second, minute, dow_nth, hour, dom, utc_offset_secs: 0, month, dow, flags })
    }
    pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
      Self::parse(expr)?.with_utc_offset(utc_offset_secs)
    }
    pub fn with_utc_offset(mut self, utc_offset_secs: i32) -> Result<Self, CronError> {
      if !(MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&utc_offset_secs) {
        return Err(CronError(format!("UTC offset {utc_offset_secs}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")));
      }
      self.utc_offset_secs = utc_offset_secs;
      Ok(self)
    }
    pub const fn utc_offset_secs(&self) -> i32 {
      self.utc_offset_secs
    }
    pub fn expression(&self) -> &str {
      &self.expression
    }
    pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
      let off = i64::from(self.utc_offset_secs);
      self.next_local_secs_at_or_after(after_unix_secs.checked_add(1)?.checked_add(off)?)?.checked_sub(off)
    }
    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
      self.next_utc_secs_after(after_unix_millis.div_euclid(1_000))?.checked_mul(1_000)
    }
    pub fn next_utc_secs_after_in<R: TzOffsetResolver + ?Sized>(&self, after_unix_secs: i64, resolver: &R, policy: DstPolicy) -> Option<i64> {
      let off_now = valid_offset(resolver.offset_at_utc(after_unix_secs))?;
      let local_after = after_unix_secs.checked_add(off_now)?;
      let min_next_utc = after_unix_secs.checked_add(1);
      let mut forward_best = None;
      if let Some(mut cursor) = local_after.checked_add(1) {
        for _ in 0..MAX_DST_CANDIDATES {
          let Some(cand) = self.next_local_secs_at_or_after(cursor) else {
            break;
          };
          match resolve_candidate(cand, after_unix_secs, resolver, policy) {
            CandidateResult::Fire(utc) => {
              forward_best = Some(utc);
              break;
            }
            CandidateResult::Skip => {
              let Some(next) = cand.checked_add(1) else {
                break;
              };
              cursor = next;
            }
            CandidateResult::Invalid => return None,
          }
        }
      }
      if forward_best.is_some() && forward_best == min_next_utc {
        return forward_best;
      }
      let mut min_off = off_now;
      for delta in [3_600i64, 7_200, 86_400] {
        if let Some(probe) = after_unix_secs.checked_add(delta)
          && forward_best.is_none_or(|fb| probe < fb)
        {
          min_off = min_off.min(valid_offset(resolver.offset_at_utc(probe))?);
        }
      }
      if let Some(fb) = forward_best
        && let Some(probe) = fb.checked_sub(1)
        && probe > after_unix_secs
      {
        min_off = min_off.min(valid_offset(resolver.offset_at_utc(probe))?);
      }
      let mut best = forward_best;
      if min_off < off_now
        && let Some(mut cursor) = min_next_utc.and_then(|t| t.checked_add(min_off))
      {
        for _ in 0..MAX_DST_CANDIDATES {
          let Some(cand) = self.next_local_secs_at_or_after(cursor) else {
            break;
          };
          if cand > local_after {
            break;
          }
          match resolve_candidate(cand, after_unix_secs, resolver, policy) {
            CandidateResult::Fire(utc) => {
              if best.is_none_or(|b| utc < b) {
                best = Some(utc);
                if best == min_next_utc {
                  break;
                }
              }
            }
            CandidateResult::Skip => {}
            CandidateResult::Invalid => return None,
          }
          let Some(next) = cand.checked_add(1) else {
            break;
          };
          cursor = next;
        }
      }
      best
    }
    pub fn next_utc_millis_after_in<R: TzOffsetResolver + ?Sized>(&self, after_unix_millis: i64, resolver: &R, policy: DstPolicy) -> Option<i64> {
      self.next_utc_secs_after_in(after_unix_millis.div_euclid(1_000), resolver, policy)?.checked_mul(1_000)
    }
    fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
      let (days, h, m, s) = split_local(local_secs);
      let (fs, fm, fh) = (next_bit(self.second, 0)?, next_bit(self.minute, 0)?, next_bit(self.hour.into(), 0)?);
      let (y0, mon, dom) = civil_from_days(days);
      let (sy, sm, sd, cached_dm) = if (self.month & (1 << mon)) != 0 {
        let dm = self.day_mask(y0, mon);
        if (dm & (1 << dom)) != 0 {
          let h_ok = (self.hour & (1 << h)) != 0;
          if let Some((nh, nm, ns)) = (h_ok && (self.minute & (1 << m)) != 0)
            .then(|| next_bit(self.second, s).map(|ns| (h, m, ns)))
            .flatten()
            .or_else(|| h_ok.then(|| next_bit(self.minute, m + 1).map(|nm| (h, nm, fs))).flatten())
            .or_else(|| next_bit(self.hour.into(), h + 1).map(|nh| (nh, fm, fs)))
          {
            return compose_secs(days, nh, nm, ns);
          }
          if let Some(d) = next_bit(dm.into(), dom + 1) {
            return compose_secs(days_from_civil(y0, mon, d), fh, fm, fs);
          }
          let (ny, nm) = if mon < 12 { (y0, mon + 1) } else { (y0.checked_add(1)?, 1) };
          (ny, nm, 1, None)
        } else {
          (y0, mon, dom, Some(dm))
        }
      } else {
        (y0, mon, dom, None)
      };
      for y in sy..=sy.saturating_add(40) {
        let mut mc = if y == sy { sm } else { 1 };
        while let Some(mo) = next_bit(self.month.into(), mc) {
          let dm = if y == sy && mo == sm { cached_dm.unwrap_or_else(|| self.day_mask(y, mo)) } else { self.day_mask(y, mo) };
          if let Some(d) = next_bit(dm.into(), if y == sy && mo == sm { sd } else { 1 }) {
            return compose_secs(days_from_civil(y, mo, d), fh, fm, fs);
          }
          mc = mo + 1;
        }
      }
      None
    }
    fn day_mask(&self, y: i64, m: u8) -> u32 {
      let dim = days_in_month(y, m);
      let (valid, dom_w, dow_w) = (valid_days(dim), self.flags & DOM_WILD != 0, self.flags & DOW_WILD != 0);
      if dim == 0 || (dom_w && dow_w) {
        return valid;
      }
      let first = if !dow_w || self.flags & DOM_LW != 0 || self.dom[2] != 0 { ((days_from_civil(y, m, 1) + 4).rem_euclid(7)) as u8 } else { 0 };
      let dom = if dom_w {
        0
      } else {
        let w = self.dom[2] & valid;
        (self.dom[0] & valid)
          | if self.dom[1] != 0 { (self.dom[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
          | if self.flags & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][((first + dim - 1) % 7) as usize]) } else { 0 }
          | if w != 0 {
            let (last, sats, suns) = (1u32 << dim, w & dow_days(first, valid, 0x40), w & dow_days(first, valid, 0x01));
            (w & dow_days(first, valid, 0x3E)) | ((sats & 2) << 2) | ((sats & !2) >> 1) | ((suns & last) >> 2) | ((suns & !last) << 1)
          } else {
            0
          }
      };
      if dow_w {
        return dom;
      }
      let nth = if self.dow_nth == 0 { 0 } else { (0..5u32).fold(0u32, |a, k| a | (rot7(((self.dow_nth >> (k * 7)) & 0x7F) as u8, first) << (k * 7 + 1))) & valid };
      let dow = dow_days(first, valid, self.dow[0] & 0x7F) | if self.dow[1] != 0 { dow_days(first, valid, self.dow[1] & 0x7F) & (0x7Fu32 << (dim - 6)) } else { 0 } | nth;
      if dom_w { dow } else { (dom | dow) & valid }
    }
  }

  impl FromStr for CronSchedule {
    type Err = CronError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
      Self::parse(s)
    }
  }
  impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.expression)
    }
  }
  #[derive(Serialize)]
  struct WireSer<'a> {
    expression: &'a str,
    utc_offset_secs: i32,
  }
  #[derive(Deserialize)]
  struct WireDe<'a> {
    #[serde(borrow)]
    expression: BoundedStr<'a, MAX_CRON_EXPR_BYTES>,
    utc_offset_secs: i32,
  }
  impl Serialize for CronSchedule {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      WireSer { expression: &self.expression, utc_offset_secs: self.utc_offset_secs }.serialize(s)
    }
  }
  impl<'de> Deserialize<'de> for CronSchedule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let w = WireDe::deserialize(d)?;
      Self::parse_with_offset(&w.expression.0, w.utc_offset_secs).map_err(serde::de::Error::custom)
    }
  }

  fn for_each_item(raw: &str, field: &str, mut f: impl FnMut(&str) -> Result<(), CronError>) -> Result<(), CronError> {
    for (idx, item) in raw.split(',').enumerate() {
      if idx >= MAX_CRON_FIELD_SEGMENTS {
        return Err(CronError(format!("too many segments in {field} field (max {MAX_CRON_FIELD_SEGMENTS})")));
      }
      if item.is_empty() {
        return Err(CronError(format!("empty segment in {field} field")));
      }
      f(item)?;
    }
    Ok(())
  }
  fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
    if matches!(raw, "*" | "?") {
      return Ok(([0; 3], DOM_WILD));
    }
    let (mut dom, mut flags) = ([0u32; 3], 0u8);
    for_each_item(raw, "day-of-month", |item| {
      match item.as_bytes() {
        [b'L' | b'l'] => dom[1] |= 1,
        [b'L' | b'l', b'W' | b'w'] => flags |= DOM_LW,
        [b'L' | b'l', b'-', _, ..] => dom[1] |= 1u32 << parse_range(&item[2..], "day-of-month", item, 1, 30, "day-of-month L offset")?,
        [.., b'W' | b'w'] => dom[2] |= 1u32 << parse_range(&item[..item.len() - 1], "day-of-month", item, 1, 31, "day-of-month")?,
        _ => dom[0] |= parse_mask_item(item, "day-of-month", 1, 31)? as u32,
      }
      Ok(())
    })?;
    Ok((dom, flags))
  }
  fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
    if matches!(raw, "*" | "?") {
      return Ok(([0; 2], 0, DOW_WILD));
    }
    let (mut dow, mut nth) = ([0u8; 2], 0u64);
    for_each_item(raw, "day-of-week", |item| {
      if let Some((l, r)) = item.split_once('#') {
        if l.is_empty() || r.is_empty() || r.contains('#') {
          return Err(CronError(format!("invalid token '{item}' in day-of-week field")));
        }
        let w = parse_val(l, "day-of-week", 0, 7)? % 7;
        nth |= 1u64 << ((parse_range(r, "day-of-week", item, 1, 5, "day-of-week # occurrence")? - 1) * 7 + w);
      } else if matches!(item.as_bytes(), [_, .., b'L' | b'l']) {
        dow[1] |= 1u8 << (parse_val(&item[..item.len() - 1], "day-of-week", 0, 7)? % 7);
      } else {
        dow[0] |= parse_mask_item(item, "day-of-week", 0, 7)? as u8;
      }
      Ok(())
    })?;
    Ok((dow, nth, 0))
  }
  fn parse_mask(raw: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let mut mask = 0u64;
    for_each_item(raw, field, |it| {
      mask |= parse_mask_item(it, field, min, max)?;
      Ok(())
    })?;
    Ok(mask)
  }
  fn parse_mask_item(item: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let (is_dow, cmax) = (field == "day-of-week", if field == "day-of-week" { 6 } else { max });
    let bad = || CronError(format!("invalid token '{item}' in {field} field"));
    let (base, step) = match item.split_once('/') {
      Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => match parse_u32(r, field, item)? {
        0 => return Err(CronError(format!("step value must be > 0 in {field} field"))),
        s => (l, Some(s)),
      },
      Some(_) => return Err(bad()),
      None => (item, None),
    };
    let (start, end) = match base.split_once('-') {
      None if base == "*" => (min, cmax),
      Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?),
      Some(_) => return Err(bad()),
      None => {
        let a = parse_val(base, field, min, max)?;
        (a, if step.is_none() || (is_dow && a == 7) { a } else { cmax })
      }
    };
    let step = step.unwrap_or(1) as usize;
    if step == 1 && start <= end {
      return Ok(if is_dow && end == 7 { (if start < 7 { ((1u64 << (7 - start)) - 1) << start } else { 0 }) | 1 } else { ((1u64 << (end - start + 1)) - 1) << start });
    }
    let fold = |m, v| m | (1u64 << if is_dow { v % 7 } else { v });
    Ok(if start <= end { (start..=end).step_by(step).fold(0u64, fold) } else { (start..=cmax).chain(min..=end).step_by(step).fold(0u64, fold) })
  }
  fn parse_val(tok: &str, field: &str, min: u32, max: u32) -> Result<u32, CronError> {
    if let [a, b, c] = tok.as_bytes() {
      let up = [a.to_ascii_uppercase(), b.to_ascii_uppercase(), c.to_ascii_uppercase()];
      if field == "month"
        && let Some(i) = MONTHS.iter().position(|m| m == &up)
      {
        return Ok(i as u32 + 1);
      }
      if field == "day-of-week"
        && let Some(i) = DAYS.iter().position(|d| d == &up)
      {
        return Ok(i as u32);
      }
    }
    parse_range(tok, field, tok, min, max, field)
  }
  fn parse_range(s: &str, field: &str, full: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
    let v = parse_u32(s, field, full)?;
    (min..=max).contains(&v).then_some(v).ok_or_else(|| CronError(format!("value {v} out of range for {label} ({min}..={max})")))
  }
  fn parse_u32(s: &str, field: &str, full: &str) -> Result<u32, CronError> {
    (!s.is_empty())
      .then(|| s.bytes().try_fold(0u32, |a, b| b.is_ascii_digit().then(|| a.checked_mul(10)?.checked_add(u32::from(b - b'0'))).flatten()))
      .flatten()
      .ok_or_else(|| CronError(format!("invalid token '{full}' in {field} field")))
  }

  enum CandidateResult {
    Fire(i64),
    Skip,
    Invalid,
  }
  fn valid_offset(off: i32) -> Option<i64> {
    (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&off).then(|| i64::from(off))
  }
  fn resolve_candidate<R: TzOffsetResolver + ?Sized>(local_secs: i64, after_unix_secs: i64, resolver: &R, policy: DstPolicy) -> CandidateResult {
    let (days, hour, minute, second) = split_local(local_secs);
    let (year, month, day) = civil_from_days(days);
    let dt = CivilDateTime { year, month, day, hour, minute, second };
    match resolver.resolve_local(dt) {
      LocalOffset::Unique(off) => {
        let Some(off) = valid_offset(off) else {
          return CandidateResult::Invalid;
        };
        let Some(utc) = local_secs.checked_sub(off) else {
          return CandidateResult::Invalid;
        };
        if utc > after_unix_secs { CandidateResult::Fire(utc) } else { CandidateResult::Skip }
      }
      LocalOffset::Ambiguous { earlier, later } => {
        let (Some(e), Some(l)) = (valid_offset(earlier), valid_offset(later)) else {
          return CandidateResult::Invalid;
        };
        let (Some(u1), Some(u2)) = (local_secs.checked_sub(e), local_secs.checked_sub(l)) else {
          return CandidateResult::Invalid;
        };
        let (u_early, u_late) = if u1 <= u2 { (u1, u2) } else { (u2, u1) };
        match policy {
          DstPolicy::ShiftEarlier | DstPolicy::SkipEarlier => {
            if u_early > after_unix_secs {
              CandidateResult::Fire(u_early)
            } else {
              CandidateResult::Skip
            }
          }
          DstPolicy::ShiftLater | DstPolicy::SkipLater => {
            if u_late > after_unix_secs {
              CandidateResult::Fire(u_late)
            } else {
              CandidateResult::Skip
            }
          }
          DstPolicy::ShiftBoth | DstPolicy::SkipBoth => {
            if u_early > after_unix_secs {
              CandidateResult::Fire(u_early)
            } else if u_late > after_unix_secs {
              CandidateResult::Fire(u_late)
            } else {
              CandidateResult::Skip
            }
          }
        }
      }
      LocalOffset::Skipped { transition_utc_secs } => match policy {
        DstPolicy::ShiftEarlier | DstPolicy::ShiftLater | DstPolicy::ShiftBoth => {
          if transition_utc_secs > after_unix_secs {
            CandidateResult::Fire(transition_utc_secs)
          } else {
            CandidateResult::Skip
          }
        }
        DstPolicy::SkipEarlier | DstPolicy::SkipLater | DstPolicy::SkipBoth => CandidateResult::Skip,
      },
    }
  }

  const fn valid_days(dim: u8) -> u32 {
    ((1u64 << (dim as u32 + 1)) - 2) as u32
  }
  fn split_local(local: i64) -> (i64, u8, u8, u8) {
    let (days, sod) = (local.div_euclid(SECS_PER_DAY), local.rem_euclid(SECS_PER_DAY) as u32);
    (days, (sod / 3600) as u8, ((sod % 3600) / 60) as u8, (sod % 60) as u8)
  }
  fn rot7(dw: u8, first: u8) -> u32 {
    u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F)
  }
  fn dow_days(first: u8, valid: u32, dw: u8) -> u32 {
    let r = rot7(dw, first);
    ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid
  }
  fn next_bit(mask: u64, from: u8) -> Option<u8> {
    let s = if from < 64 { mask >> from } else { 0 };
    (s != 0).then(|| from + s.trailing_zeros() as u8)
  }
  fn compose_secs(days: i64, h: u8, m: u8, s: u8) -> Option<i64> {
    days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
  }
  use cordis_core::civil_from_days;
  fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
  }
  const fn days_in_month(y: i64, m: u8) -> u8 {
    if m == 2 {
      28 + ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) as u8
    } else if m >= 1 && m <= 12 {
      MAX_D[(m - 1) as usize]
    } else {
      0
    }
  }
}

pub use cron::{CivilDateTime, CronError, CronSchedule, DstPolicy, FixedOffset, LocalOffset, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS, TzOffsetResolver};

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
  use std::any::Any;
  use std::fmt;
  use std::future::Future;
  use std::panic::AssertUnwindSafe;
  use std::pin::{Pin, pin};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicU8, Ordering};
  use std::task::Poll;
  use std::time::Duration;

  use cordis_core::{AbortSignal, Context, CoreError, ErrorEvent, FiberErrorReport, FiberState, Service};
  use tokio::sync::Notify;
  use tokio::time::{Instant, Sleep};

  use crate::{CronSchedule, DstPolicy, TzOffsetResolver};

  const CRON_MAX_SLICE_MS: u64 = 30_000;
  const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
  const MIN_INTERVAL: Duration = Duration::from_millis(1);
  const FLAG_CANCELLED: u8 = 1;
  const FLAG_FINISHED: u8 = 2;

  struct CancelState {
    flags: AtomicU8,
    notify: Notify,
    signal: AbortSignal,
  }
  impl fmt::Debug for CancelState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("CancelState").field("cancelled", &self.is_cancelled()).field("finished", &(self.flags.load(Ordering::Acquire) & FLAG_FINISHED != 0)).finish()
    }
  }
  impl CancelState {
    fn new(signal: AbortSignal) -> Self {
      Self { flags: AtomicU8::new(0), notify: Notify::new(), signal }
    }
    fn cancel(&self) {
      if self.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel) & FLAG_CANCELLED == 0 {
        self.notify.notify_waiters();
      }
    }
    fn mark_finished(&self) {
      self.flags.fetch_or(FLAG_FINISHED, Ordering::Release);
    }
    fn is_cancelled(&self) -> bool {
      let f = self.flags.load(Ordering::Acquire);
      (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
    }
    fn is_active(&self) -> bool {
      self.flags.load(Ordering::Acquire) == 0 && !self.signal.is_aborted()
    }
  }

  struct ExitGuard {
    state: Arc<CancelState>,
    completed_normally: bool,
  }
  impl Drop for ExitGuard {
    fn drop(&mut self) {
      if !self.completed_normally {
        self.state.cancel();
      }
      self.state.mark_finished();
    }
  }

  /// Cancellable handle returned by timer scheduling methods.
  #[derive(Debug, Clone)]
  pub struct TimerHandle(Option<Arc<CancelState>>);
  impl TimerHandle {
    /// Cancels the scheduled timer immediately.
    pub fn cancel(&self) {
      if let Some(s) = &self.0 {
        s.cancel();
      }
    }
    /// Alias for [`TimerHandle::cancel`].
    pub fn dispose(&self) {
      self.cancel();
    }
    /// Returns `true` if this handle has been cancelled.
    pub fn is_cancelled(&self) -> bool {
      self.0.as_ref().is_none_or(|s| s.is_cancelled())
    }
    /// Returns `true` if the underlying timer task is still active (neither cancelled nor finished).
    pub fn is_active(&self) -> bool {
      self.0.as_ref().is_some_and(|s| s.is_active())
    }
  }

  fn is_context_live(ctx: &Context) -> bool {
    let fiber = ctx.fiber();
    matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
  }

  async fn catch_unwind_future<Fut: Future>(fut: Fut) -> std::thread::Result<Fut::Output> {
    let mut fut = pin!(fut);
    std::future::poll_fn(move |cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
      Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
      Ok(Poll::Pending) => Poll::Pending,
      Err(payload) => Poll::Ready(Err(payload)),
    })
    .await
  }

  fn report_panic(ctx: &Context, label: &str, payload: Box<dyn Any + Send>) {
    let err = CoreError::from_panic(payload, label);
    let fiber = ctx.fiber();
    let emitter = ctx.events();
    if emitter.has_hooks_of::<ErrorEvent>() {
      if let Err(le) = emitter.emit::<ErrorEvent>(&FiberErrorReport { fiber: fiber.clone(), error: err.clone() }) {
        eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", fiber.name(), fiber.id());
      }
    } else {
      eprintln!("[cordis] error in {} (fiber #{}): {err}", fiber.name(), fiber.id());
    }
  }

  async fn run_guarded<Fut: Future<Output = ()>>(ctx: &Context, label: &str, f: impl FnOnce() -> Fut) -> bool {
    let res = match std::panic::catch_unwind(AssertUnwindSafe(f)) {
      Ok(fut) => catch_unwind_future(fut).await,
      Err(payload) => Err(payload),
    };
    if let Err(payload) = res {
      report_panic(ctx, label, payload);
      return false;
    }
    true
  }

  fn spawn_scoped<Fut: Future<Output = bool> + Send + 'static>(ctx: &Context, build: impl FnOnce(Context, Arc<CancelState>) -> Fut) -> TimerHandle {
    let signal = ctx.fiber().signal();
    if signal.is_aborted() || !is_context_live(ctx) {
      return TimerHandle(None);
    }
    let state = Arc::new(CancelState::new(signal));
    let guard_state = Arc::clone(&state);
    let task_ctx = ctx.clone();
    let body = build(ctx.clone(), Arc::clone(&state));
    let Ok(tracked) = ctx.fiber().task(async move {
      let mut exit_guard = ExitGuard { state: guard_state, completed_normally: false };
      let completed = {
        let st = &exit_guard.state;
        let mut notified = pin!(st.notify.notified());
        notified.as_mut().enable();
        if st.is_cancelled() || !is_context_live(&task_ctx) {
          return;
        }
        let mut aborted = pin!(st.signal.aborted());
        let mut body = pin!(body);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(false) } else { body.as_mut().poll(cx) }).await
      };
      exit_guard.completed_normally = completed && !exit_guard.state.is_cancelled();
    }) else {
      return TimerHandle(None);
    };
    tokio::spawn(tracked);
    TimerHandle(Some(state))
  }

  async fn sleep_checked(sleep: &mut Pin<&mut Sleep>, start: Instant, delay: Duration) {
    let mut now = start;
    loop {
      let rem = delay.saturating_sub(now.saturating_duration_since(start));
      if rem.is_zero() {
        return;
      }
      let Some(d) = now.checked_add(rem.min(MAX_SLEEP_CHUNK)) else {
        return std::future::pending().await;
      };
      sleep.as_mut().reset(d);
      sleep.as_mut().await;
      if delay <= MAX_SLEEP_CHUNK {
        return;
      }
      now = Instant::now();
    }
  }

  fn cron_loop<N: FnMut(i64) -> Option<i64> + Send + 'static, W: Fn() -> i64 + Send + 'static, F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    ctx: &Context, mut next_utc_ms: N, wall_clock: W, mut task: F,
  ) -> TimerHandle {
    if !is_context_live(ctx) {
      return TimerHandle(None);
    }
    let (os_start, tokio_start, mut cursor_ms) = (std::time::Instant::now(), Instant::now(), wall_clock());
    let now_ms = move || {
      let lead = tokio_start.elapsed().checked_sub(os_start.elapsed()).map_or(0, |d| i64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(i64::MAX));
      wall_clock().saturating_add(lead)
    };
    spawn_scoped(ctx, |ctx, state| async move {
      let mut sleep = pin!(tokio::time::sleep_until(tokio_start));
      while let Some(next_ms) = next_utc_ms(cursor_ms) {
        while !state.is_cancelled() {
          let rem = next_ms.saturating_sub(now_ms());
          if rem <= 0 {
            break;
          }
          let Some(d) = Instant::now().checked_add(Duration::from_millis((rem as u64).min(CRON_MAX_SLICE_MS))) else {
            return std::future::pending().await;
          };
          sleep.as_mut().reset(d);
          sleep.as_mut().await;
        }
        if state.is_cancelled() || !is_context_live(&ctx) {
          return false;
        }
        let _ = run_guarded(&ctx, "timer cron", &mut task).await;
        cursor_ms = next_ms.max(now_ms());
      }
      true
    })
  }

  #[doc(hidden)]
  pub fn cron_with_clock<W: Fn() -> i64 + Send + 'static, F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    ctx: &Context, schedule: CronSchedule, wall_clock: W, task: F,
  ) -> TimerHandle {
    cron_loop(ctx, move |cursor_ms| schedule.next_utc_millis_after(cursor_ms), wall_clock, task)
  }

  #[doc(hidden)]
  pub fn cron_in_tz_with_clock<R: TzOffsetResolver + Send + 'static, W: Fn() -> i64 + Send + 'static, F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    ctx: &Context, schedule: CronSchedule, resolver: R, policy: DstPolicy, wall_clock: W, task: F,
  ) -> TimerHandle {
    cron_loop(ctx, move |cursor_ms| schedule.next_utc_millis_after_in(cursor_ms, &resolver, policy), wall_clock, task)
  }

  /// Stateless `"std:timer"` service delegating to fiber-scoped Tokio timers.
  #[derive(Debug, Default, Clone, Copy)]
  pub struct TimerService;
  impl TimerService {
    /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
    pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
      let start = Instant::now();
      spawn_scoped(ctx, |ctx, state| async move {
        let mut sleep = pin!(tokio::time::sleep_until(start));
        sleep_checked(&mut sleep, start, delay).await;
        if state.is_cancelled() || !is_context_live(&ctx) {
          return false;
        }
        run_guarded(&ctx, "timer after", move || task).await
      })
    }
    /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
    pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, mut task: F) -> TimerHandle {
      let (period, mut next) = (period.max(MIN_INTERVAL), Instant::now());
      spawn_scoped(ctx, |ctx, state| async move {
        let mut sleep = pin!(tokio::time::sleep_until(next));
        loop {
          let deadline = next.checked_add(period);
          sleep_checked(&mut sleep, next, period).await;
          if state.is_cancelled() || !is_context_live(&ctx) {
            return false;
          }
          let _ = run_guarded(&ctx, "timer every", &mut task).await;
          let now = Instant::now();
          next = deadline.filter(|&d| d.checked_add(period).is_some_and(|n| n > now)).unwrap_or(now);
        }
      })
    }
    /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
    pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
      cron_with_clock(ctx, schedule, || cordis_core::now_epoch_ms() as i64, task)
    }
    /// Runs `task` on every firing instant matching `schedule` in the timezone resolved by `resolver` under `policy`, scoped to `ctx`.
    pub fn cron_in_tz<R: TzOffsetResolver + Send + 'static, F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
      &self, ctx: &Context, schedule: CronSchedule, resolver: R, policy: DstPolicy, task: F,
    ) -> TimerHandle {
      cron_in_tz_with_clock(ctx, schedule, resolver, policy, || cordis_core::now_epoch_ms() as i64, task)
    }
  }
  impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{TimerHandle, TimerService};
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use runtime::{cron_in_tz_with_clock, cron_with_clock};
