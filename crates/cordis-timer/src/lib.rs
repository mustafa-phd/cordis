//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron {
  //! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

  use std::{borrow::Cow, fmt, iter::FusedIterator, str::FromStr};

  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  const SECS_PER_DAY: i64 = 86_400;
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
  impl<'de: 'a, 'a, const MAX: usize> Deserialize<'de> for BoundedStr<'a, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      struct BoundedStrVisitor<const MAX: usize>;
      impl<'de, const MAX: usize> serde::de::Visitor<'de> for BoundedStrVisitor<MAX> {
        type Value = BoundedStr<'de, MAX>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          write!(f, "a string of at most {MAX} bytes")
        }
        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
          if v.len() > MAX {
            return Err(E::custom(format!("string length {} exceeds maximum of {MAX} bytes", v.len())));
          }
          Ok(BoundedStr(Cow::Borrowed(v)))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
          if v.len() > MAX {
            return Err(E::custom(format!("string length {} exceeds maximum of {MAX} bytes", v.len())));
          }
          Ok(BoundedStr(Cow::Owned(v.to_owned())))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
          if v.len() > MAX {
            return Err(E::custom(format!("string length {} exceeds maximum of {MAX} bytes", v.len())));
          }
          Ok(BoundedStr(Cow::Owned(v)))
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

  #[derive(Debug, Clone)]
  pub struct CronUpcoming<'a>(&'a CronSchedule, Option<i64>, bool);
  impl Iterator for CronUpcoming<'_> {
    type Item = i64;
    fn next(&mut self) -> Option<Self::Item> {
      let after = self.1?;
      self.1 = if self.2 { self.0.next_utc_millis_after(after) } else { self.0.next_utc_secs_after(after) };
      self.1
    }
  }
  impl FusedIterator for CronUpcoming<'_> {}

  #[derive(Debug, Clone)]
  pub struct CronPrevious<'a>(&'a CronSchedule, Option<i64>, bool);
  impl Iterator for CronPrevious<'_> {
    type Item = i64;
    fn next(&mut self) -> Option<Self::Item> {
      let before = self.1?;
      self.1 = if self.2 { self.0.prev_utc_millis_before(before) } else { self.0.prev_utc_secs_before(before) };
      self.1
    }
  }
  impl FusedIterator for CronPrevious<'_> {}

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
    pub fn matches_utc_secs(&self, unix_secs: i64) -> bool {
      unix_secs.checked_add(i64::from(self.utc_offset_secs)).is_some_and(|local| {
        let (days, h, m, s) = split_local(local);
        let (y, mon, dom) = civil_from_days(days);
        (self.second & (1u64 << s)) != 0 && (self.minute & (1u64 << m)) != 0 && (self.hour & (1u32 << h)) != 0 && (self.month & (1u16 << mon)) != 0 && (self.day_mask(y, mon) & (1u32 << dom)) != 0
      })
    }
    pub fn matches_utc_millis(&self, unix_millis: i64) -> bool {
      unix_millis.rem_euclid(1_000) == 0 && self.matches_utc_secs(unix_millis.div_euclid(1_000))
    }
    pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
      let off = i64::from(self.utc_offset_secs);
      let (days, h, m, s) = split_local(after_unix_secs.checked_add(1)?.checked_add(off)?);
      let (fs, fm, fh) = (next_bit(self.second, 0)?, next_bit(self.minute, 0)?, next_bit(self.hour.into(), 0)?);
      let (y0, mon, dom) = civil_from_days(days);
      let mut search = days;
      if (self.month & (1 << mon)) != 0 && (self.day_mask(y0, mon) & (1 << dom)) != 0 {
        let h_ok = (self.hour & (1 << h)) != 0;
        if let Some((nh, nm, ns)) = (h_ok && (self.minute & (1 << m)) != 0)
          .then(|| next_bit(self.second, s).map(|ns| (h, m, ns)))
          .flatten()
          .or_else(|| h_ok.then(|| next_bit(self.minute, m + 1).map(|nm| (h, nm, fs))).flatten())
          .or_else(|| next_bit(self.hour.into(), h + 1).map(|nh| (nh, fm, fs)))
        {
          return compose_secs(days, nh, nm, ns)?.checked_sub(off);
        }
        search = days.checked_add(1)?;
      }
      let (sy, sm, sd) = civil_from_days(search);
      for y in sy..=sy.saturating_add(40) {
        let mut mc = if y == sy { sm } else { 1 };
        while let Some(mo) = next_bit(self.month.into(), mc) {
          if let Some(d) = next_bit(self.day_mask(y, mo).into(), if y == sy && mo == sm { sd } else { 1 }) {
            return compose_secs(days_from_civil(y, mo, d), fh, fm, fs)?.checked_sub(off);
          }
          mc = mo + 1;
        }
      }
      None
    }
    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
      self.next_utc_secs_after(after_unix_millis.div_euclid(1_000))?.checked_mul(1_000)
    }
    pub fn upcoming_utc_secs_after(&self, after_unix_secs: i64) -> CronUpcoming<'_> {
      CronUpcoming(self, Some(after_unix_secs), false)
    }
    pub fn upcoming_utc_millis_after(&self, after_unix_millis: i64) -> CronUpcoming<'_> {
      CronUpcoming(self, Some(after_unix_millis), true)
    }
    pub fn prev_utc_secs_before(&self, before_unix_secs: i64) -> Option<i64> {
      let off = i64::from(self.utc_offset_secs);
      let (days, h, m, s) = split_local(before_unix_secs.checked_sub(1)?.checked_add(off)?);
      let (ls, lm, lh) = (prev_bit(self.second, 59)?, prev_bit(self.minute, 59)?, prev_bit(self.hour.into(), 23)?);
      let (y0, mon, dom) = civil_from_days(days);
      let mut search = days;
      if (self.month & (1 << mon)) != 0 && (self.day_mask(y0, mon) & (1 << dom)) != 0 {
        let h_ok = (self.hour & (1 << h)) != 0;
        if let Some((ph, pm, ps)) = (h_ok && (self.minute & (1 << m)) != 0)
          .then(|| prev_bit(self.second, s).map(|ps| (h, m, ps)))
          .flatten()
          .or_else(|| (h_ok && m > 0).then(|| prev_bit(self.minute, m - 1).map(|pm| (h, pm, ls))).flatten())
          .or_else(|| (h > 0).then(|| prev_bit(self.hour.into(), h - 1).map(|ph| (ph, lm, ls))).flatten())
        {
          return compose_secs(days, ph, pm, ps)?.checked_sub(off);
        }
        search = days.checked_sub(1)?;
      }
      let (sy, sm, sd) = civil_from_days(search);
      for y in (sy.saturating_sub(40)..=sy).rev() {
        let mut mc = if y == sy { sm } else { 12 };
        while mc > 0
          && let Some(mo) = prev_bit(self.month.into(), mc)
        {
          let max_d = if y == sy && mo == sm { sd } else { days_in_month(y, mo) };
          if max_d > 0
            && let Some(d) = prev_bit(self.day_mask(y, mo).into(), max_d)
          {
            return compose_secs(days_from_civil(y, mo, d), lh, lm, ls)?.checked_sub(off);
          }
          mc = mo - 1;
        }
      }
      None
    }
    pub fn prev_utc_millis_before(&self, before_unix_millis: i64) -> Option<i64> {
      let before_secs = before_unix_millis.checked_sub(1)?.div_euclid(1_000).checked_add(1)?;
      self.prev_utc_secs_before(before_secs)?.checked_mul(1_000)
    }
    pub fn previous_utc_secs_before(&self, before_unix_secs: i64) -> CronPrevious<'_> {
      CronPrevious(self, Some(before_unix_secs), false)
    }
    pub fn previous_utc_millis_before(&self, before_unix_millis: i64) -> CronPrevious<'_> {
      CronPrevious(self, Some(before_unix_millis), true)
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
        let (w, last, sats, suns) = (self.dom[2] & valid, 1u32 << dim, self.dom[2] & dow_days(first, valid, 0x40), self.dom[2] & dow_days(first, valid, 0x01));
        (self.dom[0] & valid)
          | if self.dom[1] != 0 { (self.dom[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
          | if self.flags & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][((first + dim - 1) % 7) as usize]) } else { 0 }
          | if w != 0 { (w & dow_days(first, valid, 0x3E)) | ((sats & 2) << 2) | ((sats & !2) >> 1) | ((suns & last) >> 2) | ((suns & !last) << 1) } else { 0 }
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
      Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => match (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?) {
        (a, b) if a > b => return Err(CronError(format!("invalid range {a}-{b} in {field} field"))),
        ab => ab,
      },
      Some(_) => return Err(bad()),
      None => {
        let a = parse_val(base, field, min, max)?;
        (a, if step.is_none() || (is_dow && a == 7) { a } else { cmax })
      }
    };
    Ok((start..=end).step_by(step.unwrap_or(1) as usize).fold(0u64, |m, v| m | (1u64 << if is_dow { v % 7 } else { v })))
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
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten().ok_or_else(|| CronError(format!("invalid token '{full}' in {field} field")))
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
  fn prev_bit(mask: u64, to: u8) -> Option<u8> {
    let s = mask & (u64::MAX >> (63 - to.min(63)));
    (s != 0).then(|| (63 - s.leading_zeros()) as u8)
  }
  fn compose_secs(days: i64, h: u8, m: u8, s: u8) -> Option<i64> {
    days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
  }
  fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
    ((yoe as i64 + era * 400) + i64::from(m <= 2), m, d)
  }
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

pub use cron::{CronError, CronPrevious, CronSchedule, CronUpcoming, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
  use std::any::Any;
  use std::fmt;
  use std::future::Future;
  use std::panic::AssertUnwindSafe;
  use std::pin::{Pin, pin};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::task::Poll;
  use std::time::Duration;

  use cordis_core::{AbortSignal, Context, CoreError, ErrorEvent, FiberErrorReport, FiberState, Scoped, Service};
  use tokio::sync::Notify;
  use tokio::time::{Instant, Sleep};

  use crate::CronSchedule;

  const CRON_MAX_SLICE_MS: u64 = 30_000;
  const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
  const MIN_INTERVAL: Duration = Duration::from_millis(1);

  struct CancelState {
    cancelled: AtomicBool,
    finished: AtomicBool,
    notify: Notify,
    signal: AbortSignal,
  }
  impl fmt::Debug for CancelState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("CancelState").field("cancelled", &self.is_cancelled()).field("finished", &self.finished.load(Ordering::Acquire)).finish()
    }
  }
  impl CancelState {
    fn new(signal: AbortSignal) -> Self {
      Self { cancelled: AtomicBool::new(false), finished: AtomicBool::new(false), notify: Notify::new(), signal }
    }
    fn cancel(&self) {
      if !self.cancelled.swap(true, Ordering::AcqRel) {
        self.notify.notify_waiters();
      }
    }
    fn mark_finished(&self) {
      self.finished.store(true, Ordering::Release);
    }
    fn is_cancelled(&self) -> bool {
      let finished = self.finished.load(Ordering::Acquire);
      self.cancelled.load(Ordering::Acquire) || (!finished && self.signal.is_aborted())
    }
    fn is_active(&self) -> bool {
      !self.finished.load(Ordering::Acquire) && !self.cancelled.load(Ordering::Acquire) && !self.signal.is_aborted()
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

  /// Fiber-scoped timer extension trait for [`cordis_core::Context`].
  pub trait Timers {
    /// Runs `task` once after `delay`, cancelling automatically if the fiber disposes first.
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle;
    /// Runs `task` repeatedly every `period` with non-overlapping `MissedTickBehavior::Delay`.
    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, task: F) -> TimerHandle;
    /// Runs `task` on every firing instant matching `schedule`, cancelling on fiber disposal.
    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle;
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
    if !is_context_live(ctx) {
      return TimerHandle(None);
    }
    let signal = ctx.fiber().signal();
    if signal.is_aborted() || !is_context_live(ctx) {
      return TimerHandle(None);
    }
    let state = Arc::new(CancelState::new(signal));
    let (task_state, guard_state) = (Arc::clone(&state), Arc::clone(&state));
    let task_ctx = ctx.clone();
    let body = build(ctx.clone(), Arc::clone(&state));
    let Ok(tracked) = ctx.fiber().task(async move {
      let mut exit_guard = ExitGuard { state: guard_state, completed_normally: false };
      let mut notified = pin!(task_state.notify.notified());
      notified.as_mut().enable();
      if task_state.is_cancelled() || !is_context_live(&task_ctx) {
        return;
      }
      let completed = {
        let mut aborted = pin!(task_state.signal.aborted());
        let mut body = pin!(body);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(false) } else { body.as_mut().poll(cx) }).await
      };
      exit_guard.completed_normally = completed && !task_state.is_cancelled();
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

  #[doc(hidden)]
  pub fn cron_with_clock<W: Fn() -> i64 + Send + 'static, F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    ctx: &Context, schedule: CronSchedule, wall_clock: W, mut task: F,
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
      while let Some(next_ms) = schedule.next_utc_millis_after(cursor_ms) {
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

  impl Timers for Context {
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      let start = Instant::now();
      spawn_scoped(self, |ctx, state| async move {
        let mut sleep = pin!(tokio::time::sleep_until(start));
        sleep_checked(&mut sleep, start, delay).await;
        if state.is_cancelled() || !is_context_live(&ctx) {
          return false;
        }
        run_guarded(&ctx, "timer after", move || task).await
      })
    }
    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, mut task: F) -> TimerHandle {
      let (period, mut next) = (period.max(MIN_INTERVAL), Instant::now());
      spawn_scoped(self, |ctx, state| async move {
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
    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle {
      cron_with_clock(self, schedule, || cordis_core::now_epoch_ms() as i64, task)
    }
  }

  /// Stateless `"std:timer"` service delegating to fiber-scoped Tokio timers.
  #[derive(Debug, Default, Clone, Copy)]
  pub struct TimerService;
  impl TimerService {
    /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
    pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
      ctx.after(delay, task)
    }
    /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
    pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
      ctx.every(period, task)
    }
    /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
    pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
      ctx.cron(schedule, task)
    }
  }
  impl Timers for Scoped<TimerService> {
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      self.caller().after(delay, task)
    }
    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, task: F) -> TimerHandle {
      self.caller().every(period, task)
    }
    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle {
      self.caller().cron(schedule, task)
    }
  }
  impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use runtime::cron_with_clock;
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{TimerHandle, TimerService, Timers};
