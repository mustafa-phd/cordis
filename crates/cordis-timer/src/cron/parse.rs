use super::{
  ALL_24_MASK, ALL_60_MASK, ALL_DAYS_WILD, ALL_MONTHS_MASK, CronError, CronFastPath, CronMasks, CronSchedule, DOM_LW, DOM_WILD, DOW_WILD, ExprText, FLAG_ALL_WILD, FLAG_DOM_SIMPLE, FLAG_DOW_ONLY,
  FLAG_EVERY_SEC, FLAG_SINGLE_TOD, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_D, YEAR_MAX, YEAR_MIN, valid_days,
};
#[cfg(feature = "cron-tz")]
use super::{CronTimeZone, DstPolicy};

const F_DOM: u8 = 3;
const F_MON: u8 = 4;
const F_DOW: u8 = 5;
const F_YEAR: u8 = 6;
const FIELD_NAMES: [&str; 7] = ["second", "minute", "hour", "day-of-month", "month", "day-of-week", "year"];

struct PresetSpec {
  masks: CronMasks,
  flags: u8,
}

impl PresetSpec {
  const fn new(second: u64, minute: u64, hour: u32, dom: [u32; 3], month: u16, dow: [u8; 2], flags: u8) -> Self {
    Self { masks: CronMasks { second, minute, hour, dom, month, dow, dow_nth: 0 }, flags }
  }
}

struct ParsedCron {
  masks: CronMasks,
  year: [u64; 3],
  flags: u8,
}

const fn compute_uniform_period(second: u64, minute: u64, hour: u32) -> u32 {
  let (mask, span, mul): (u64, u32, u32) = if hour == ALL_24_MASK && minute == ALL_60_MASK {
    (second, 60, 1)
  } else if hour == ALL_24_MASK && second.count_ones() == 1 {
    (minute, 60, 60)
  } else if second.count_ones() == 1 && minute.count_ones() == 1 {
    (hour as u64, 24, 3600)
  } else {
    return 0;
  };
  let count = mask.count_ones();
  ret_if!(count == 0 || !span.is_multiple_of(count), 0);
  ret_if!(count == 1, span * mul);
  let (step, first) = (span / count, mask.trailing_zeros());
  if first < step && (((mask << step) & ((1u64 << span) - 1)) | (1u64 << first)) == mask { step * mul } else { 0 }
}

#[inline(always)]
const fn uniform_recip(period: u32) -> u64 {
  match period {
    0 | 1 | 86_400 => 0,
    60 => (u64::MAX / 60).wrapping_add(1),
    300 => (u64::MAX / 300).wrapping_add(1),
    600 => (u64::MAX / 600).wrapping_add(1),
    900 => (u64::MAX / 900).wrapping_add(1),
    1_800 => (u64::MAX / 1_800).wrapping_add(1),
    3_600 => (u64::MAX / 3_600).wrapping_add(1),
    p => (u64::MAX / p as u64).wrapping_add(1),
  }
}

fn lookup_preset(p: &str) -> Option<PresetSpec> {
  let (name, vals) = match (p.as_bytes().first()?.to_ascii_lowercase(), p.len()) {
    (b'y', 6) => ("yearly", PresetSpec::new(1, 1, 1, [2, 0, 0], 2, [0, 0], DOW_WILD)),
    (b'a', 8) => ("annually", PresetSpec::new(1, 1, 1, [2, 0, 0], 2, [0, 0], DOW_WILD)),
    (b'm', 7) => ("monthly", PresetSpec::new(1, 1, 1, [2, 0, 0], ALL_MONTHS_MASK, [0, 0], DOW_WILD)),
    (b'w', 6) => ("weekly", PresetSpec::new(1, 1, 1, [0; 3], ALL_MONTHS_MASK, [1, 0], DOM_WILD)),
    (b'd', 5) => ("daily", PresetSpec::new(1, 1, 1, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    (b'm', 8) => ("midnight", PresetSpec::new(1, 1, 1, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    (b'h', 6) => ("hourly", PresetSpec::new(1, 1, ALL_24_MASK, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    _ => return None,
  };
  name.eq_ignore_ascii_case(p).then_some(vals)
}

#[inline]
fn split_cron_fields(expanded: &str) -> Result<(bool, [&str; 6], Option<&str>), CronError> {
  let (bytes, mut fields, mut count, mut i) = (expanded.as_bytes(), [""; 7], 0usize, 0usize);
  while i < bytes.len() {
    let b = bytes[i];
    if b == b' ' || b.is_ascii_whitespace() {
      i += 1;
      continue;
    }
    ret_if!(b >= 0x80, split_cron_fields_unicode(expanded));
    let start = i;
    i += 1;
    while i < bytes.len() && bytes[i] != b' ' && !bytes[i].is_ascii_whitespace() {
      ret_if!(bytes[i] >= 0x80, split_cron_fields_unicode(expanded));
      i += 1;
    }
    if count < 7 {
      fields[count] = &expanded[start..i];
    }
    count += 1;
  }
  match count {
    5 => Ok((true, ["0", fields[0], fields[1], fields[2], fields[3], fields[4]], None)),
    6 => Ok((false, [fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]], None)),
    7 => Ok((false, [fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]], Some(fields[6]))),
    _ => Err(CronError(format!("expected 5, 6, or 7 cron fields, found {count}"))),
  }
}

#[cold]
fn split_cron_fields_unicode(expanded: &str) -> Result<(bool, [&str; 6], Option<&str>), CronError> {
  let mut it = expanded.split_whitespace();
  match std::array::from_fn::<_, 8, _>(|_| it.next()) {
    [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _, _] => Ok((true, ["0", m, h, d, mo, dw], None)),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => Ok((false, [s, m, h, d, mo, dw], None)),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), Some(yr), None] => Ok((false, [s, m, h, d, mo, dw], Some(yr))),
    _ => Err(CronError(format!("expected 5, 6, or 7 cron fields, found {}", expanded.split_whitespace().count()))),
  }
}

impl CronSchedule {
  pub fn parse(expr: &str) -> Result<Self, CronError> {
    ensure!(expr.len() <= MAX_CRON_EXPR_BYTES, CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
    let trimmed = expr.trim();
    ensure!(!trimmed.is_empty(), CronError("cron expression is empty".into()));
    let ParsedCron { masks, year, mut flags } = if let Some(p) = trimmed.strip_prefix('@') {
      let preset = lookup_preset(p).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?;
      ParsedCron { masks: preset.masks, year: [0u64; 3], flags: preset.flags }
    } else {
      let (five, [s, m, h, d, mo, dw], yr) = split_cron_fields(trimmed)?;
      let (second, minute, hour, month) = (if five { 1 } else { parse_mask(s, 0, 0, 59)? }, parse_mask(m, 1, 0, 59)?, parse_mask(h, 2, 0, 23)? as u32, parse_mask(mo, F_MON, 1, 12)? as u16);
      let ((dom, dom_flags), (dow, dow_nth, dow_flags)) = (parse_dom(d)?, parse_dow(dw)?);
      let year = yr.map_or(Ok([0u64; 3]), parse_year)?;
      let flags = dom_flags | dow_flags;
      ensure!(
        !(flags & DOM_WILD == 0 && flags & DOW_WILD != 0 && (month & 0x15AA) == 0)
          || MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0)),
        CronError("cron month and day-of-month combination can never occur".into())
      );
      ParsedCron { masks: CronMasks { second, minute, hour, dom, month, dow, dow_nth }, year, flags }
    };
    let year_wild = year == [0; 3];
    let mut uniform_period = compute_uniform_period(masks.second, masks.minute, masks.hour);
    if year_wild && masks.month == ALL_MONTHS_MASK && (flags & ALL_DAYS_WILD) == ALL_DAYS_WILD {
      flags |= FLAG_ALL_WILD;
      if masks.second == ALL_60_MASK && masks.minute == ALL_60_MASK && masks.hour == ALL_24_MASK {
        (flags, uniform_period) = (flags | FLAG_EVERY_SEC, 1);
      }
    } else if year_wild && masks.month == ALL_MONTHS_MASK && (flags & DOM_WILD) != 0 && (flags & DOW_WILD) == 0 && masks.dow_nth == 0 && masks.dow[1] == 0 && (masks.dow[0] & 0x7F) != 0 {
      flags |= FLAG_DOW_ONLY;
    }
    flags |= (u8::from((flags & DOM_WILD) == 0 && (flags & DOW_WILD) != 0 && (flags & DOM_LW) == 0 && masks.dom[1] == 0 && masks.dom[2] == 0) * FLAG_DOM_SIMPLE)
      | (u8::from(masks.second.count_ones() == 1 && masks.minute.count_ones() == 1 && masks.hour.count_ones() == 1) * FLAG_SINGLE_TOD);
    let (first_sec, first_min, first_hour) = (masks.second.trailing_zeros() as u8, masks.minute.trailing_zeros() as u8, masks.hour.trailing_zeros() as u8);
    let first_ms = u32::from(first_min) * 60 + u32::from(first_sec);
    let uniform_recip = uniform_recip(uniform_period);
    Ok(Self {
      m: masks,
      year,
      f: CronFastPath { uniform_recip, first_sod: u32::from(first_hour) * 3600 + first_ms, first_ms, uniform_period, flags, first_sec },
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: 0,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::default(),
      expression: ExprText::new(trimmed),
    })
  }
}

const fn pack3(b: [u8; 3]) -> u32 {
  u32::from_le_bytes([b[0], b[1], b[2], 0])
}

#[inline(always)]
const fn try_parse_small_uint(bytes: &[u8]) -> Option<u32> {
  match bytes {
    [a @ b'0'..=b'9'] => Some((*a - b'0') as u32),
    [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Some((*a - b'0') as u32 * 10 + (*b - b'0') as u32),
    _ => None,
  }
}

fn lookup_abbr(bytes: &[u8], is_dow: bool) -> Option<u32> {
  let &[a, b, c] = bytes else { return None };
  ret_if!(!(a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && c.is_ascii_alphabetic()), None);
  let k = pack3([a | 0x20, b | 0x20, c | 0x20]);
  const DOW: [u32; 7] = [pack3(*b"sun"), pack3(*b"mon"), pack3(*b"tue"), pack3(*b"wed"), pack3(*b"thu"), pack3(*b"fri"), pack3(*b"sat")];
  const MON: [u32; 12] =
    [pack3(*b"jan"), pack3(*b"feb"), pack3(*b"mar"), pack3(*b"apr"), pack3(*b"may"), pack3(*b"jun"), pack3(*b"jul"), pack3(*b"aug"), pack3(*b"sep"), pack3(*b"oct"), pack3(*b"nov"), pack3(*b"dec")];
  let (tbl, base): (&[u32], u32) = if is_dow { (&DOW, 0) } else { (&MON, 1) };
  tbl.iter().position(|&x| x == k).map(|i| i as u32 + base)
}

fn for_each_item(raw: &str, field: u8, mut f: impl FnMut(&str) -> Result<(), CronError>) -> Result<(), CronError> {
  if !raw.as_bytes().contains(&b',') {
    ensure!(!raw.is_empty(), CronError(format!("empty segment in {} field", FIELD_NAMES[field as usize])));
    return f(raw);
  }
  for (idx, item) in raw.split(',').enumerate() {
    ensure!(idx < MAX_CRON_FIELD_SEGMENTS, CronError(format!("too many segments in {} field (max {MAX_CRON_FIELD_SEGMENTS})", FIELD_NAMES[field as usize])));
    ensure!(!item.is_empty(), CronError(format!("empty segment in {} field", FIELD_NAMES[field as usize])));
    f(item)?;
  }
  Ok(())
}

#[inline(always)]
fn try_parse_simple_mask(bytes: &[u8], field: u8, min: u32, max: u32) -> Option<u64> {
  let is_dow = field == F_DOW;
  if let Some(v) = try_parse_small_uint(bytes).filter(|&v| v >= min && v <= max) {
    return Some(1u64 << if is_dow { v % 7 } else { v });
  }
  if let [b'*', b'/', rest @ ..] = bytes
    && let Some(step) = try_parse_small_uint(rest).filter(|&s| s > 0)
  {
    let (cmax, mut mask, mut v) = (if is_dow { 6 } else { max }, 0u64, min);
    while v <= cmax {
      (mask, v) = (mask | (1u64 << v), v + step);
    }
    return Some(mask);
  }
  let pos = bytes.iter().position(|&b| b == b'-' || b == b',')?;
  let (l, r) = (&bytes[..pos], &bytes[pos + 1..]);
  if bytes[pos] == b'-' {
    let (a, b) = match (try_parse_small_uint(l), try_parse_small_uint(r)) {
      (Some(a), Some(b)) => (a, b),
      _ if is_dow => (lookup_abbr(l, true)?, lookup_abbr(r, true)?),
      _ => return None,
    };
    let cmax = if is_dow { 6 } else { max };
    (a >= min && b >= min && a <= cmax && b <= cmax && a <= b).then(|| ((1u64 << (b - a + 1)) - 1) << a)
  } else {
    let (a, b) = (try_parse_small_uint(l)?, try_parse_small_uint(r)?);
    (a >= min && b >= min && a <= max && b <= max).then(|| (1u64 << if is_dow { a % 7 } else { a }) | (1u64 << if is_dow { b % 7 } else { b }))
  }
}

fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 3], DOM_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOM, 1, 31) {
    return Ok(([m as u32, 0, 0], 0));
  }
  let (mut dom, mut flags) = ([0u32; 3], 0u8);
  for_each_item(raw, F_DOM, |item| {
    let _: () = match item.as_bytes() {
      [b'L' | b'l'] => dom[1] |= 1,
      [b'L' | b'l', b'W' | b'w'] => flags |= DOM_LW,
      [b'L' | b'l', b'-', _, ..] => dom[1] |= 1u32 << parse_range(&item[2..], F_DOM, item, 1, 30, "day-of-month L offset")?,
      [.., b'W' | b'w'] => dom[2] |= 1u32 << parse_range(&item[..item.len() - 1], F_DOM, item, 1, 31, "day-of-month")?,
      b => dom[0] |= try_parse_simple_mask(b, F_DOM, 1, 31).map_or_else(|| parse_mask_item(item, F_DOM, 1, 31), Ok)? as u32,
    };
    Ok(())
  })?;
  Ok((dom, flags))
}

fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 2], 0, DOW_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOW, 0, 7) {
    return Ok(([m as u8, 0], 0, 0));
  }
  let (mut dow, mut nth) = ([0u8; 2], 0u64);
  for_each_item(raw, F_DOW, |item| {
    if let Some((l, r)) = item.split_once('#') {
      ensure!(!l.is_empty() && !r.is_empty() && !r.contains('#'), invalid_tok(item, F_DOW));
      nth |= 1u64 << ((parse_range(r, F_DOW, item, 1, 5, "day-of-week # occurrence")? - 1) * 7 + (parse_val(l, F_DOW, 0, 7)? % 7));
    } else if matches!(item.as_bytes(), [_, .., b'L' | b'l']) {
      dow[1] |= 1u8 << (parse_val(&item[..item.len() - 1], F_DOW, 0, 7)? % 7);
    } else {
      dow[0] |= parse_mask_item(item, F_DOW, 0, 7)? as u8;
    }
    Ok(())
  })?;
  Ok((dow, nth, 0))
}

fn parse_mask(raw: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let bytes = raw.as_bytes();
  ret_if!(bytes == b"*", Ok(((1u64 << (max - min + 1)) - 1) << min));
  if let Some(m) = try_parse_simple_mask(bytes, field, min, max) {
    return Ok(m);
  }
  let mut mask = 0u64;
  for_each_item(raw, field, |it| parse_mask_item(it, field, min, max).map(|m| mask |= m))?;
  Ok(mask)
}

fn parse_item_range_step(item: &str, field: u8, min: u32, max: u32, cmax: u32) -> Result<(u32, u32, u32), CronError> {
  let (base, step) = match item.split_once('/') {
    Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => {
      let s = parse_u32(r, field, item)?;
      ensure!(s > 0, CronError(format!("step value must be > 0 in {} field", FIELD_NAMES[field as usize])));
      (l, Some(s))
    }
    Some(_) => return Err(invalid_tok(item, field)),
    None => (item, None),
  };
  let (start, end) = match base.split_once('-') {
    None if base == "*" => (min, cmax),
    Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?),
    Some(_) => return Err(invalid_tok(item, field)),
    None => {
      let a = parse_val(base, field, min, max)?;
      (a, if step.is_none() || (field == F_DOW && a == 7) { a } else { cmax })
    }
  };
  Ok((start, end, step.unwrap_or(1)))
}

fn parse_mask_item(item: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let (is_dow, cmax) = (field == F_DOW, if field == F_DOW { 6 } else { max });
  let (start, end, step) = parse_item_range_step(item, field, min, max, cmax)?;
  ret_if!(step == 1 && start <= end, Ok(if is_dow && end == 7 { (if start < 7 { ((1u64 << (7 - start)) - 1) << start } else { 0 }) | 1 } else { ((1u64 << (end - start + 1)) - 1) << start }));
  let (mut mask, mut off) = (0u64, 0u32);
  let first_len = if start <= end { end - start + 1 } else { cmax.saturating_add(1).saturating_sub(start) };
  let total = if start <= end { first_len } else { first_len + (end - min + 1) };
  while off < total {
    let v = if off < first_len { start + off } else { min + (off - first_len) };
    mask |= 1u64 << if is_dow { v % 7 } else { v };
    let Some(n) = off.checked_add(step) else { break };
    off = n;
  }
  Ok(mask)
}

fn invalid_tok(tok: &str, field: u8) -> CronError {
  CronError(format!("invalid token '{tok}' in {} field", FIELD_NAMES[field as usize]))
}

fn parse_val(tok: &str, field: u8, min: u32, max: u32) -> Result<u32, CronError> {
  matches!(field, F_DOW | F_MON).then(|| lookup_abbr(tok.as_bytes(), field == F_DOW)).flatten().map_or_else(|| parse_range(tok, field, tok, min, max, FIELD_NAMES[field as usize]), Ok)
}

fn parse_range(s: &str, field: u8, full: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
  let v = parse_u32(s, field, full)?;
  (v >= min && v <= max).then_some(v).ok_or_else(|| CronError(format!("value {v} out of range for {label} ({min}..={max})")))
}

fn parse_year(raw: &str) -> Result<[u64; 3], CronError> {
  ret_if!(raw == "*", Ok([0; 3]));
  let mut mask = [0u64; 3];
  for_each_item(raw, F_YEAR, |item| {
    let (start, end, step) = parse_item_range_step(item, F_YEAR, YEAR_MIN, YEAR_MAX, YEAR_MAX)?;
    ensure!(start <= end, CronError(format!("year range {start}-{end} cannot wrap around")));
    let mut y = start;
    while y <= end {
      let bit = (y - YEAR_MIN) as usize;
      mask[bit >> 6] |= 1u64 << (bit & 63);
      let Some(ny) = y.checked_add(step) else { break };
      y = ny;
    }
    Ok(())
  })?;
  Ok(mask)
}

fn parse_u32(s: &str, field: u8, full: &str) -> Result<u32, CronError> {
  (!s.starts_with('+')).then(|| s.parse::<u32>().ok()).flatten().ok_or_else(|| invalid_tok(full, field))
}
