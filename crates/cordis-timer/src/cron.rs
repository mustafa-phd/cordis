//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

const SECS_PER_DAY: i64 = 86_400;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronError(String);

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CronError {}

fn err(msg: impl Into<String>) -> CronError {
    CronError(msg.into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSchedule {
    expression: String,
    second: u64,
    minute: u64,
    hour: u32,
    day_of_month: u32,
    month: u16,
    day_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
    utc_offset_secs: i32,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, CronError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(err("cron expression is empty"));
        }
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 0 1 1 *",
            "@monthly" => "0 0 0 1 * *",
            "@weekly" => "0 0 0 * * 0",
            "@daily" | "@midnight" => "0 0 0 * * *",
            "@hourly" => "0 0 * * * *",
            _ if trimmed.starts_with('@') => {
                return Err(err(format!("unknown cron preset: {trimmed}")));
            }
            _ => trimmed,
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        let [s, m, h, d, mo, dw] = match parts.as_slice() {
            [m, h, d, mo, dw] => ["0", *m, *h, *d, *mo, *dw],
            [s, m, h, d, mo, dw] => [*s, *m, *h, *d, *mo, *dw],
            _ => {
                return Err(err(format!(
                    "expected 5 or 6 cron fields, found {}",
                    parts.len()
                )));
            }
        };
        let second = parse_mask(s, "second", 0, 59)?;
        let minute = parse_mask(m, "minute", 0, 59)?;
        let hour = parse_mask(h, "hour", 0, 23)? as u32;
        let day_of_month = parse_mask(d, "day-of-month", 1, 31)? as u32;
        let month = parse_mask(mo, "month", 1, 12)? as u16;
        let day_of_week = parse_mask(dw, "day-of-week", 0, 7)? as u8;
        let (dom_wildcard, dow_wildcard) = (d == "*", dw == "*");
        const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let valid = MAX_D.iter().enumerate().any(|(i, &md)| {
            (month & (1 << (i + 1))) != 0 && (day_of_month & (((1u64 << (md + 1)) - 2) as u32)) != 0
        });
        if !dom_wildcard && !valid {
            return Err(err(
                "cron month and day-of-month combination can never occur",
            ));
        }
        Ok(Self {
            expression: trimmed.to_owned(),
            second,
            minute,
            hour,
            day_of_month,
            month,
            day_of_week,
            dom_wildcard,
            dow_wildcard,
            utc_offset_secs: 0,
        })
    }

    pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
        Self::parse(expr)?.with_utc_offset(utc_offset_secs)
    }

    pub fn with_utc_offset(mut self, utc_offset_secs: i32) -> Result<Self, CronError> {
        if !(MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&utc_offset_secs) {
            return Err(err(format!(
                "UTC offset {utc_offset_secs}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})"
            )));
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
        let start = after_unix_secs.checked_add(1)?.checked_add(off)?;
        let (fs, fm, fh) = (
            next_bit(self.second, 0)?,
            next_bit(self.minute, 0)?,
            next_bit(self.hour.into(), 0)?,
        );
        let days = start.div_euclid(SECS_PER_DAY);
        let sod = start.rem_euclid(SECS_PER_DAY) as u32;
        let (y0, mon, dom) = civil_from_days(days);
        let mut search = days;
        if (self.month & (1 << mon)) != 0 && (self.day_mask(y0, mon) & (1 << dom)) != 0 {
            let (h, m, s) = (
                (sod / 3600) as u8,
                ((sod % 3600) / 60) as u8,
                (sod % 60) as u8,
            );
            let h_ok = (self.hour & (1 << h)) != 0;
            let same = if h_ok
                && (self.minute & (1 << m)) != 0
                && let Some(ns) = next_bit(self.second, s)
            {
                Some((h, m, ns))
            } else if h_ok && let Some(nm) = next_bit(self.minute, m + 1) {
                Some((h, nm, fs))
            } else {
                next_bit(self.hour.into(), h + 1).map(|nh| (nh, fm, fs))
            };
            if let Some((nh, nm, ns)) = same {
                return compose_secs(days, nh, nm, ns)?.checked_sub(off);
            }
            search = days.checked_add(1)?;
        }
        let (sy, sm, sd) = civil_from_days(search);
        for y in sy..=sy.saturating_add(8) {
            let mut mc = if y == sy { sm } else { 1 };
            while let Some(mo) = next_bit(self.month.into(), mc) {
                let dc = if y == sy && mo == sm { sd } else { 1 };
                if let Some(d) = next_bit(self.day_mask(y, mo).into(), dc) {
                    return compose_secs(days_from_civil(y, mo, d), fh, fm, fs)?.checked_sub(off);
                }
                mc = mo + 1;
            }
        }
        None
    }

    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
        self.next_utc_secs_after(after_unix_millis.div_euclid(1_000))?
            .checked_mul(1_000)
    }

    fn day_mask(&self, y: i32, m: u8) -> u32 {
        let valid = ((1u64 << (u32::from(days_in_month(y, m)) + 1)) - 2) as u32;
        if self.dow_wildcard {
            return if self.dom_wildcard {
                valid
            } else {
                self.day_of_month & valid
            };
        }
        let first = ((days_from_civil(y, m, 1) + 4).rem_euclid(7)) as u8;
        let dw = self.day_of_week & 0x7F;
        let r = u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F);
        let dow_dom = ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid;
        if self.dom_wildcard {
            dow_dom
        } else {
            (self.day_of_month | dow_dom) & valid
        }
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

fn parse_mask(raw: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let (is_dow, mut mask) = (field == "day-of-week", 0u64);
    let cmax = if is_dow { 6 } else { max };
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(err(format!("empty segment in {field} field")));
        }
        let bad = || err(format!("invalid token '{item}' in {field} field"));
        let (base, step) = match item.split_once('/') {
            Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => {
                let s = parse_u32(r, field, item)?;
                if s == 0 {
                    return Err(err(format!("step value must be > 0 in {field} field")));
                }
                (l, Some(s))
            }
            Some(_) => return Err(bad()),
            None => (item, None),
        };
        let (start, end) = if base == "*" {
            (min, cmax)
        } else if let Some((a, b)) = base.split_once('-') {
            if a.is_empty() || b.is_empty() || b.contains('-') {
                return Err(bad());
            }
            let (a, b) = (
                parse_val(a, field, min, max)?,
                parse_val(b, field, min, max)?,
            );
            if a > b {
                return Err(err(format!("invalid range {a}-{b} in {field} field")));
            }
            (a, b)
        } else {
            let a = parse_val(base, field, min, max)?;
            (
                a,
                if step.is_none() {
                    a
                } else if is_dow && a == 7 {
                    7
                } else {
                    cmax
                },
            )
        };
        let (step, mut v) = (step.unwrap_or(1), start);
        while v <= end {
            mask |= 1u64 << if is_dow && v == 7 { 0 } else { v };
            let Some(n) = v.checked_add(step) else { break };
            v = n;
        }
    }
    Ok(mask)
}

fn parse_val(tok: &str, field: &str, min: u32, max: u32) -> Result<u32, CronError> {
    if let [a, b, c] = tok.as_bytes() {
        let up = [
            a.to_ascii_uppercase(),
            b.to_ascii_uppercase(),
            c.to_ascii_uppercase(),
        ];
        let named = match (field, &up) {
            ("month", b"JAN") => Some(1),
            ("month", b"FEB") => Some(2),
            ("month", b"MAR") => Some(3),
            ("month", b"APR") => Some(4),
            ("month", b"MAY") => Some(5),
            ("month", b"JUN") => Some(6),
            ("month", b"JUL") => Some(7),
            ("month", b"AUG") => Some(8),
            ("month", b"SEP") => Some(9),
            ("month", b"OCT") => Some(10),
            ("month", b"NOV") => Some(11),
            ("month", b"DEC") => Some(12),
            ("day-of-week", b"SUN") => Some(0),
            ("day-of-week", b"MON") => Some(1),
            ("day-of-week", b"TUE") => Some(2),
            ("day-of-week", b"WED") => Some(3),
            ("day-of-week", b"THU") => Some(4),
            ("day-of-week", b"FRI") => Some(5),
            ("day-of-week", b"SAT") => Some(6),
            _ => None,
        };
        if let Some(v) = named {
            return Ok(v);
        }
    }
    let v = parse_u32(tok, field, tok)?;
    if !(min..=max).contains(&v) {
        return Err(err(format!(
            "value {v} out of range for {field} ({min}..={max})"
        )));
    }
    Ok(v)
}

fn parse_u32(s: &str, field: &str, full: &str) -> Result<u32, CronError> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
        .ok_or_else(|| err(format!("invalid token '{full}' in {field} field")))
}

#[inline]
fn next_bit(mask: u64, from: u8) -> Option<u8> {
    let s = if from < 64 { mask >> from } else { 0 };
    (s != 0).then(|| from + s.trailing_zeros() as u8)
}

#[inline]
fn compose_secs(days: i64, h: u8, m: u8, s: u8) -> Option<i64> {
    days.checked_mul(SECS_PER_DAY)?
        .checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
}

#[inline]
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    (((yoe as i64 + era * 400) + i64::from(m <= 2)) as i32, m, d)
}

#[inline]
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let (m, d) = (u64::from(month), u64::from(day));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
}

#[inline]
const fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}
