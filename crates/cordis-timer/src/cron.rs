//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const SECS_PER_DAY: i64 = 86_400;
const MILLIS_PER_SEC: i64 = 1_000;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CronField {
    Second,
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

impl fmt::Display for CronField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::DayOfMonth => "day-of-month",
            Self::Month => "month",
            Self::DayOfWeek => "day-of-week",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CronError {
    EmptyExpression,
    UnknownPreset(String),
    InvalidFieldCount {
        found: usize,
    },
    EmptyField {
        field: CronField,
    },
    InvalidToken {
        field: CronField,
        token: String,
    },
    ValueOutOfRange {
        field: CronField,
        value: u32,
        min: u32,
        max: u32,
    },
    InvalidRange {
        field: CronField,
        start: u32,
        end: u32,
    },
    ZeroStep {
        field: CronField,
    },
    ImpossibleDate,
    UtcOffsetOutOfRange {
        offset_secs: i32,
        min: i32,
        max: i32,
    },
}

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyExpression => f.write_str("cron expression is empty"),
            Self::UnknownPreset(p) => write!(f, "unknown cron preset: {p}"),
            Self::InvalidFieldCount { found } => {
                write!(f, "expected 5 or 6 cron fields, found {found}")
            }
            Self::EmptyField { field } => write!(f, "empty segment in {field} field"),
            Self::InvalidToken { field, token } => {
                write!(f, "invalid token '{token}' in {field} field")
            }
            Self::ValueOutOfRange {
                field,
                value,
                min,
                max,
            } => {
                write!(f, "value {value} out of range for {field} ({min}..={max})")
            }
            Self::InvalidRange { field, start, end } => {
                write!(f, "invalid range {start}-{end} in {field} field")
            }
            Self::ZeroStep { field } => write!(f, "step value must be > 0 in {field} field"),
            Self::ImpossibleDate => {
                f.write_str("cron month and day-of-month combination can never occur")
            }
            Self::UtcOffsetOutOfRange {
                offset_secs,
                min,
                max,
            } => {
                write!(f, "UTC offset {offset_secs}s out of range ({min}..={max})")
            }
        }
    }
}

impl std::error::Error for CronError {}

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
            return Err(CronError::EmptyExpression);
        }
        let expanded = if trimmed.starts_with('@') {
            match trimmed.to_ascii_lowercase().as_str() {
                "@yearly" | "@annually" => "0 0 0 1 1 *",
                "@monthly" => "0 0 0 1 * *",
                "@weekly" => "0 0 0 * * 0",
                "@daily" | "@midnight" => "0 0 0 * * *",
                "@hourly" => "0 0 * * * *",
                _ => return Err(CronError::UnknownPreset(trimmed.to_owned())),
            }
        } else {
            trimmed
        };

        let parts: Vec<&str> = expanded.split_whitespace().collect();
        let (sec, min, hour, dom, mon, dow) = match parts.as_slice() {
            [m, h, d, mo, dw] => ("0", *m, *h, *d, *mo, *dw),
            [s, m, h, d, mo, dw] => (*s, *m, *h, *d, *mo, *dw),
            _ => return Err(CronError::InvalidFieldCount { found: parts.len() }),
        };

        let second = parse_mask(sec, CronField::Second, 0, 59)?;
        let minute = parse_mask(min, CronField::Minute, 0, 59)?;
        let hour = parse_mask(hour, CronField::Hour, 0, 23)? as u32;
        let day_of_month = parse_mask(dom, CronField::DayOfMonth, 1, 31)? as u32;
        let month = parse_mask(mon, CronField::Month, 1, 12)? as u16;
        let day_of_week = parse_mask(dow, CronField::DayOfWeek, 0, 7)? as u8;
        let (dom_wildcard, dow_wildcard) = (dom == "*", dow == "*");

        if !dom_wildcard && !has_valid_month_dom(month, day_of_month) {
            return Err(CronError::ImpossibleDate);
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
            return Err(CronError::UtcOffsetOutOfRange {
                offset_secs: utc_offset_secs,
                min: MIN_UTC_OFFSET_SECS,
                max: MAX_UTC_OFFSET_SECS,
            });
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

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    pub fn matches_utc_secs(&self, unix_secs: i64) -> bool {
        let Some(local) = unix_secs.checked_add(i64::from(self.utc_offset_secs)) else {
            return false;
        };
        let days = local.div_euclid(SECS_PER_DAY);
        let sod = local.rem_euclid(SECS_PER_DAY) as u32;
        if (self.second & (1u64 << (sod % 60))) == 0
            || (self.minute & (1u64 << ((sod % 3600) / 60))) == 0
            || (self.hour & (1u32 << (sod / 3600))) == 0
        {
            return false;
        }
        let (_, m, d) = civil_from_days(days);
        (self.month & (1u16 << m)) != 0 && self.matches_day(d, ((days + 4).rem_euclid(7)) as u8)
    }

    pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
        let offset = i64::from(self.utc_offset_secs);
        let start = after_unix_secs.checked_add(1)?.checked_add(offset)?;
        let (fs, fm, fh) = (
            next_bit(self.second, 0)?,
            next_bit(self.minute, 0)?,
            next_bit(u64::from(self.hour), 0)?,
        );
        let days = start.div_euclid(SECS_PER_DAY);
        let sod = start.rem_euclid(SECS_PER_DAY) as u32;
        let (h, m, s) = (
            (sod / 3600) as u8,
            ((sod % 3600) / 60) as u8,
            (sod % 60) as u8,
        );
        let (_, mon, dom) = civil_from_days(days);
        let dow = ((days + 4).rem_euclid(7)) as u8;

        let search_days = if (self.month & (1u16 << mon)) != 0 && self.matches_day(dom, dow) {
            if let Some((nh, nm, ns)) = self.next_same_day(h, m, s, fm, fs) {
                return compose_secs(days, nh, nm, ns)?.checked_sub(offset);
            }
            days.checked_add(1)?
        } else {
            days
        };

        let (sy, sm, sd) = civil_from_days(search_days);
        for y in sy..=sy.saturating_add(8) {
            let mut mc = if y == sy { sm } else { 1 };
            while let Some(mo) = next_bit(u64::from(self.month), mc) {
                let dc = if y == sy && mo == sm { sd } else { 1 };
                if let Some(d) = next_bit(u64::from(self.day_mask(y, mo)), dc) {
                    return compose_secs(days_from_civil(y, mo, d), fh, fm, fs)?
                        .checked_sub(offset);
                }
                mc = mo + 1;
            }
        }
        None
    }

    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
        self.next_utc_secs_after(after_unix_millis.div_euclid(MILLIS_PER_SEC))?
            .checked_mul(MILLIS_PER_SEC)
    }

    fn matches_day(&self, dom: u8, dow: u8) -> bool {
        let dm = (self.day_of_month & (1u32 << dom)) != 0;
        let dw = (self.day_of_week & (1u8 << dow)) != 0;
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (true, false) => dw,
            (false, true) => dm,
            (false, false) => dm || dw,
        }
    }

    fn next_same_day(&self, h: u8, m: u8, s: u8, fm: u8, fs: u8) -> Option<(u8, u8, u8)> {
        if (self.hour & (1u32 << h)) != 0 {
            if (self.minute & (1u64 << m)) != 0
                && let Some(ns) = next_bit(self.second, s)
            {
                return Some((h, m, ns));
            }
            if let Some(nm) = next_bit(self.minute, m + 1) {
                return Some((h, nm, fs));
            }
        }
        Some((next_bit(u64::from(self.hour), h + 1)?, fm, fs))
    }

    fn day_mask(&self, y: i32, m: u8) -> u32 {
        let dim = days_in_month(y, m);
        let valid = ((1u64 << (u32::from(dim) + 1)) - 2) as u32;
        if self.dom_wildcard && self.dow_wildcard {
            return valid;
        }
        if !self.dom_wildcard && self.dow_wildcard {
            return self.day_of_month & valid;
        }
        let first_dow = ((days_from_civil(y, m, 1) + 4).rem_euclid(7)) as u8;
        let dw = self.day_of_week & 0x7F;
        let r = u32::from(((dw >> first_dow) | (dw << (7 - first_dow))) & 0x7F);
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

fn parse_mask(raw: &str, field: CronField, min: u32, max: u32) -> Result<u64, CronError> {
    let mut mask = 0u64;
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(CronError::EmptyField { field });
        }
        let (base, step) = if let Some((lhs, rhs)) = item.split_once('/') {
            if lhs.is_empty() || rhs.is_empty() || rhs.contains('/') {
                return Err(CronError::InvalidToken {
                    field,
                    token: item.into(),
                });
            }
            let s = parse_u32(rhs, field, item)?;
            if s == 0 {
                return Err(CronError::ZeroStep { field });
            }
            (lhs, Some(s))
        } else {
            (item, None)
        };
        let cmax = if field == CronField::DayOfWeek {
            6
        } else {
            max
        };
        let (start, end) = if base == "*" {
            (min, cmax)
        } else if let Some((a, b)) = base.split_once('-') {
            if a.is_empty() || b.is_empty() || b.contains('-') {
                return Err(CronError::InvalidToken {
                    field,
                    token: item.into(),
                });
            }
            let (a, b) = (
                parse_val(a, field, min, max)?,
                parse_val(b, field, min, max)?,
            );
            if a > b {
                return Err(CronError::InvalidRange {
                    field,
                    start: a,
                    end: b,
                });
            }
            (a, b)
        } else {
            let a = parse_val(base, field, min, max)?;
            if step.is_some() {
                (
                    a,
                    if field == CronField::DayOfWeek && a == 7 {
                        7
                    } else {
                        cmax
                    },
                )
            } else {
                (a, a)
            }
        };
        let step = step.unwrap_or(1);
        let mut v = start;
        while v <= end {
            let bit = if field == CronField::DayOfWeek && v == 7 {
                0
            } else {
                v
            };
            mask |= 1u64 << bit;
            match v.checked_add(step) {
                Some(n) => v = n,
                None => break,
            }
        }
    }
    Ok(mask)
}

fn parse_val(tok: &str, field: CronField, min: u32, max: u32) -> Result<u32, CronError> {
    if tok.len() == 3 && tok.is_ascii() {
        let up = tok.to_ascii_uppercase();
        let named = match field {
            CronField::Month => [
                "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
            ]
            .iter()
            .position(|&n| n == up)
            .map(|i| i as u32 + 1),
            CronField::DayOfWeek => ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"]
                .iter()
                .position(|&n| n == up)
                .map(|i| i as u32),
            _ => None,
        };
        if let Some(v) = named {
            return Ok(v);
        }
    }
    let v = parse_u32(tok, field, tok)?;
    if v < min || v > max {
        return Err(CronError::ValueOutOfRange {
            field,
            value: v,
            min,
            max,
        });
    }
    Ok(v)
}

fn parse_u32(s: &str, field: CronField, full: &str) -> Result<u32, CronError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CronError::InvalidToken {
            field,
            token: full.into(),
        });
    }
    s.parse::<u32>().map_err(|_| CronError::InvalidToken {
        field,
        token: full.into(),
    })
}

fn has_valid_month_dom(month_mask: u16, dom_mask: u32) -> bool {
    const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    MAX_D.iter().enumerate().any(|(i, &md)| {
        (month_mask & (1u16 << (i + 1))) != 0
            && (dom_mask & (((1u64 << (u32::from(md) + 1)) - 2) as u32)) != 0
    })
}

#[inline]
fn next_bit(mask: u64, from: u8) -> Option<u8> {
    if from >= 64 {
        return None;
    }
    let s = mask >> from;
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
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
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
