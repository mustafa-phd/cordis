//! Zero-dependency bitmask cron expression parser and O(1) UTC next-run calculator.
//!
//! Supports:
//! - Standard 5-field expressions: `minute hour day-of-month month day-of-week` (seconds fixed to `0`)
//! - 6-field expressions with leading seconds: `second minute hour day-of-month month day-of-week`
//! - Preset aliases: `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight`, `@hourly`
//! - Wildcards (`*`), single values, ranges (`a-b`), lists (`a,b,c`), steps (`*/n`, `a-b/n`, `a/n`)
//! - Sunday as `0` or `7`, and standard 3-letter month (`JAN`..`DEC`) and weekday (`SUN`..`SAT`) names
//! - Standard Vixie cron day-of-month / day-of-week semantics
//!
//! Compiles cleanly on both native targets and `wasm32-unknown-unknown` with `#![forbid(unsafe_code)]`.

use std::fmt;
use std::str::FromStr;

#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const SECS_PER_DAY: i64 = 86_400;
const MILLIS_PER_SEC: i64 = 1_000;

/// Minimum supported fixed UTC offset in seconds (`-12:00`).
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
/// Maximum supported fixed UTC offset in seconds (`+14:00`).
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;

/// A field position within a cron expression.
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
        match self {
            Self::Second => f.write_str("second"),
            Self::Minute => f.write_str("minute"),
            Self::Hour => f.write_str("hour"),
            Self::DayOfMonth => f.write_str("day-of-month"),
            Self::Month => f.write_str("month"),
            Self::DayOfWeek => f.write_str("day-of-week"),
        }
    }
}

/// Structured, `serde`-serializable error returned when parsing an invalid cron expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CronError {
    /// The input expression was empty or whitespace-only.
    EmptyExpression,
    /// An `@`-prefixed preset alias was not recognized.
    UnknownPreset(String),
    /// The expression did not contain 5 or 6 whitespace-separated fields.
    InvalidFieldCount { found: usize },
    /// A comma-separated list inside a field contained an empty segment.
    EmptyField { field: CronField },
    /// A token inside a field could not be parsed.
    InvalidToken { field: CronField, token: String },
    /// A parsed numeric value was outside the field's allowed bounds.
    ValueOutOfRange {
        field: CronField,
        value: u32,
        min: u32,
        max: u32,
    },
    /// A range `start-end` had `start > end`.
    InvalidRange {
        field: CronField,
        start: u32,
        end: u32,
    },
    /// A step value `/0` was specified.
    ZeroStep { field: CronField },
    /// The month and day-of-month combination can never occur on the Gregorian calendar
    /// (for example, February 30 or April 31).
    ImpossibleDate,
    /// The UTC offset (in seconds) was outside the allowed range (`-43200..=50400`).
    UtcOffsetOutOfRange {
        offset_secs: i32,
        min: i32,
        max: i32,
    },
    /// A UTC offset string could not be parsed (expected `Z`, `UTC`, `±HH:MM`, `±HHMM`, or `±HH`).
    InvalidUtcOffset(String),
}

impl CronError {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyExpression => f.write_str("cron expression is empty"),
            Self::UnknownPreset(preset) => write!(f, "unknown cron preset: {preset}"),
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
            } => write!(
                f,
                "value {value} out of range for {field} field (expected {min}..={max})"
            ),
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
            } => write!(
                f,
                "UTC offset {offset_secs}s out of range (expected {min}..={max})"
            ),
            Self::InvalidUtcOffset(raw) => write!(f, "invalid UTC offset '{raw}'"),
        }
    }
}

impl std::error::Error for CronError {}

/// Parsed cron schedule represented as compact integer bitmasks for O(1) UTC next-run calculation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSchedule {
    expression: String,
    /// Bits `0..=59`.
    second: u64,
    /// Bits `0..=59`.
    minute: u64,
    /// Bits `0..=23`.
    hour: u32,
    /// Bits `1..=31`.
    day_of_month: u32,
    /// Bits `1..=12`.
    month: u16,
    /// Bits `0..=6` (`0` = Sunday, `6` = Saturday).
    day_of_week: u8,
    /// Whether the raw day-of-month field was an unrestricted wildcard (`*`).
    dom_wildcard: bool,
    /// Whether the raw day-of-week field was an unrestricted wildcard (`*`).
    dow_wildcard: bool,
    /// Validated fixed UTC offset in seconds (`-43200..=50400`, default `0`).
    utc_offset_secs: i32,
}

impl CronSchedule {
    /// Parses a 5-field, 6-field, or `@` preset cron expression.
    pub fn parse(expr: &str) -> Result<Self, CronError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(CronError::EmptyExpression);
        }

        if trimmed.starts_with('@') {
            let expanded = expand_preset(trimmed)?;
            let mut schedule = parse_fields(expanded)?;
            schedule.expression = trimmed.to_owned();
            return Ok(schedule);
        }

        let mut schedule = parse_fields(trimmed)?;
        schedule.expression = trimmed.to_owned();
        Ok(schedule)
    }

    /// Parses a 5-field, 6-field, or `@` preset cron expression with a validated fixed UTC offset (in seconds).
    pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
        Self::parse(expr)?.with_utc_offset(utc_offset_secs)
    }

    /// Parses a cron expression with an ASCII UTC offset string (`Z`, `UTC`, `±HH:MM`, `±HHMM`, or `±HH`).
    pub fn parse_with_offset_str(expr: &str, utc_offset: &str) -> Result<Self, CronError> {
        Self::parse(expr)?.with_utc_offset_str(utc_offset)
    }

    /// Returns a copy of this schedule configured with a validated fixed UTC offset in seconds.
    pub fn with_utc_offset(mut self, utc_offset_secs: i32) -> Result<Self, CronError> {
        validate_utc_offset_secs(utc_offset_secs)?;
        self.utc_offset_secs = utc_offset_secs;
        Ok(self)
    }

    /// Returns a copy of this schedule configured with a validated fixed UTC offset in minutes.
    pub fn with_utc_offset_minutes(self, utc_offset_minutes: i32) -> Result<Self, CronError> {
        let fallback = if utc_offset_minutes < 0 {
            i32::MIN
        } else {
            i32::MAX
        };
        self.with_utc_offset(utc_offset_minutes.checked_mul(60).unwrap_or(fallback))
    }

    /// Returns a copy of this schedule configured with a parsed ASCII UTC offset string.
    pub fn with_utc_offset_str(self, utc_offset: &str) -> Result<Self, CronError> {
        self.with_utc_offset(parse_utc_offset(utc_offset)?)
    }

    /// Parses an ASCII UTC offset string (`Z`, `UTC`, `±HH:MM`, `±HHMM`, or `±HH`) into seconds.
    pub fn parse_utc_offset(raw: &str) -> Result<i32, CronError> {
        parse_utc_offset(raw)
    }

    /// Returns the configured fixed UTC offset in seconds (`-43200..=50400`).
    pub const fn utc_offset_secs(&self) -> i32 {
        self.utc_offset_secs
    }

    /// Returns the original trimmed cron expression string.
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// Serializes this schedule to `postcard` binary format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a schedule from `postcard` binary format.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    /// Returns `true` if the given UTC Unix epoch timestamp (in seconds) matches this schedule.
    pub fn matches_utc_secs(&self, unix_secs: i64) -> bool {
        let Some(local_secs) = unix_secs.checked_add(i64::from(self.utc_offset_secs)) else {
            return false;
        };
        let days = local_secs.div_euclid(SECS_PER_DAY);
        let sod = local_secs.rem_euclid(SECS_PER_DAY) as u32;
        let hour = (sod / 3600) as u8;
        let minute = ((sod % 3600) / 60) as u8;
        let second = (sod % 60) as u8;

        if (self.second & (1u64 << second)) == 0
            || (self.minute & (1u64 << minute)) == 0
            || (self.hour & (1u32 << hour)) == 0
        {
            return false;
        }

        let (_year, month, day) = civil_from_days(days);
        if (self.month & (1u16 << month)) == 0 {
            return false;
        }

        let dow = weekday_from_days(days);
        self.matches_day(day, dow)
    }

    /// Computes the next UTC Unix epoch timestamp (in seconds) strictly greater than `after_unix_secs`.
    ///
    /// Runs in O(1) time using integer bitmasks and constant-time civil-date arithmetic.
    pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
        let offset = i64::from(self.utc_offset_secs);
        let start_secs = after_unix_secs.checked_add(1)?.checked_add(offset)?;
        let first_sec = self.first_second()?;
        let first_min = self.first_minute()?;
        let first_hour = self.first_hour()?;

        let days = start_secs.div_euclid(SECS_PER_DAY);
        let sod = start_secs.rem_euclid(SECS_PER_DAY) as u32;
        let hour = (sod / 3600) as u8;
        let minute = ((sod % 3600) / 60) as u8;
        let second = (sod % 60) as u8;
        let (_year, month, day) = civil_from_days(days);
        let dow = weekday_from_days(days);

        // Fast path: if the starting calendar day matches, try to find a matching time on the same day.
        let search_days = if (self.month & (1u16 << month)) != 0 && self.matches_day(day, dow) {
            if let Some((h, m, s)) =
                self.next_time_on_same_day(hour, minute, second, first_min, first_sec)
            {
                return compose_utc_secs(days, h, m, s)?.checked_sub(offset);
            }
            days.checked_add(1)?
        } else {
            days
        };

        let (start_year, start_month, start_day) = civil_from_days(search_days);
        // Any valid Gregorian schedule repeats within at most 8 years (e.g., Feb 29 across 2096 -> 2104).
        let max_year = start_year.saturating_add(8);

        for y in start_year..=max_year {
            let mut m_cursor = if y == start_year { start_month } else { 1 };
            while let Some(m) = next_set_bit_u16(self.month, m_cursor) {
                let d_cursor = if y == start_year && m == start_month {
                    start_day
                } else {
                    1
                };
                let day_mask = self.effective_day_mask(y, m);
                if let Some(d) = next_set_bit_u32(day_mask, d_cursor) {
                    let target_days = days_from_civil(y, m, d);
                    return compose_utc_secs(target_days, first_hour, first_min, first_sec)?
                        .checked_sub(offset);
                }
                m_cursor = m + 1;
            }
        }

        None
    }

    /// Computes the next UTC Unix epoch timestamp (in milliseconds) strictly greater than `after_unix_millis`.
    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
        let after_secs = after_unix_millis.div_euclid(MILLIS_PER_SEC);
        let next_secs = self.next_utc_secs_after(after_secs)?;
        next_secs.checked_mul(MILLIS_PER_SEC)
    }

    /// Computes the next UTC [`SystemTime`] strictly after `after`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn next_after(&self, after: SystemTime) -> Option<SystemTime> {
        let after_secs = system_time_to_unix_secs(after)?;
        let next_secs = self.next_utc_secs_after(after_secs)?;
        unix_secs_to_system_time(next_secs)
    }

    /// Computes the next UTC [`SystemTime`] strictly after `SystemTime::now()`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn next_from_now(&self) -> Option<SystemTime> {
        self.next_after(SystemTime::now())
    }

    #[inline]
    fn first_second(&self) -> Option<u8> {
        next_set_bit_u64(self.second, 0)
    }

    #[inline]
    fn first_minute(&self) -> Option<u8> {
        next_set_bit_u64(self.minute, 0)
    }

    #[inline]
    fn first_hour(&self) -> Option<u8> {
        next_set_bit_u32(self.hour, 0)
    }

    #[inline]
    fn matches_day(&self, dom: u8, dow: u8) -> bool {
        let dom_match = (self.day_of_month & (1u32 << dom)) != 0;
        let dow_match = (self.day_of_week & (1u8 << dow)) != 0;
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (true, false) => dow_match,
            (false, true) => dom_match,
            (false, false) => dom_match || dow_match,
        }
    }

    #[inline]
    fn next_time_on_same_day(
        &self,
        hour: u8,
        minute: u8,
        second: u8,
        first_min: u8,
        first_sec: u8,
    ) -> Option<(u8, u8, u8)> {
        if (self.hour & (1u32 << hour)) != 0 {
            if (self.minute & (1u64 << minute)) != 0
                && let Some(s) = next_set_bit_u64(self.second, second)
            {
                return Some((hour, minute, s));
            }
            if let Some(m) = next_set_bit_u64(self.minute, minute + 1) {
                return Some((hour, m, first_sec));
            }
        }
        let h = next_set_bit_u32(self.hour, hour + 1)?;
        Some((h, first_min, first_sec))
    }

    /// Computes a bitmask (bits `1..=dim`) of all matching days in `(year, month)` in O(1) time.
    #[inline]
    fn effective_day_mask(&self, year: i32, month: u8) -> u32 {
        let dim = days_in_month(year, month);
        let valid_days = ((1u64 << (u32::from(dim) + 1)) - 2) as u32;

        if self.dom_wildcard && self.dow_wildcard {
            return valid_days;
        }
        if !self.dom_wildcard && self.dow_wildcard {
            return self.day_of_month & valid_days;
        }

        let first_dow = weekday_from_days(days_from_civil(year, month, 1));
        let dow_mask = self.day_of_week & 0x7F;
        let rotated = ((dow_mask >> first_dow) | (dow_mask << (7 - first_dow))) & 0x7F;
        let r = u32::from(rotated);
        // Repeat the 7-day pattern across bits 0..=30 and shift left by 1 so bit `d` is day `d`.
        let dow_dom_mask = ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid_days;

        if self.dom_wildcard {
            dow_dom_mask
        } else {
            (self.day_of_month | dow_dom_mask) & valid_days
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

fn expand_preset(preset: &str) -> Result<&'static str, CronError> {
    if preset.contains(char::is_whitespace) {
        return Err(CronError::UnknownPreset(preset.to_owned()));
    }
    match preset.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => Ok("0 0 0 1 1 *"),
        "@monthly" => Ok("0 0 0 1 * *"),
        "@weekly" => Ok("0 0 0 * * 0"),
        "@daily" | "@midnight" => Ok("0 0 0 * * *"),
        "@hourly" => Ok("0 0 * * * *"),
        _ => Err(CronError::UnknownPreset(preset.to_owned())),
    }
}

fn parse_fields(expr: &str) -> Result<CronSchedule, CronError> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    let (sec_str, min_str, hour_str, dom_str, month_str, dow_str) = match parts.as_slice() {
        [min, hour, dom, month, dow] => ("0", *min, *hour, *dom, *month, *dow),
        [sec, min, hour, dom, month, dow] => (*sec, *min, *hour, *dom, *month, *dow),
        _ => {
            return Err(CronError::InvalidFieldCount { found: parts.len() });
        }
    };

    let second = parse_field_mask(sec_str, CronField::Second, 0, 59)?;
    let minute = parse_field_mask(min_str, CronField::Minute, 0, 59)?;
    let hour = parse_field_mask(hour_str, CronField::Hour, 0, 23)? as u32;
    let day_of_month = parse_field_mask(dom_str, CronField::DayOfMonth, 1, 31)? as u32;
    let month = parse_field_mask(month_str, CronField::Month, 1, 12)? as u16;
    let day_of_week = parse_field_mask(dow_str, CronField::DayOfWeek, 0, 7)? as u8;

    let dom_wildcard = dom_str == "*";
    let dow_wildcard = dow_str == "*";

    if !dom_wildcard && !has_any_valid_month_dom(month, day_of_month) {
        return Err(CronError::ImpossibleDate);
    }

    Ok(CronSchedule {
        expression: String::new(),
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

#[inline]
fn validate_utc_offset_secs(offset_secs: i32) -> Result<(), CronError> {
    if (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&offset_secs) {
        Ok(())
    } else {
        Err(CronError::UtcOffsetOutOfRange {
            offset_secs,
            min: MIN_UTC_OFFSET_SECS,
            max: MAX_UTC_OFFSET_SECS,
        })
    }
}

#[inline]
fn parse_two_ascii_digits(hi: u8, lo: u8) -> Option<u8> {
    (hi.is_ascii_digit() && lo.is_ascii_digit()).then(|| (hi - b'0') * 10 + (lo - b'0'))
}

/// Parses an ASCII UTC offset string (`Z`, `UTC`, `±HH:MM`, `±HHMM`, or `±HH`) in O(1) time.
pub fn parse_utc_offset(raw: &str) -> Result<i32, CronError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("Z") || trimmed.eq_ignore_ascii_case("UTC") {
        return Ok(0);
    }
    let invalid = || CronError::InvalidUtcOffset(raw.to_owned());
    let (&first, rest) = trimmed.as_bytes().split_first().ok_or_else(invalid)?;
    let sign: i32 = match first {
        b'+' => 1,
        b'-' => -1,
        _ => return Err(invalid()),
    };
    let (h, m) = match rest {
        [h1, h2] => (parse_two_ascii_digits(*h1, *h2).ok_or_else(invalid)?, 0),
        [h1, h2, m1, m2] | [h1, h2, b':', m1, m2] => (
            parse_two_ascii_digits(*h1, *h2).ok_or_else(invalid)?,
            parse_two_ascii_digits(*m1, *m2).ok_or_else(invalid)?,
        ),
        _ => return Err(invalid()),
    };
    if m >= 60 {
        return Err(invalid());
    }
    let offset_secs = sign * (i32::from(h) * 3600 + i32::from(m) * 60);
    validate_utc_offset_secs(offset_secs).map(|()| offset_secs)
}

fn parse_field_mask(raw: &str, field: CronField, min: u32, max: u32) -> Result<u64, CronError> {
    let mut mask = 0u64;
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(CronError::EmptyField { field });
        }
        mask |= parse_item_mask(item, field, min, max)?;
    }
    Ok(mask)
}

fn parse_item_mask(item: &str, field: CronField, min: u32, max: u32) -> Result<u64, CronError> {
    let (base, step) = if let Some((lhs, rhs)) = item.split_once('/') {
        if lhs.is_empty() || rhs.is_empty() || rhs.contains('/') {
            return Err(CronError::InvalidToken {
                field,
                token: item.to_owned(),
            });
        }
        let step = parse_u32_strict(rhs, field, item)?;
        if step == 0 {
            return Err(CronError::ZeroStep { field });
        }
        (lhs, Some(step))
    } else {
        (item, None)
    };

    let canonical_max = if field == CronField::DayOfWeek {
        6
    } else {
        max
    };

    let (start, end) = if base == "*" {
        (min, canonical_max)
    } else if let Some((a_str, b_str)) = base.split_once('-') {
        if a_str.is_empty() || b_str.is_empty() || b_str.contains('-') {
            return Err(CronError::InvalidToken {
                field,
                token: item.to_owned(),
            });
        }
        let a = parse_value(a_str, field, min, max)?;
        let b = parse_value(b_str, field, min, max)?;
        if a > b {
            return Err(CronError::InvalidRange {
                field,
                start: a,
                end: b,
            });
        }
        (a, b)
    } else {
        let a = parse_value(base, field, min, max)?;
        if step.is_some() {
            let range_end = if field == CronField::DayOfWeek && a == 7 {
                7
            } else {
                canonical_max
            };
            (a, range_end)
        } else {
            (a, a)
        }
    };

    let step = step.unwrap_or(1);
    let mut mask = 0u64;
    let mut value = start;
    while value <= end {
        let bit = if field == CronField::DayOfWeek && value == 7 {
            0
        } else {
            value
        };
        mask |= 1u64 << bit;
        match value.checked_add(step) {
            Some(next) => value = next,
            None => break,
        }
    }

    Ok(mask)
}

fn parse_value(token: &str, field: CronField, min: u32, max: u32) -> Result<u32, CronError> {
    if let Some(named) = parse_named_value(token, field) {
        return Ok(named);
    }
    let value = parse_u32_strict(token, field, token)?;
    if value < min || value > max {
        return Err(CronError::ValueOutOfRange {
            field,
            value,
            min,
            max,
        });
    }
    Ok(value)
}

fn parse_named_value(token: &str, field: CronField) -> Option<u32> {
    if token.len() != 3 || !token.is_ascii() {
        return None;
    }
    match field {
        CronField::Month => match token.to_ascii_uppercase().as_str() {
            "JAN" => Some(1),
            "FEB" => Some(2),
            "MAR" => Some(3),
            "APR" => Some(4),
            "MAY" => Some(5),
            "JUN" => Some(6),
            "JUL" => Some(7),
            "AUG" => Some(8),
            "SEP" => Some(9),
            "OCT" => Some(10),
            "NOV" => Some(11),
            "DEC" => Some(12),
            _ => None,
        },
        CronField::DayOfWeek => match token.to_ascii_uppercase().as_str() {
            "SUN" => Some(0),
            "MON" => Some(1),
            "TUE" => Some(2),
            "WED" => Some(3),
            "THU" => Some(4),
            "FRI" => Some(5),
            "SAT" => Some(6),
            _ => None,
        },
        _ => None,
    }
}

fn parse_u32_strict(digits: &str, field: CronField, full_token: &str) -> Result<u32, CronError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CronError::InvalidToken {
            field,
            token: full_token.to_owned(),
        });
    }
    digits.parse::<u32>().map_err(|_| CronError::InvalidToken {
        field,
        token: full_token.to_owned(),
    })
}

fn has_any_valid_month_dom(month_mask: u16, dom_mask: u32) -> bool {
    const MAX_DAYS_PER_MONTH: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (idx, &max_day) in MAX_DAYS_PER_MONTH.iter().enumerate() {
        let month = (idx as u8) + 1;
        if (month_mask & (1u16 << month)) != 0 {
            let valid_days = ((1u64 << (u32::from(max_day) + 1)) - 2) as u32;
            if (dom_mask & valid_days) != 0 {
                return true;
            }
        }
    }
    false
}

#[inline]
fn next_set_bit_u64(mask: u64, from: u8) -> Option<u8> {
    if from >= 64 {
        return None;
    }
    let shifted = mask >> from;
    if shifted == 0 {
        None
    } else {
        Some(from + shifted.trailing_zeros() as u8)
    }
}

#[inline]
fn next_set_bit_u32(mask: u32, from: u8) -> Option<u8> {
    if from >= 32 {
        return None;
    }
    let shifted = mask >> from;
    if shifted == 0 {
        None
    } else {
        Some(from + shifted.trailing_zeros() as u8)
    }
}

#[inline]
fn next_set_bit_u16(mask: u16, from: u8) -> Option<u8> {
    if from >= 16 {
        return None;
    }
    let shifted = mask >> from;
    if shifted == 0 {
        None
    } else {
        Some(from + shifted.trailing_zeros() as u8)
    }
}

#[inline]
fn compose_utc_secs(days: i64, hour: u8, minute: u8, second: u8) -> Option<i64> {
    let day_secs = days.checked_mul(SECS_PER_DAY)?;
    let sod = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    day_secs.checked_add(sod)
}

/// Howard Hinnant's constant-time `civil_from_days` algorithm.
/// Converts days since `1970-01-01` to `(year, month 1..=12, day 1..=31)`.
#[inline]
pub(crate) fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8; // [1, 12]
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m, d)
}

/// Howard Hinnant's constant-time `days_from_civil` algorithm.
/// Converts `(year, month 1..=12, day 1..=31)` to days since `1970-01-01`.
#[inline]
pub(crate) fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

/// Returns the day of week (`0` = Sunday, `1` = Monday, ..., `6` = Saturday) for days since `1970-01-01`.
#[inline]
pub(crate) fn weekday_from_days(days: i64) -> u8 {
    // 1970-01-01 was a Thursday (4).
    (days + 4).rem_euclid(7) as u8
}

/// Returns `true` if `year` is a Gregorian leap year.
#[inline]
pub(crate) const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns the number of days in `(year, month)` where `month` is `1..=12`.
#[inline]
pub(crate) const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn system_time_to_unix_secs(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(err) => {
            let d = err.duration();
            let secs = i64::try_from(d.as_secs()).ok()?;
            if d.subsec_nanos() == 0 {
                secs.checked_neg()
            } else {
                secs.checked_add(1)?.checked_neg()
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn system_time_to_unix_millis(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).ok(),
        Err(err) => {
            let d = err.duration();
            let millis = i64::try_from(d.as_millis()).ok()?;
            if d.subsec_nanos() % 1_000_000 == 0 {
                millis.checked_neg()
            } else {
                millis.checked_add(1)?.checked_neg()
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn unix_secs_to_system_time(unix_secs: i64) -> Option<SystemTime> {
    if unix_secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(unix_secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(unix_secs.unsigned_abs()))
    }
}
