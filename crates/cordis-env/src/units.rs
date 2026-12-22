//! Zero-regex, single-pass O(N) ASCII parsers for human-readable durations and byte sizes.
//!
//! All parsers operate over ASCII byte slices using checked arithmetic so overflowing values,
//! negative numbers, empty strings, and unknown units return structured [`ParseUnitError`]
//! errors without panicking.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

const NANOS_PER_SEC: u64 = 1_000_000_000;
const MICROS_PER_SEC: u64 = 1_000_000;
const MILLIS_PER_SEC: u64 = 1_000;
const SECS_PER_MINUTE: u64 = 60;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_DAY: u64 = 86_400;

const KIB: u64 = 1_024;
const MIB: u64 = 1_024 * 1_024;
const GIB: u64 = 1_024 * 1_024 * 1_024;
const TIB: u64 = 1_024 * 1_024 * 1_024 * 1_024;

/// Structured error returned by [`parse_duration`] and [`parse_byte_size`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParseUnitError {
    /// Input was empty or contained only whitespace.
    Empty,
    /// Input contained a negative sign (`-`), which is not allowed for durations or byte sizes.
    Negative,
    /// Expected one or more ASCII digits before a unit suffix.
    MissingValue,
    /// Encountered an unrecognized or missing unit suffix.
    UnknownUnit(String),
    /// Parsed value overflowed the target numeric range.
    Overflow,
}

impl fmt::Display for ParseUnitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty value"),
            Self::Negative => f.write_str("negative values are not allowed"),
            Self::MissingValue => f.write_str("missing numeric value"),
            Self::UnknownUnit(unit) if unit.is_empty() => f.write_str("missing unit suffix"),
            Self::UnknownUnit(unit) => write!(f, "unknown unit \"{unit}\""),
            Self::Overflow => f.write_str("value overflows supported range"),
        }
    }
}

impl std::error::Error for ParseUnitError {}

impl ParseUnitError {
    pub(crate) fn format_validation_error(&self, label: &str, raw: &str, redact: bool) -> String {
        if redact {
            format!("invalid {label} value [REDACTED]")
        } else {
            format!("invalid {label} value {raw:?}: {self}")
        }
    }
}

/// Parses a human-readable duration string into a [`std::time::Duration`] in a single O(N) pass
/// over ASCII bytes using checked arithmetic (zero `regex`).
///
/// Supported case-insensitive units:
/// - `ns` (nanoseconds)
/// - `us` (microseconds)
/// - `ms` (milliseconds)
/// - `s` (seconds)
/// - `m` (minutes)
/// - `h` (hours)
/// - `d` (days)
///
/// Compound forms such as `"1m30s"` or `"1h 2m 3s 500ms"` are summed with checked arithmetic.
/// Empty inputs, negative values, bare numbers without units, unknown units, and overflowing
/// totals return a structured [`ParseUnitError`].
pub fn parse_duration(input: &str) -> Result<Duration, ParseUnitError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ParseUnitError::Empty);
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut total_secs: u64 = 0;
    let mut total_nanos: u32 = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        if bytes[i] == b'-' {
            return Err(ParseUnitError::Negative);
        }

        let digit_start = i;
        let mut value: u64 = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(bytes[i] - b'0')))
                .ok_or(ParseUnitError::Overflow)?;
            i += 1;
        }
        if i == digit_start {
            return Err(ParseUnitError::MissingValue);
        }

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let unit_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_digit()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'-'
        {
            i += 1;
        }
        let unit = &trimmed[unit_start..i];

        let (add_secs, add_nanos): (u64, u32) = if unit.eq_ignore_ascii_case("ns") {
            (value / NANOS_PER_SEC, (value % NANOS_PER_SEC) as u32)
        } else if unit.eq_ignore_ascii_case("us") {
            (
                value / MICROS_PER_SEC,
                ((value % MICROS_PER_SEC) * 1_000) as u32,
            )
        } else if unit.eq_ignore_ascii_case("ms") {
            (
                value / MILLIS_PER_SEC,
                ((value % MILLIS_PER_SEC) * 1_000_000) as u32,
            )
        } else if unit.eq_ignore_ascii_case("s") {
            (value, 0)
        } else if unit.eq_ignore_ascii_case("m") {
            (
                value
                    .checked_mul(SECS_PER_MINUTE)
                    .ok_or(ParseUnitError::Overflow)?,
                0,
            )
        } else if unit.eq_ignore_ascii_case("h") {
            (
                value
                    .checked_mul(SECS_PER_HOUR)
                    .ok_or(ParseUnitError::Overflow)?,
                0,
            )
        } else if unit.eq_ignore_ascii_case("d") {
            (
                value
                    .checked_mul(SECS_PER_DAY)
                    .ok_or(ParseUnitError::Overflow)?,
                0,
            )
        } else {
            return Err(ParseUnitError::UnknownUnit(unit.to_string()));
        };

        let nanos_sum = total_nanos + add_nanos;
        let (carry, next_nanos) = if nanos_sum >= NANOS_PER_SEC as u32 {
            (1u64, nanos_sum - NANOS_PER_SEC as u32)
        } else {
            (0u64, nanos_sum)
        };
        total_secs = total_secs
            .checked_add(add_secs)
            .and_then(|s| s.checked_add(carry))
            .ok_or(ParseUnitError::Overflow)?;
        total_nanos = next_nanos;
    }

    Ok(Duration::new(total_secs, total_nanos))
}

/// Parses a human-readable byte size string into a `u64` byte count in a single O(N) pass
/// over ASCII bytes using checked arithmetic (zero `regex`).
///
/// # Unit base semantics
/// All scaled units use binary powers of 1024 (matching IEC prefixes and legacy `cordis-logger`
/// rotation policies):
/// - `""` or `b` (case-insensitive): `1` byte
/// - `kb` or `kib` (case-insensitive): `1_024` bytes (`2^10`)
/// - `mb` or `mib` (case-insensitive): `1_048_576` bytes (`2^20`)
/// - `gb` or `gib` (case-insensitive): `1_073_741_824` bytes (`2^30`)
/// - `tb` or `tib` (case-insensitive): `1_099_511_627_776` bytes (`2^40`)
///
/// Empty inputs, negative values, missing digits, unknown units, and `u64` overflows return
/// a structured [`ParseUnitError`].
pub fn parse_byte_size(input: &str) -> Result<u64, ParseUnitError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ParseUnitError::Empty);
    }

    let bytes = trimmed.as_bytes();
    if bytes[0] == b'-' {
        return Err(ParseUnitError::Negative);
    }

    let mut i = 0;
    let mut count: u64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        count = count
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(bytes[i] - b'0')))
            .ok_or(ParseUnitError::Overflow)?;
        i += 1;
    }
    if i == 0 {
        return Err(ParseUnitError::MissingValue);
    }

    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }

    let unit = &trimmed[i..];
    let multiplier: u64 = if unit.is_empty() || unit.eq_ignore_ascii_case("b") {
        1
    } else if unit.eq_ignore_ascii_case("kb") || unit.eq_ignore_ascii_case("kib") {
        KIB
    } else if unit.eq_ignore_ascii_case("mb") || unit.eq_ignore_ascii_case("mib") {
        MIB
    } else if unit.eq_ignore_ascii_case("gb") || unit.eq_ignore_ascii_case("gib") {
        GIB
    } else if unit.eq_ignore_ascii_case("tb") || unit.eq_ignore_ascii_case("tib") {
        TIB
    } else {
        return Err(ParseUnitError::UnknownUnit(unit.to_string()));
    };

    count
        .checked_mul(multiplier)
        .ok_or(ParseUnitError::Overflow)
}

/// Lightweight byte-count wrapper that deserializes from human-readable strings (via
/// [`parse_byte_size`]) or unsigned integers, and serializes compactly as a `u64` in `postcard`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(pub u64);

impl ByteSize {
    /// Returns the underlying byte count as `u64`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for ByteSize {
    #[inline]
    fn from(bytes: u64) -> Self {
        Self(bytes)
    }
}

impl From<ByteSize> for u64 {
    #[inline]
    fn from(size: ByteSize) -> Self {
        size.0
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.0)
    }
}

impl FromStr for ByteSize {
    type Err = ParseUnitError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_byte_size(s).map(Self)
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

struct ByteSizeVisitor;

impl<'de> Visitor<'de> for ByteSizeVisitor {
    type Value = ByteSize;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a byte size string (e.g. \"16MB\") or unsigned integer")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(ByteSize(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        u64::try_from(value)
            .map(ByteSize)
            .map_err(|_| E::custom(ParseUnitError::Negative))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        parse_byte_size(value).map(ByteSize).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_newtype_struct("ByteSize", ByteSizeVisitor)
        } else {
            deserializer.deserialize_u64(ByteSizeVisitor)
        }
    }
}
