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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_supports_all_units_and_compound_forms() {
        assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("42ns").unwrap(), Duration::from_nanos(42));
        assert_eq!(parse_duration("250us").unwrap(), Duration::from_micros(250));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7_200));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));

        // Case-insensitive and whitespace-tolerant compound forms.
        assert_eq!(parse_duration("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(
            parse_duration(" 1D 2H 3M 4S 500MS 250US 100NS ").unwrap(),
            Duration::new(86_400 + 7_200 + 180 + 4, 500_250_100)
        );
        // Subsecond carry into seconds.
        assert_eq!(
            parse_duration("1500ms").unwrap(),
            Duration::new(1, 500_000_000)
        );
        assert_eq!(
            parse_duration("600ms 700ms").unwrap(),
            Duration::new(1, 300_000_000)
        );
        // Exact Duration::MAX boundary.
        assert_eq!(
            parse_duration(&format!("{}s 999999999ns", u64::MAX)).unwrap(),
            Duration::MAX
        );
    }

    #[test]
    fn parse_duration_rejects_invalid_and_overflowing_inputs() {
        assert_eq!(parse_duration(""), Err(ParseUnitError::Empty));
        assert_eq!(parse_duration("   \t\n "), Err(ParseUnitError::Empty));
        assert_eq!(parse_duration("-5s"), Err(ParseUnitError::Negative));
        assert_eq!(parse_duration("1m-5s"), Err(ParseUnitError::Negative));
        assert_eq!(parse_duration("1m -5s"), Err(ParseUnitError::Negative));
        assert_eq!(parse_duration("abc"), Err(ParseUnitError::MissingValue));
        assert_eq!(
            parse_duration("30"),
            Err(ParseUnitError::UnknownUnit(String::new()))
        );
        assert_eq!(
            parse_duration("10w"),
            Err(ParseUnitError::UnknownUnit("w".into()))
        );
        assert_eq!(
            parse_duration("10.5s"),
            Err(ParseUnitError::UnknownUnit(".".into()))
        );
        assert_eq!(
            parse_duration("99999999999999999999999s"),
            Err(ParseUnitError::Overflow)
        );
        assert_eq!(
            parse_duration(&format!("{}s 1s", u64::MAX)),
            Err(ParseUnitError::Overflow)
        );
        assert_eq!(
            parse_duration(&format!("{}s 999999999ns 1ns", u64::MAX)),
            Err(ParseUnitError::Overflow)
        );
        assert_eq!(
            parse_duration("307445734561825861m"),
            Err(ParseUnitError::Overflow)
        );
        assert_eq!(
            parse_duration("213503982334602d"),
            Err(ParseUnitError::Overflow)
        );
    }

    #[test]
    fn parse_byte_size_supports_bare_binary_and_legacy_units() {
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert_eq!(parse_byte_size("100").unwrap(), 100);
        assert_eq!(parse_byte_size("64b").unwrap(), 64);
        assert_eq!(parse_byte_size("64B").unwrap(), 64);
        assert_eq!(parse_byte_size("4kb").unwrap(), 4 * KIB);
        assert_eq!(parse_byte_size("4KiB").unwrap(), 4 * KIB);
        assert_eq!(parse_byte_size("16MB").unwrap(), 16 * MIB);
        assert_eq!(parse_byte_size("16mib").unwrap(), 16 * MIB);
        assert_eq!(parse_byte_size("2gb").unwrap(), 2 * GIB);
        assert_eq!(parse_byte_size("2GiB").unwrap(), 2 * GIB);
        assert_eq!(parse_byte_size("1tb").unwrap(), TIB);
        assert_eq!(parse_byte_size("1TiB").unwrap(), TIB);
        assert_eq!(parse_byte_size(" 32 MB ").unwrap(), 32 * MIB);
        assert_eq!(parse_byte_size(&u64::MAX.to_string()).unwrap(), u64::MAX);
    }

    #[test]
    fn parse_byte_size_rejects_invalid_and_overflowing_inputs() {
        assert_eq!(parse_byte_size(""), Err(ParseUnitError::Empty));
        assert_eq!(parse_byte_size("   "), Err(ParseUnitError::Empty));
        assert_eq!(parse_byte_size("-10mb"), Err(ParseUnitError::Negative));
        assert_eq!(parse_byte_size("mb"), Err(ParseUnitError::MissingValue));
        assert_eq!(
            parse_byte_size("10pb"),
            Err(ParseUnitError::UnknownUnit("pb".into()))
        );
        assert_eq!(
            parse_byte_size("10.5mb"),
            Err(ParseUnitError::UnknownUnit(".5mb".into()))
        );
        assert_eq!(
            parse_byte_size("18446744073709551616"),
            Err(ParseUnitError::Overflow)
        );
        assert_eq!(parse_byte_size("16777216tb"), Err(ParseUnitError::Overflow));
    }

    #[test]
    fn byte_size_round_trips_compactly_in_postcard_and_human_readable_json() {
        let size = ByteSize(16 * MIB);
        let bytes = postcard::to_allocvec(&size).expect("encode ByteSize");
        let raw_u64_bytes = postcard::to_allocvec(&size.as_u64()).expect("encode u64");
        assert_eq!(
            bytes, raw_u64_bytes,
            "ByteSize must encode compactly as a raw u64 varint in postcard"
        );
        let decoded: ByteSize = postcard::from_bytes(&bytes).expect("decode ByteSize");
        assert_eq!(decoded, size);

        #[cfg(target_arch = "wasm32")]
        use serde_json::from_str;
        #[cfg(not(target_arch = "wasm32"))]
        use sonic_rs::from_str;

        let from_str_json: ByteSize = from_str("\"16MB\"").unwrap();
        assert_eq!(from_str_json, size);
        let from_int_json: ByteSize = from_str("4096").unwrap();
        assert_eq!(from_int_json, ByteSize(4096));
        assert!(from_str::<ByteSize>("-1").is_err());
        assert!(from_str::<ByteSize>("\"bad\"").is_err());
    }
}
