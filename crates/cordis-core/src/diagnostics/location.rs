use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TIMESTAMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static CLOCK_ANCHOR: std::sync::OnceLock<(std::time::Instant, std::time::Duration)> =
    std::sync::OnceLock::new();

/// Source code call-site location (`file:line:col`) captured via `#[track_caller]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place(&'static std::panic::Location<'static>);

impl Place {
    /// Captures the source location of the caller of the enclosing `#[track_caller]` function.
    #[track_caller]
    #[inline]
    pub fn caller() -> Self {
        Self(std::panic::Location::caller())
    }

    /// Returns the source file path.
    #[inline]
    pub fn file(self) -> &'static str {
        self.0.file()
    }

    /// Returns the 1-based line number.
    #[inline]
    pub fn line(self) -> u32 {
        self.0.line()
    }

    /// Returns the 1-based column number.
    #[inline]
    pub fn column(self) -> u32 {
        self.0.column()
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.0.file(), self.0.line(), self.0.column())
    }
}

/// Monotonic sequence/uptime and UTC wall-clock timestamp with zero external dependencies.
///
/// On `wasm32` targets where `std::time::SystemTime::now()` is unavailable, wall-clock
/// fields default to zero while `seq` remains strictly monotonic.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Timestamp {
    /// Strictly monotonic sequence number assigned on creation.
    pub seq: u64,
    /// Monotonic nanoseconds elapsed since the first timestamp in this process (`0` on `wasm32`).
    pub uptime_nanos: u64,
    /// Whole seconds since `1970-01-01T00:00:00Z` (`0` on `wasm32`).
    pub unix_secs: u64,
    /// Sub-second nanoseconds (`0..1_000_000_000`, `0` on `wasm32`).
    pub unix_nanos: u32,
}

impl Timestamp {
    /// Captures the current monotonic sequence/uptime and UTC wall-clock instant.
    pub fn now() -> Self {
        let seq = NEXT_TIMESTAMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let &(start, unix_base) = CLOCK_ANCHOR.get_or_init(|| {
                let instant = std::time::Instant::now();
                let unix_base = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                (instant, unix_base)
            });
            let elapsed = start.elapsed();
            let uptime_nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
            let unix = unix_base.saturating_add(elapsed);
            Self {
                seq,
                uptime_nanos,
                unix_secs: unix.as_secs(),
                unix_nanos: unix.subsec_nanos(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                seq,
                uptime_nanos: 0,
                unix_secs: 0,
                unix_nanos: 0,
            }
        }
    }

    /// Constructs a [`Timestamp`] from explicit Unix epoch seconds and sub-second nanoseconds.
    pub const fn from_unix(unix_secs: u64, unix_nanos: u32) -> Self {
        Self {
            seq: 0,
            uptime_nanos: 0,
            unix_secs,
            unix_nanos,
        }
    }

    /// Returns whole milliseconds since `1970-01-01T00:00:00Z`.
    #[inline]
    pub const fn unix_millis(self) -> u64 {
        self.unix_secs
            .saturating_mul(1_000)
            .saturating_add((self.unix_nanos / 1_000_000) as u64)
    }

    /// Formats the UTC wall-clock instant as an RFC 3339 string (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
    pub fn to_rfc3339(self) -> String {
        self.to_string()
    }
}

/// Converts days since `1970-01-01` into proleptic Gregorian `(year, month, day)`.
#[inline]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Formats milliseconds since the Unix epoch as proleptic Gregorian UTC RFC 3339
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_utc(unix_millis: u64) -> String {
    let days = (unix_millis / 86_400_000) as i64;
    let rem = unix_millis % 86_400_000;
    let (year, month, day) = civil_from_days(days);
    let (h, m, s, ms) = (
        rem / 3_600_000,
        (rem / 60_000) % 60,
        (rem / 1_000) % 60,
        rem % 1_000,
    );
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

impl fmt::Display for Timestamp {
    /// Formats as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = (self.unix_secs / 86_400) as i64;
        let rem = self.unix_secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60,
            self.unix_nanos
        )
    }
}
