use serde::{Deserialize, Serialize};

/// Default timestamp template prefixed by [`crate::ConsoleExporter`] when `show_time` is enabled.
pub const DEFAULT_SHOW_TIME: &str = "yyyy-MM-dd hh:mm:ss ";

/// Horizontal alignment of logger name labels within [`LabelStyle::width`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabelAlign {
    #[default]
    Left,
    Right,
}

/// Layout options for logger name labels in [`crate::ConsoleExporter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelStyle {
    /// Minimum padded width of logger names (in characters). Defaults to `0`.
    pub width: usize,
    /// Number of spaces separating the type prefix, logger name, and message. Defaults to `1`.
    pub margin: usize,
    /// Horizontal alignment of logger names within `width`. Defaults to [`LabelAlign::Left`].
    pub align: LabelAlign,
}

impl Default for LabelStyle {
    fn default() -> Self {
        Self {
            width: 0,
            margin: 1,
            align: LabelAlign::Left,
        }
    }
}

impl LabelStyle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_width(mut self, width: usize) -> Self {
        self.width = width;
        self
    }

    pub fn with_margin(mut self, margin: usize) -> Self {
        self.margin = margin;
        self
    }

    pub fn with_align(mut self, align: LabelAlign) -> Self {
        self.align = align;
        self
    }
}

/// Detects ANSI terminal color depth (`0`, `1`, `2`, or `3`) from TTY state and environment
/// variables (`FORCE_COLOR`, `NO_COLOR`, `COLORTERM`, `TERM`).
///
/// Precedence:
/// 1. `FORCE_COLOR`: `"0"` / `"false"` => `0`, `"1"` / `""` / `"true"` => `1`, `"2"` => `2`,
///    `"3"` => `3`, other numeric values clamped to `3` (fallback `1`).
/// 2. `NO_COLOR`: any non-empty value => `0`.
/// 3. `!is_tty` => `0`.
/// 4. `TERM == "dumb"` => `0`.
/// 5. `COLORTERM` containing `"truecolor"` or `"24bit"` => `3`.
/// 6. `TERM` containing `"256color"` => `2`.
/// 7. Otherwise => `1`.
pub fn detect_color_depth_from<F>(is_tty: bool, get_var: F) -> u8
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(force) = get_var("FORCE_COLOR") {
        let trimmed = force.trim().to_ascii_lowercase();
        return match trimmed.as_str() {
            "0" | "false" => 0,
            "" | "1" | "true" => 1,
            "2" => 2,
            "3" => 3,
            other => other.parse::<u8>().map(|n| n.min(3)).unwrap_or(1),
        };
    }

    if get_var("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return 0;
    }

    if !is_tty {
        return 0;
    }

    let term = get_var("TERM").unwrap_or_default().to_ascii_lowercase();
    if term == "dumb" {
        return 0;
    }

    let colorterm = get_var("COLORTERM")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if colorterm.contains("truecolor") || colorterm.contains("24bit") {
        return 3;
    }

    if term.contains("256color") {
        return 2;
    }

    1
}

/// Detects ANSI color depth for the current process stdout using [`std::io::IsTerminal`],
/// `FORCE_COLOR`, `NO_COLOR`, `COLORTERM`, and `TERM`. Always returns `0` on `wasm32`.
pub fn detect_color_depth() -> u8 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::IsTerminal;
        let is_tty = std::io::stdout().is_terminal();
        detect_color_depth_from(is_tty, |key| std::env::var(key).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

/// Detects independent ANSI color depths `(stdout_depth, stderr_depth)` from explicit
/// stream TTY flags and environment lookup.
pub fn detect_stream_color_depths_from<F>(
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    get_var: F,
) -> (u8, u8)
where
    F: Fn(&str) -> Option<String>,
{
    (
        detect_color_depth_from(stdout_is_tty, &get_var),
        detect_color_depth_from(stderr_is_tty, &get_var),
    )
}

/// Detects independent ANSI color depths `(stdout_depth, stderr_depth)` for the current
/// process `stdout` and `stderr` using [`std::io::IsTerminal`]. Always returns `(0, 0)` on `wasm32`.
pub fn detect_stream_color_depths() -> (u8, u8) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::IsTerminal;
        detect_stream_color_depths_from(
            std::io::stdout().is_terminal(),
            std::io::stderr().is_terminal(),
            |key| std::env::var(key).ok(),
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        (0, 0)
    }
}

/// Converts a Unix timestamp in milliseconds to UTC `(year, month, day, hour, minute, second, ms)`.
pub(crate) fn utc_parts_from_millis(ts_ms: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let total_secs = ts_ms / 1_000;
    let millis = (ts_ms % 1_000) as u32;
    let secs_of_day = (total_secs % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, minute, second, millis)
}

/// Formats a Unix millisecond timestamp using a `cosmokit`-style template
/// (`yyyy`, `yy`, `MM`, `dd`, `hh`/`HH`, `mm`, `ss`, `SSS`) in UTC.
pub fn format_timestamp_template(template: &str, ts_ms: u64) -> String {
    let mut out = String::with_capacity(template.len() + 4);
    write_timestamp_template(&mut out, template, ts_ms);
    out
}

pub(crate) fn write_timestamp_template(out: &mut String, template: &str, ts_ms: u64) -> usize {
    use std::fmt::Write as _;
    let (year, month, day, hour, minute, second, millis) = utc_parts_from_millis(ts_ms);
    let before = out.len();
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("yyyy") {
            let _ = write!(out, "{year:04}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("yy") {
            let _ = write!(out, "{:02}", year.rem_euclid(100));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("MM") {
            let _ = write!(out, "{month:02}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("dd") {
            let _ = write!(out, "{day:02}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("hh").or_else(|| rest.strip_prefix("HH")) {
            let _ = write!(out, "{hour:02}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("mm") {
            let _ = write!(out, "{minute:02}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("ss") {
            let _ = write!(out, "{second:02}");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("SSS") {
            let _ = write!(out, "{millis:03}");
            rest = after;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out[before..].chars().count()
}

/// Formats an elapsed duration in milliseconds for `show_diff` (matching `cosmokit`'s `Time.format`).
pub fn format_duration_ms(ms: u64) -> String {
    let mut out = String::with_capacity(16);
    write_duration_ms(&mut out, ms);
    out
}

pub(crate) fn write_duration_ms(out: &mut String, ms: u64) {
    use std::fmt::Write as _;
    const SECOND: u64 = 1_000;
    const MINUTE: u64 = 60 * SECOND;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    if ms >= DAY {
        let _ = write!(out, "{}d", (ms + DAY / 2) / DAY);
    } else if ms >= HOUR {
        let _ = write!(out, "{}h", (ms + HOUR / 2) / HOUR);
    } else if ms >= MINUTE {
        let _ = write!(out, "{}m", (ms + MINUTE / 2) / MINUTE);
    } else if ms >= SECOND {
        let _ = write!(out, "{}s", (ms + SECOND / 2) / SECOND);
    } else {
        let _ = write!(out, "{ms}ms");
    }
}
