use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Numeric severity thresholds for log filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LoggerLevel {
    Off = u8::MAX,
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LoggerLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

pub(crate) const MAX_NUMERIC_LOG_LEVEL: u8 = u8::MAX - 2;

#[inline]
pub(crate) const fn max_enabled_level(a: u8, b: u8) -> u8 {
    let off = LoggerLevel::Off.as_u8();
    if a == off {
        b
    } else if b == off || a >= b {
        a
    } else {
        b
    }
}

/// Parses a level name (`off`, `error`, `warn`, `info`, `debug`) or numeric `0..=253` into `u8`.
pub fn parse_log_level(value: &str) -> Option<u8> {
    let trimmed = value.trim();
    LoggerLevel::parse(trimmed)
        .map(LoggerLevel::as_u8)
        .or_else(|| {
            trimmed
                .parse::<u8>()
                .ok()
                .filter(|&l| l <= MAX_NUMERIC_LOG_LEVEL)
        })
}

/// Zero-allocation exact lookup followed by longest `:` / `::` prefix walk.
pub(crate) fn lookup_hierarchical_level<'a, F: FnMut(&'a str) -> Option<u8>>(
    name: &'a str,
    mut lookup: F,
) -> Option<u8> {
    if let Some(level) = lookup(name) {
        return Some(level);
    }
    let bytes = name.as_bytes();
    let mut pos = bytes.len();
    while pos > 0 {
        pos -= 1;
        if bytes[pos] == b':' {
            while pos > 0 && bytes[pos - 1] == b':' {
                pos -= 1;
            }
            if pos > 0
                && let Some(level) = lookup(&name[..pos])
            {
                return Some(level);
            }
        }
    }
    None
}

/// Parsed per-namespace log filter supporting `info`, `http=debug`, `info,http=debug,db::pool=warn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
    default_level: Option<u8>,
    targets: HashMap<String, u8>,
}

impl LogLevelFilter {
    pub fn parse(value: &str) -> Option<Self> {
        Self::parse_strict(value).ok()
    }

    pub fn parse_strict(value: &str) -> Result<Self, String> {
        let mut filter = Self::default();
        let mut saw = false;
        for part in value
            .trim()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            saw = true;
            if let Some((raw_target, raw_level)) = part.split_once('=') {
                let target = raw_target.trim();
                if target.is_empty() {
                    return Err(format!("empty target in directive {part:?}"));
                }
                let level = parse_log_level(raw_level)
                    .ok_or_else(|| format!("invalid level in directive {part:?}"))?;
                if target == "*" || target.eq_ignore_ascii_case("default") {
                    filter.default_level = Some(level);
                } else {
                    filter.targets.insert(target.to_owned(), level);
                }
            } else {
                filter.default_level = Some(
                    parse_log_level(part).ok_or_else(|| format!("invalid log level {part:?}"))?,
                );
            }
        }
        saw.then_some(filter)
            .ok_or_else(|| "log level filter must not be empty".to_owned())
    }

    pub const fn default_level(&self) -> Option<u8> {
        self.default_level
    }

    pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
        self.targets.iter().map(|(k, &v)| (k.as_str(), v))
    }

    pub fn effective_level(&self, name: &str) -> Option<u8> {
        lookup_hierarchical_level(name, |k| self.targets.get(k).copied()).or(self.default_level)
    }

    pub(crate) fn max_enabled(&self) -> u8 {
        self.targets.values().copied().fold(
            self.default_level.unwrap_or(LoggerLevel::Off.as_u8()),
            max_enabled_level,
        )
    }
}

pub fn resolve_env_log_filter_from<F: Fn(&str) -> Option<String>>(
    get_var: F,
) -> Option<LogLevelFilter> {
    ["CORDIS_LOG_LEVEL", "LOG_LEVEL"]
        .into_iter()
        .find_map(|k| get_var(k).and_then(|raw| LogLevelFilter::parse(&raw)))
}

pub(crate) fn resolve_env_log_filter() -> Option<LogLevelFilter> {
    #[cfg(not(target_arch = "wasm32"))]
    return resolve_env_log_filter_from(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    None
}
