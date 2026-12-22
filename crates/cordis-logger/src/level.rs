use std::collections::{BTreeMap, HashMap};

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

    #[inline]
    const fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Error => 1,
            Self::Warn => 2,
            Self::Info => 3,
            Self::Debug => 4,
        }
    }

    /// Parses a readable log level name (`off`, `error`, `warn`, `info`, `debug`, case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        let t = value.trim();
        if t.eq_ignore_ascii_case("off") {
            Some(Self::Off)
        } else if t.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else if t.eq_ignore_ascii_case("warn") {
            Some(Self::Warn)
        } else if t.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if t.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else {
            None
        }
    }
}

/// Sentinel stored in the service fast path when any registered exporter has dynamic config.
pub(crate) const DYNAMIC_MAX_LEVEL: u8 = u8::MAX - 1;
/// Highest valid numeric log level accepted by parsers and human-readable deserializers (`253`).
pub(crate) const MAX_NUMERIC_LOG_LEVEL: u8 = DYNAMIC_MAX_LEVEL - 1;
const _: () = assert!(MAX_NUMERIC_LOG_LEVEL < DYNAMIC_MAX_LEVEL);
const _: () = assert!(DYNAMIC_MAX_LEVEL < LoggerLevel::Off.as_u8());

/// Returns the higher (more verbose) of two `u8` log level thresholds, treating
/// [`LoggerLevel::Off`] (`u8::MAX`) as lower than every enabled level.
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

impl PartialOrd for LoggerLevel {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LoggerLevel {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl From<LoggerLevel> for u8 {
    fn from(level: LoggerLevel) -> Self {
        level.as_u8()
    }
}

impl std::str::FromStr for LoggerLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("invalid log level: {s:?}"))
    }
}

/// Parses a string log level name (`off`, `error`, `warn`, `info`, `debug`) or numeric integer string (`0..=253`) into `u8`.
pub fn parse_log_level(value: &str) -> Option<u8> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    LoggerLevel::parse(trimmed)
        .map(LoggerLevel::as_u8)
        .or_else(|| {
            trimmed
                .parse::<u8>()
                .ok()
                .filter(|&l| l <= MAX_NUMERIC_LOG_LEVEL)
        })
}

/// Zero-allocation exact lookup then longest `:` / `::` prefix walk.
fn lookup_hierarchical_level<'a, F: FnMut(&'a str) -> Option<u8>>(
    name: &'a str,
    mut lookup: F,
) -> Option<u8> {
    if let Some(level) = lookup(name) {
        return Some(level);
    }
    let bytes = name.as_bytes();
    let mut end = bytes.len();
    while end > 0 {
        let mut sep = end;
        while sep > 0 && bytes[sep - 1] != b':' {
            sep -= 1;
        }
        while sep > 0 && bytes[sep - 1] == b':' {
            sep -= 1;
        }
        if sep == 0 {
            break;
        }
        if let Some(level) = lookup(&name[..sep]) {
            return Some(level);
        }
        end = sep;
    }
    None
}

pub(crate) fn resolve_levels_map(map: &BTreeMap<String, u8>, name: &str) -> Option<u8> {
    if map.is_empty() {
        return None;
    }
    lookup_hierarchical_level(name, |key| map.get(key).copied())
        .or_else(|| map.get("default").copied())
}

/// Parsed log level filter supporting an optional default level and per-namespace
/// target overrides (e.g. `"info,http=debug,db::pool=warn,app:auth=error"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLevelFilter {
    default: Option<u8>,
    targets: HashMap<String, u8>,
    max_target: u8,
}

impl Default for LogLevelFilter {
    fn default() -> Self {
        Self {
            default: None,
            targets: HashMap::new(),
            max_target: LoggerLevel::Off.as_u8(),
        }
    }
}

impl LogLevelFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default(mut self, level: u8) -> Self {
        self.default = Some(level);
        self
    }

    pub fn with_target(mut self, target: impl Into<String>, level: u8) -> Self {
        let target = target.into();
        if target == "default" {
            self.default = Some(level);
        } else {
            self.targets.insert(target, level);
            self.recompute_max_target();
        }
        self
    }

    fn recompute_max_target(&mut self) {
        self.max_target = self
            .targets
            .values()
            .copied()
            .fold(LoggerLevel::Off.as_u8(), max_enabled_level);
    }

    fn parse_inner(spec: &str, strict: bool) -> Result<Self, String> {
        let mut filter = Self::new();
        let mut parsed_any = false;

        for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if let Some((raw_target, raw_level)) = token.split_once('=') {
                let target = raw_target.trim();
                if target.is_empty() {
                    if strict {
                        return Err(format!(
                            "invalid log level directive (empty target): {token:?}"
                        ));
                    }
                    continue;
                }
                let Some(level) = parse_log_level(raw_level) else {
                    if strict {
                        return Err(format!("invalid log level in directive {token:?}"));
                    }
                    continue;
                };
                if target == "default" {
                    filter.default = Some(level);
                } else {
                    filter.targets.insert(target.to_string(), level);
                }
                parsed_any = true;
            } else if let Some(level) = parse_log_level(token) {
                filter.default = Some(level);
                parsed_any = true;
            } else if strict {
                return Err(format!("invalid log level: {token:?}"));
            }
        }

        if !parsed_any {
            return Err("empty log level specification".to_string());
        }
        filter.recompute_max_target();
        Ok(filter)
    }

    /// Parses a scalar level or comma-separated `target=level` directives leniently.
    pub fn parse(spec: &str) -> Option<Self> {
        Self::parse_inner(spec, false).ok()
    }

    /// Parses a scalar level or comma-separated `target=level` directives strictly.
    pub fn parse_strict(spec: &str) -> Result<Self, String> {
        Self::parse_inner(spec, true)
    }

    pub fn default_level(&self) -> Option<u8> {
        self.default
    }

    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.targets.is_empty()
    }

    pub fn max_level(&self) -> Option<u8> {
        if self.is_empty() {
            return None;
        }
        Some(max_enabled_level(
            self.default.unwrap_or(LoggerLevel::Off.as_u8()),
            self.max_target,
        ))
    }

    pub(crate) fn max_level_with_fallback(&self, fallback: u8) -> u8 {
        max_enabled_level(self.default.unwrap_or(fallback), self.max_target)
    }

    /// Resolves the level for `name` using O(1) exact lookup and longest `:` / `::`
    /// prefix inheritance, without falling back to `default`.
    pub fn resolve_target(&self, name: &str) -> Option<u8> {
        if self.targets.is_empty() {
            return None;
        }
        lookup_hierarchical_level(name, |key| self.targets.get(key).copied())
    }

    /// Resolves the effective level for `name` using exact lookup, prefix inheritance, and `default`.
    pub fn resolve(&self, name: &str) -> Option<u8> {
        self.resolve_target(name).or(self.default)
    }

    pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
        self.targets.iter().map(|(k, &v)| (k.as_str(), v))
    }

    pub fn to_levels_map(&self) -> BTreeMap<String, u8> {
        let mut map = BTreeMap::new();
        if let Some(default) = self.default {
            map.insert("default".to_string(), default);
        }
        for (k, &v) in &self.targets {
            map.insert(k.clone(), v);
        }
        map
    }
}

impl std::str::FromStr for LogLevelFilter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_strict(s)
    }
}

pub fn parse_log_level_filter(value: &str) -> Option<LogLevelFilter> {
    LogLevelFilter::parse(value)
}

pub fn resolve_env_log_filter_from<F: Fn(&str) -> Option<String>>(
    get_var: F,
) -> Option<LogLevelFilter> {
    get_var("CORDIS_LOG_LEVEL")
        .and_then(|v| parse_log_level_filter(&v))
        .or_else(|| get_var("LOG_LEVEL").and_then(|v| parse_log_level_filter(&v)))
}

pub fn resolve_env_log_filter() -> Option<LogLevelFilter> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        resolve_env_log_filter_from(|key| std::env::var(key).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

pub fn resolve_env_log_level_from<F: Fn(&str) -> Option<String>>(get_var: F) -> Option<u8> {
    resolve_env_log_filter_from(get_var).and_then(|filter| filter.default_level())
}

pub fn resolve_env_log_level() -> Option<u8> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        resolve_env_log_level_from(|key| std::env::var(key).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}
