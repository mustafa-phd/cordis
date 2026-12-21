#![forbid(unsafe_code)]

//! Structured logging service for Cordis.
//!
//! Port of `@cordisjs/logger`:
//! - [`LoggerLevel`] and [`LoggerType`] severity thresholds
//! - Deterministic `c16` / `c256` ANSI color hashing with exact JavaScript `i32` wrapping math
//! - Printf-style [`Logger::format`] with custom formatters and per-line truncation
//! - Bounded `VecDeque<Message>` ring buffer
//! - Lazy `sn`/`ts` allocation when all exporters suppress a message
//! - Error expansion (`cause`, `AggregateError`, `SuppressedError`) with cycle deduplication
//! - Per-exporter failure suppression ordered by `sn`

mod lock {
    use std::sync::PoisonError;
    use std::sync::{Mutex, MutexGuard};

    #[inline]
    pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
    use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    #[inline]
    pub(crate) fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
        lock.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub(crate) fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
        lock.write().unwrap_or_else(PoisonError::into_inner)
    }
}
use lock::{lock, read, write};

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use serde::{Deserialize, Serialize};

/// ANSI 16-color palette indices used for logger name coloring.
pub const C16: [u8; 6] = [6, 2, 3, 4, 5, 1];

/// ANSI 256-color palette indices used for logger name coloring.
pub const C256: [u8; 75] = [
    20, 21, 26, 27, 32, 33, 38, 39, 40, 41, 42, 43, 44, 45, 56, 57, 62, 63, 68, 69, 74, 75, 76, 77,
    78, 79, 80, 81, 92, 93, 98, 99, 112, 113, 129, 134, 135, 148, 149, 160, 161, 162, 163, 164,
    165, 166, 167, 168, 169, 170, 171, 172, 173, 178, 179, 184, 185, 196, 197, 198, 199, 200, 201,
    202, 203, 204, 205, 206, 207, 208, 209, 214, 215, 220, 221,
];

/// Default maximum line length before truncation in [`Logger::format`].
pub const DEFAULT_MAX_LENGTH: usize = 10_240;

/// Default bounded buffer capacity in [`LoggerService`].
pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

/// Default bounded channel capacity for the native [`ConsoleExporter`] background writer.
pub const DEFAULT_CONSOLE_CHANNEL_CAPACITY: usize = 4_096;

/// Default replacement string for redacted values.
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

/// Default maximum nesting depth for [`sanitize_for_json`] and [`encode_message_postcard`].
pub const DEFAULT_INSPECT_DEPTH: usize = 6;

/// Maximum nesting depth traversed by declarative path redaction before truncating containers.
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

/// Numeric severity thresholds for log filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LoggerLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LoggerLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a readable log level name (`error`, `warn`, `info`, `debug`, case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else if trimmed.eq_ignore_ascii_case("warn") {
            Some(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else {
            None
        }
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

/// Parses a string log level name (`error`, `warn`, `info`, `debug`) or numeric integer string into `u8`.
pub fn parse_log_level(value: &str) -> Option<u8> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(level) = LoggerLevel::parse(trimmed) {
        return Some(level.as_u8());
    }
    trimmed.parse::<u8>().ok()
}

/// Looks up `name` in `lookup` by exact match first, then walks backwards over
/// `:` and `::` namespace boundaries from longest prefix to shortest prefix.
/// Zero-allocation on the hot path.
fn lookup_hierarchical_level<'a, F>(name: &'a str, mut lookup: F) -> Option<u8>
where
    F: FnMut(&'a str) -> Option<u8>,
{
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
        if sep == 0 {
            break;
        }
        // Collapse consecutive ':' so both `:` and `::` boundaries are handled.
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

fn resolve_levels_map(map: &BTreeMap<String, u8>, name: &str) -> Option<u8> {
    if map.is_empty() {
        return None;
    }
    lookup_hierarchical_level(name, |key| map.get(key).copied())
        .or_else(|| map.get("default").copied())
}

/// Parsed log level filter supporting an optional default level and per-namespace
/// target overrides (e.g. `"info,http=debug,db::pool=warn,app:auth=error"`).
///
/// Target resolution performs an O(1) exact lookup followed by a zero-allocation
/// longest-prefix walk across `:` and `::` namespace boundaries, falling back to
/// the default level when configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
    default: Option<u8>,
    targets: HashMap<String, u8>,
    max_target: u8,
}

impl LogLevelFilter {
    /// Creates an empty filter with no default level and no target overrides.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the default fallback level.
    pub fn with_default(mut self, level: u8) -> Self {
        self.default = Some(level);
        self
    }

    /// Adds or overrides a per-namespace target level (`"default"` sets the default level).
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
        self.max_target = self.targets.values().copied().max().unwrap_or(0);
    }

    /// Parses a scalar level (`error`, `warn`, `info`, `debug`, numeric `u8`) or
    /// comma-separated `target=level` directives leniently, ignoring empty or
    /// malformed directives. Returns `None` if no valid directive is found.
    pub fn parse(spec: &str) -> Option<Self> {
        let mut filter = Self::new();
        let mut parsed_any = false;

        for raw in spec.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            if let Some((raw_target, raw_level)) = token.split_once('=') {
                let target = raw_target.trim();
                if target.is_empty() {
                    continue;
                }
                if let Some(level) = parse_log_level(raw_level) {
                    if target == "default" {
                        filter.default = Some(level);
                    } else {
                        filter.targets.insert(target.to_string(), level);
                    }
                    parsed_any = true;
                }
            } else if let Some(level) = parse_log_level(token) {
                filter.default = Some(level);
                parsed_any = true;
            }
        }

        if !parsed_any {
            return None;
        }
        filter.recompute_max_target();
        Some(filter)
    }

    /// Parses a scalar level or comma-separated `target=level` directives strictly,
    /// returning an error if `spec` is empty or contains any malformed directive.
    pub fn parse_strict(spec: &str) -> Result<Self, String> {
        let mut filter = Self::new();
        let mut parsed_any = false;

        for raw in spec.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            if let Some((raw_target, raw_level)) = token.split_once('=') {
                let target = raw_target.trim();
                if target.is_empty() {
                    return Err(format!(
                        "invalid log level directive (empty target): {token:?}"
                    ));
                }
                let level = parse_log_level(raw_level)
                    .ok_or_else(|| format!("invalid log level in directive {token:?}"))?;
                if target == "default" {
                    filter.default = Some(level);
                } else {
                    filter.targets.insert(target.to_string(), level);
                }
                parsed_any = true;
            } else {
                let level = parse_log_level(token)
                    .ok_or_else(|| format!("invalid log level: {token:?}"))?;
                filter.default = Some(level);
                parsed_any = true;
            }
        }

        if !parsed_any {
            return Err("empty log level specification".to_string());
        }
        filter.recompute_max_target();
        Ok(filter)
    }

    /// Returns the default fallback level if configured.
    pub fn default_level(&self) -> Option<u8> {
        self.default
    }

    /// Returns `true` when neither a default level nor any target override is configured.
    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.targets.is_empty()
    }

    /// Returns the maximum configured level across default and target overrides, or `None` if empty.
    pub fn max_level(&self) -> Option<u8> {
        if self.is_empty() {
            return None;
        }
        let mut max_lvl = self.default.unwrap_or(0);
        if !self.targets.is_empty() {
            max_lvl = max_lvl.max(self.max_target);
        }
        Some(max_lvl)
    }

    fn max_level_with_fallback(&self, fallback: u8) -> u8 {
        let base = self.default.unwrap_or(fallback);
        if self.targets.is_empty() {
            base
        } else {
            base.max(self.max_target)
        }
    }

    /// Resolves the level for `name` using O(1) exact lookup and longest `:` / `::`
    /// prefix inheritance, without falling back to `default`.
    pub fn resolve_target(&self, name: &str) -> Option<u8> {
        if self.targets.is_empty() {
            return None;
        }
        lookup_hierarchical_level(name, |key| self.targets.get(key).copied())
    }

    /// Resolves the effective level for `name` using exact lookup, longest `:` / `::`
    /// prefix inheritance, and finally `default`.
    pub fn resolve(&self, name: &str) -> Option<u8> {
        self.resolve_target(name).or(self.default)
    }

    /// Iterates over configured `(target, level)` overrides.
    pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
        self.targets.iter().map(|(k, &v)| (k.as_str(), v))
    }

    /// Converts this filter into a `BTreeMap<String, u8>` compatible with [`ExporterMeta::levels`].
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

/// Parses a scalar log level or comma-separated `target=level` directives into a [`LogLevelFilter`].
pub fn parse_log_level_filter(value: &str) -> Option<LogLevelFilter> {
    LogLevelFilter::parse(value)
}

/// Resolves a [`LogLevelFilter`] from `CORDIS_LOG_LEVEL` first and `LOG_LEVEL` second using a custom lookup.
pub fn resolve_env_log_filter_from<F>(get_var: F) -> Option<LogLevelFilter>
where
    F: Fn(&str) -> Option<String>,
{
    get_var("CORDIS_LOG_LEVEL")
        .and_then(|v| parse_log_level_filter(&v))
        .or_else(|| get_var("LOG_LEVEL").and_then(|v| parse_log_level_filter(&v)))
}

/// Resolves a [`LogLevelFilter`] from process environment variables (`CORDIS_LOG_LEVEL`, then `LOG_LEVEL`).
/// Always returns `None` on `wasm32` targets.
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

/// Resolves default log level from `CORDIS_LOG_LEVEL` first and `LOG_LEVEL` second using a custom lookup.
pub fn resolve_env_log_level_from<F>(get_var: F) -> Option<u8>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_env_log_filter_from(get_var).and_then(|filter| filter.default_level())
}

/// Resolves default log level from process environment variables (`CORDIS_LOG_LEVEL`, then `LOG_LEVEL`).
/// Always returns `None` on `wasm32` targets.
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

/// Output format mode for log exporters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human-readable console text (default).
    #[default]
    Pretty,
    /// Single-line NDJSON for external stdout log collectors.
    Json,
    /// Compact binary `postcard` records for internal and WASM consumers.
    Postcard,
}

/// Encoded log record returned by [`Logger::encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedRecord {
    Text(String),
    Binary(Vec<u8>),
}

fn default_redact_censor() -> String {
    DEFAULT_REDACT_CENSOR.to_string()
}

/// Declarative path-based redaction configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactConfig {
    /// Dot-separated paths (supporting `*` and `**` wildcards) to redact.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Replacement string for redacted values (defaults to `"[Redacted]"`).
    #[serde(default = "default_redact_censor")]
    pub censor: String,
    /// When `true`, omit matched keys instead of replacing them with `censor`.
    #[serde(default)]
    pub remove: bool,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            censor: default_redact_censor(),
            remove: false,
        }
    }
}

impl RedactConfig {
    pub fn new<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            censor: default_redact_censor(),
            remove: false,
        }
    }

    pub fn with_censor(mut self, censor: impl Into<String>) -> Self {
        self.censor = censor.into();
        self
    }

    pub fn with_remove(mut self, remove: bool) -> Self {
        self.remove = remove;
        self
    }
}

/// Immutably merges two binding maps, recursively merging nested [`LogValue::Object`] entries.
pub fn merge_bindings(
    base: &BTreeMap<String, LogValue>,
    overrides: &BTreeMap<String, LogValue>,
) -> BTreeMap<String, LogValue> {
    let mut merged = base.clone();
    for (key, next_val) in overrides {
        match (merged.get(key), next_val) {
            (Some(LogValue::Object(prev_obj)), LogValue::Object(next_obj)) => {
                merged.insert(
                    key.clone(),
                    LogValue::Object(merge_bindings(prev_obj, next_obj)),
                );
            }
            _ => {
                merged.insert(key.clone(), next_val.clone());
            }
        }
    }
    merged
}

fn parse_redact_path(path: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = path[i..].chars().next().unwrap();
        if ch == '.' {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            i += 1;
        } else if ch == '[' {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            if let Some(rel_close) = path[i + 1..].find(']') {
                let mut inner = path[i + 1..i + 1 + rel_close].trim();
                if (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
                    || (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                {
                    inner = &inner[1..inner.len() - 1];
                }
                if !inner.is_empty() {
                    segments.push(inner.to_string());
                }
                i += rel_close + 2;
            } else {
                current.push_str(&path[i..]);
                break;
            }
        } else {
            current.push(ch);
            i += ch.len_utf8();
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

fn match_next_patterns<'a>(patterns: &[&'a [String]], key: &str) -> (bool, Vec<&'a [String]>) {
    let mut matched = false;
    let mut next = Vec::new();
    for &pattern in patterns {
        let Some((head, rest)) = pattern.split_first() else {
            continue;
        };
        if head == "**" {
            if rest.is_empty() {
                matched = true;
            } else {
                let (sub_matched, sub_next) = match_next_patterns(&[rest], key);
                if sub_matched {
                    matched = true;
                }
                next.extend(sub_next);
                next.push(pattern);
            }
        } else if head == "*" || head == key {
            if rest.is_empty() {
                matched = true;
            } else {
                next.push(rest);
            }
        }
    }
    (matched, next)
}

fn redact_value_cow<'a>(
    value: &'a LogValue,
    patterns: &[&[String]],
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    if patterns.is_empty() {
        return Cow::Borrowed(value);
    }
    match value {
        LogValue::Null
        | LogValue::Bool(_)
        | LogValue::Int(_)
        | LogValue::Float(_)
        | LogValue::BigInt(_)
        | LogValue::String(_)
        | LogValue::Date(_)
        | LogValue::Bytes(_)
        | LogValue::Circular
        | LogValue::Unformattable => Cow::Borrowed(value),
        LogValue::Array(_) if depth >= DEFAULT_REDACT_MAX_DEPTH => {
            Cow::Owned(LogValue::String("[Array]".to_string()))
        }
        LogValue::Object(_) | LogValue::TaggedObject { .. } | LogValue::Error(_)
            if depth >= DEFAULT_REDACT_MAX_DEPTH =>
        {
            Cow::Owned(LogValue::String("[Object]".to_string()))
        }
        LogValue::Object(map) => {
            match redact_map_cow(map, patterns, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::TaggedObject { fields, .. } => {
            if fields.is_empty() {
                return Cow::Borrowed(value);
            }
            match redact_map_cow(fields, patterns, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::Array(items) => {
            if items.is_empty() {
                return Cow::Borrowed(value);
            }
            let mut out: Option<Vec<LogValue>> = None;
            for (idx, item) in items.iter().enumerate() {
                let key = idx.to_string();
                let (matched, next) = match_next_patterns(patterns, &key);
                if matched {
                    let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                    if !remove {
                        vec.push(LogValue::String(censor.to_string()));
                    }
                } else if !next.is_empty() {
                    match redact_value_cow(item, &next, censor, remove, depth + 1, error_ancestors)
                    {
                        Cow::Borrowed(_) => {
                            if let Some(vec) = out.as_mut() {
                                vec.push(item.clone());
                            }
                        }
                        Cow::Owned(redacted) => {
                            let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                            vec.push(redacted);
                        }
                    }
                } else if let Some(vec) = out.as_mut() {
                    vec.push(item.clone());
                }
            }
            match out {
                Some(vec) => Cow::Owned(LogValue::Array(vec)),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::Error(err) => {
            if let Some(id) = err.id
                && error_ancestors.contains(&id)
            {
                return Cow::Owned(LogValue::Circular);
            }
            match redact_error_cow(err, patterns, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(redacted) => Cow::Owned(LogValue::Error(redacted)),
            }
        }
    }
}

fn redact_error_cow<'a>(
    err: &'a LogError,
    patterns: &[&[String]],
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    if patterns.is_empty()
        || (err.properties.is_empty()
            && err.cause.is_none()
            && err.errors.is_none()
            && err.suppressed.is_none())
    {
        return Cow::Borrowed(err);
    }

    let pushed_id = if let Some(id) = err.id {
        error_ancestors.push(id);
        true
    } else {
        false
    };

    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        let (matched, next) = match_next_patterns(patterns, "cause");
        if matched {
            changed = true;
            new_cause = Some(None);
            if !remove {
                extra_props.push(("cause".to_string(), LogValue::String(censor.to_string())));
            }
        } else if !next.is_empty() {
            if cause.id.is_some_and(|id| error_ancestors.contains(&id)) {
                changed = true;
                new_cause = Some(None);
                extra_props.push(("cause".to_string(), LogValue::Circular));
            } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                changed = true;
                new_cause = Some(None);
                extra_props.push((
                    "cause".to_string(),
                    LogValue::String("[Object]".to_string()),
                ));
            } else if let Cow::Owned(redacted_cause) =
                redact_error_cow(cause, &next, censor, remove, depth + 1, error_ancestors)
            {
                changed = true;
                new_cause = Some(Some(Box::new(redacted_cause)));
            }
        }
    }

    if let Some(members) = &err.errors {
        let (matched, next) = match_next_patterns(patterns, "errors");
        if matched {
            changed = true;
            new_errors = Some(None);
            if !remove {
                extra_props.push(("errors".to_string(), LogValue::String(censor.to_string())));
            }
        } else if !next.is_empty() {
            let mut out_members: Option<Vec<LogError>> = None;
            let mut fallback_values: Option<Vec<LogValue>> = None;
            for (idx, member) in members.iter().enumerate() {
                let key = idx.to_string();
                let (sub_matched, sub_next) = match_next_patterns(&next, &key);
                if sub_matched {
                    let vals = fallback_values.get_or_insert_with(|| {
                        members[..idx]
                            .iter()
                            .cloned()
                            .map(LogValue::Error)
                            .collect()
                    });
                    if !remove {
                        vals.push(LogValue::String(censor.to_string()));
                    }
                } else if !sub_next.is_empty() {
                    if member.id.is_some_and(|id| error_ancestors.contains(&id)) {
                        let vals = fallback_values.get_or_insert_with(|| {
                            members[..idx]
                                .iter()
                                .cloned()
                                .map(LogValue::Error)
                                .collect()
                        });
                        vals.push(LogValue::Circular);
                    } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                        let vals = fallback_values.get_or_insert_with(|| {
                            members[..idx]
                                .iter()
                                .cloned()
                                .map(LogValue::Error)
                                .collect()
                        });
                        vals.push(LogValue::String("[Object]".to_string()));
                    } else {
                        match redact_error_cow(
                            member,
                            &sub_next,
                            censor,
                            remove,
                            depth + 1,
                            error_ancestors,
                        ) {
                            Cow::Borrowed(_) => {
                                if let Some(vals) = fallback_values.as_mut() {
                                    vals.push(LogValue::Error(member.clone()));
                                } else if let Some(vec) = out_members.as_mut() {
                                    vec.push(member.clone());
                                }
                            }
                            Cow::Owned(redacted_member) => {
                                if let Some(vals) = fallback_values.as_mut() {
                                    vals.push(LogValue::Error(redacted_member));
                                } else {
                                    let vec =
                                        out_members.get_or_insert_with(|| members[..idx].to_vec());
                                    vec.push(redacted_member);
                                }
                            }
                        }
                    }
                } else if let Some(vals) = fallback_values.as_mut() {
                    vals.push(LogValue::Error(member.clone()));
                } else if let Some(vec) = out_members.as_mut() {
                    vec.push(member.clone());
                }
            }
            if let Some(vals) = fallback_values {
                changed = true;
                new_errors = Some(None);
                extra_props.push(("errors".to_string(), LogValue::Array(vals)));
            } else if let Some(vec) = out_members {
                changed = true;
                new_errors = Some(Some(vec));
            }
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let (sup_matched, sup_next) = match_next_patterns(patterns, "suppressed");
        let (err_matched, err_next) = match_next_patterns(patterns, "error");

        enum RedactSlot<'b> {
            Unchanged(&'b LogError),
            Updated(LogError),
            Replaced(LogValue),
            Removed,
        }

        let eval_slot = |slot: &'a LogError,
                         matched: bool,
                         next: &[&[String]],
                         ancestors: &mut Vec<u64>|
         -> RedactSlot<'a> {
            if matched {
                if remove {
                    RedactSlot::Removed
                } else {
                    RedactSlot::Replaced(LogValue::String(censor.to_string()))
                }
            } else if !next.is_empty() {
                if slot.id.is_some_and(|id| ancestors.contains(&id)) {
                    RedactSlot::Replaced(LogValue::Circular)
                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                    RedactSlot::Replaced(LogValue::String("[Object]".to_string()))
                } else {
                    match redact_error_cow(slot, next, censor, remove, depth + 1, ancestors) {
                        Cow::Borrowed(_) => RedactSlot::Unchanged(slot),
                        Cow::Owned(redacted) => RedactSlot::Updated(redacted),
                    }
                }
            } else {
                RedactSlot::Unchanged(slot)
            }
        };

        let sup_res = eval_slot(sup, sup_matched, &sup_next, error_ancestors);
        let err_res = eval_slot(primary, err_matched, &err_next, error_ancestors);

        match (sup_res, err_res) {
            (RedactSlot::Unchanged(_), RedactSlot::Unchanged(_)) => {}
            (RedactSlot::Unchanged(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.clone()), Box::new(e))));
            }
            (RedactSlot::Updated(s), RedactSlot::Unchanged(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e.clone()))));
            }
            (RedactSlot::Updated(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e))));
            }
            (s_slot, e_slot) => {
                changed = true;
                new_suppressed = Some(None);
                match s_slot {
                    RedactSlot::Unchanged(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s.clone())));
                    }
                    RedactSlot::Updated(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("suppressed".to_string(), v)),
                    RedactSlot::Removed => {}
                }
                match e_slot {
                    RedactSlot::Unchanged(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e.clone())));
                    }
                    RedactSlot::Updated(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("error".to_string(), v)),
                    RedactSlot::Removed => {}
                }
            }
        }
    }

    let props_cow = redact_map_cow(
        &err.properties,
        patterns,
        censor,
        remove,
        depth,
        error_ancestors,
    );
    if matches!(props_cow, Cow::Owned(_)) {
        changed = true;
    }

    if pushed_id {
        error_ancestors.pop();
    }

    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = props_cow.into_owned();
    for (k, v) in extra_props {
        properties.insert(k, v);
    }

    Cow::Owned(LogError {
        id: err.id,
        name: err.name.clone(),
        message: err.message.clone(),
        stack: err.stack.clone(),
        cause: new_cause.unwrap_or_else(|| err.cause.clone()),
        errors: new_errors.unwrap_or_else(|| err.errors.clone()),
        suppressed: new_suppressed.unwrap_or_else(|| err.suppressed.clone()),
        properties,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledRedact {
    source: RedactConfig,
    patterns: Vec<Vec<String>>,
}

impl CompiledRedact {
    fn from_config(config: &RedactConfig) -> Option<Self> {
        if config.paths.is_empty() {
            return None;
        }
        let patterns: Vec<Vec<String>> = config
            .paths
            .iter()
            .map(|p| parse_redact_path(p))
            .filter(|p| !p.is_empty())
            .collect();
        if patterns.is_empty() {
            return None;
        }
        Some(Self {
            source: config.clone(),
            patterns,
        })
    }

    fn pattern_refs(&self) -> Vec<&[String]> {
        self.patterns.iter().map(Vec::as_slice).collect()
    }
}

fn redact_map_cow<'a>(
    map: &'a BTreeMap<String, LogValue>,
    patterns: &[&[String]],
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() || patterns.is_empty() {
        return Cow::Borrowed(map);
    }
    let mut out: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (key, val)) in map.iter().enumerate() {
        let (matched, next) = match_next_patterns(patterns, key);
        if matched {
            let m = out.get_or_insert_with(|| {
                map.iter()
                    .take(idx)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            });
            if !remove {
                m.insert(key.clone(), LogValue::String(censor.to_string()));
            }
        } else if !next.is_empty() {
            match redact_value_cow(val, &next, censor, remove, depth, error_ancestors) {
                Cow::Borrowed(_) => {
                    if let Some(m) = out.as_mut() {
                        m.insert(key.clone(), val.clone());
                    }
                }
                Cow::Owned(redacted) => {
                    let m = out.get_or_insert_with(|| {
                        map.iter()
                            .take(idx)
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    });
                    m.insert(key.clone(), redacted);
                }
            }
        } else if let Some(m) = out.as_mut() {
            m.insert(key.clone(), val.clone());
        }
    }
    match out {
        Some(m) => Cow::Owned(m),
        None => Cow::Borrowed(map),
    }
}

fn redact_value_compiled<'a>(value: &'a LogValue, compiled: &CompiledRedact) -> Cow<'a, LogValue> {
    let refs = compiled.pattern_refs();
    let mut ancestors = Vec::new();
    redact_value_cow(
        value,
        &refs,
        &compiled.source.censor,
        compiled.source.remove,
        0,
        &mut ancestors,
    )
}

fn redact_map_compiled<'a>(
    map: &'a BTreeMap<String, LogValue>,
    compiled: &CompiledRedact,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() {
        return Cow::Borrowed(map);
    }
    let refs = compiled.pattern_refs();
    let mut ancestors = Vec::new();
    redact_map_cow(
        map,
        &refs,
        &compiled.source.censor,
        compiled.source.remove,
        0,
        &mut ancestors,
    )
}

fn redact_message_compiled<'a>(
    message: &'a Message,
    compiled: &CompiledRedact,
) -> Cow<'a, Message> {
    let refs = compiled.pattern_refs();
    let censor = &compiled.source.censor;
    let remove = compiled.source.remove;
    let mut ancestors = Vec::new();

    let mut new_args: Option<Vec<LogValue>> = None;
    for (idx, arg) in message.args.iter().enumerate() {
        ancestors.clear();
        match redact_value_cow(arg, &refs, censor, remove, 0, &mut ancestors) {
            Cow::Borrowed(_) => {
                if let Some(vec) = new_args.as_mut() {
                    vec.push(arg.clone());
                }
            }
            Cow::Owned(redacted) => {
                let vec = new_args.get_or_insert_with(|| message.args[..idx].to_vec());
                vec.push(redacted);
            }
        }
    }

    ancestors.clear();
    let bindings_cow = redact_map_cow(&message.bindings, &refs, censor, remove, 0, &mut ancestors);

    if new_args.is_none() && matches!(bindings_cow, Cow::Borrowed(_)) {
        return Cow::Borrowed(message);
    }

    let bindings = match bindings_cow {
        Cow::Borrowed(_) => Arc::clone(&message.bindings),
        Cow::Owned(redacted) => Arc::new(redacted),
    };

    Cow::Owned(Message {
        sn: message.sn,
        ts: message.ts,
        name: Arc::clone(&message.name),
        kind: message.kind,
        level: message.level,
        args: new_args.unwrap_or_else(|| message.args.clone()),
        fiber: message.fiber.clone(),
        bindings,
        trace_id: message.trace_id.clone(),
        span_id: message.span_id.clone(),
        trace_flags: message.trace_flags,
    })
}

/// Applies declarative path-based redaction to a [`LogValue`] without mutating the input.
pub fn redact_value(value: &LogValue, config: &RedactConfig) -> LogValue {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return value.clone();
    };
    redact_value_compiled(value, &compiled).into_owned()
}

/// Applies declarative path-based redaction to a binding map without mutating the input.
pub fn redact_map(
    map: &BTreeMap<String, LogValue>,
    config: &RedactConfig,
) -> BTreeMap<String, LogValue> {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return map.clone();
    };
    redact_map_compiled(map, &compiled).into_owned()
}

/// Applies declarative path-based redaction to a [`Message`] (`args` and `bindings`).
pub fn redact_message(message: &Message, config: &RedactConfig) -> Message {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return message.clone();
    };
    redact_message_compiled(message, &compiled).into_owned()
}

/// Decodes a `postcard`-encoded [`LogValue`] and [`RedactConfig`], applies declarative
/// redaction, and returns the redacted `postcard` bytes (native & `wasm32` compatible).
pub fn redact_value_postcard(
    value_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let value: LogValue = postcard::from_bytes(value_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    let Some(compiled) = CompiledRedact::from_config(&config) else {
        return postcard::to_allocvec(&value);
    };
    let redacted = redact_value_compiled(&value, &compiled);
    postcard::to_allocvec(redacted.as_ref())
}

/// Decodes a `postcard`-encoded [`Message`] and [`RedactConfig`], applies declarative
/// redaction, and returns the redacted `postcard` bytes (native & `wasm32` compatible).
pub fn redact_message_postcard(
    message_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let message: Message = postcard::from_bytes(message_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    let Some(compiled) = CompiledRedact::from_config(&config) else {
        return postcard::to_allocvec(&message);
    };
    let redacted = redact_message_compiled(&message, &compiled);
    postcard::to_allocvec(redacted.as_ref())
}

/// Options for [`sanitize_for_json`] and [`encode_message_postcard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeOptions {
    /// Maximum nesting depth before truncating containers to `"[Array]"` / `"[Object]"`
    /// (defaults to [`DEFAULT_INSPECT_DEPTH`]).
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// Optional declarative path-based redaction configuration.
    #[serde(default)]
    pub redact: Option<RedactConfig>,
}

impl SanitizeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    pub fn with_redact(mut self, redact: RedactConfig) -> Self {
        self.redact = Some(redact);
        self
    }
}

fn sanitize_error_for_json(
    err: &LogError,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> LogValue {
    if let Some(id) = err.id
        && ancestors.contains(&id)
    {
        return LogValue::String("[Circular]".to_string());
    }
    if depth >= max_depth {
        return LogValue::String("[Object]".to_string());
    }
    let pushed = if let Some(id) = err.id {
        ancestors.push(id);
        true
    } else {
        false
    };

    let mut out = BTreeMap::new();
    out.insert(
        "name".to_string(),
        LogValue::String(if err.name.is_empty() {
            "Error".to_string()
        } else {
            err.name.clone()
        }),
    );
    out.insert("message".to_string(), LogValue::String(err.message.clone()));
    if let Some(stack) = &err.stack
        && !stack.is_empty()
    {
        out.insert("stack".to_string(), LogValue::String(stack.clone()));
    }
    if let Some(cause) = &err.cause {
        out.insert(
            "cause".to_string(),
            sanitize_error_for_json(cause, depth + 1, max_depth, ancestors),
        );
    }
    if let Some(errors) = &err.errors {
        out.insert(
            "errors".to_string(),
            LogValue::Array(
                errors
                    .iter()
                    .map(|e| sanitize_error_for_json(e, depth + 1, max_depth, ancestors))
                    .collect(),
            ),
        );
    }
    if let Some((sup, primary)) = &err.suppressed {
        out.insert(
            "suppressed".to_string(),
            sanitize_error_for_json(sup, depth + 1, max_depth, ancestors),
        );
        out.insert(
            "error".to_string(),
            sanitize_error_for_json(primary, depth + 1, max_depth, ancestors),
        );
    }
    for (k, v) in &err.properties {
        if !out.contains_key(k) {
            out.insert(
                k.clone(),
                sanitize_node_for_json(v, depth + 1, max_depth, ancestors),
            );
        }
    }

    if pushed {
        ancestors.pop();
    }
    LogValue::Object(out)
}

fn sanitize_node_for_json(
    value: &LogValue,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> LogValue {
    match value {
        LogValue::Null => LogValue::Null,
        LogValue::Bool(b) => LogValue::Bool(*b),
        LogValue::Int(n) => LogValue::Int(*n),
        LogValue::Float(n) => {
            if n.is_finite() {
                LogValue::Float(*n)
            } else {
                LogValue::Null
            }
        }
        LogValue::BigInt(s) => LogValue::String(format!("{s}n")),
        LogValue::String(s) => LogValue::String(s.clone()),
        LogValue::Date(iso) => LogValue::String(iso.clone()),
        LogValue::Bytes(bytes) => LogValue::Bytes(bytes.clone()),
        LogValue::Circular => LogValue::String("[Circular]".to_string()),
        LogValue::Unformattable => LogValue::String("[unformattable]".to_string()),
        LogValue::Error(err) => sanitize_error_for_json(err, depth, max_depth, ancestors),
        LogValue::Array(items) => {
            if depth >= max_depth {
                return LogValue::String("[Array]".to_string());
            }
            LogValue::Array(
                items
                    .iter()
                    .map(|item| sanitize_node_for_json(item, depth + 1, max_depth, ancestors))
                    .collect(),
            )
        }
        LogValue::Object(map) | LogValue::TaggedObject { fields: map, .. } => {
            if depth >= max_depth {
                return LogValue::String("[Object]".to_string());
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    sanitize_node_for_json(v, depth + 1, max_depth, ancestors),
                );
            }
            LogValue::Object(out)
        }
    }
}

/// Sanitizes a [`LogValue`] for safe JSON serialization (declarative redaction, bounded depth,
/// cycle handling, non-plain object flattening, and Error chain expansion) without mutating input.
pub fn sanitize_for_json(value: &LogValue, options: &SanitizeOptions) -> LogValue {
    let max_depth = options.max_depth.unwrap_or(DEFAULT_INSPECT_DEPTH);
    let compiled = options
        .redact
        .as_ref()
        .and_then(CompiledRedact::from_config);
    let effective = match &compiled {
        Some(c) => redact_value_compiled(value, c),
        None => Cow::Borrowed(value),
    };
    let mut ancestors = Vec::new();
    sanitize_node_for_json(effective.as_ref(), 0, max_depth, &mut ancestors)
}

fn truncate_error_for_postcard<'a>(
    err: &'a LogError,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    let pushed = if let Some(id) = err.id {
        ancestors.push(id);
        true
    } else {
        false
    };

    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        if cause.id.is_some_and(|id| ancestors.contains(&id)) {
            changed = true;
            new_cause = Some(None);
            extra_props.push(("cause".to_string(), LogValue::Circular));
        } else if depth + 1 >= max_depth {
            changed = true;
            new_cause = Some(None);
            extra_props.push((
                "cause".to_string(),
                LogValue::String("[Object]".to_string()),
            ));
        } else if let Cow::Owned(c) =
            truncate_error_for_postcard(cause, depth + 1, max_depth, ancestors)
        {
            changed = true;
            new_cause = Some(Some(Box::new(c)));
        }
    }

    if let Some(members) = &err.errors {
        if depth + 1 >= max_depth {
            changed = true;
            new_errors = Some(None);
            extra_props.push((
                "errors".to_string(),
                LogValue::String("[Array]".to_string()),
            ));
        } else {
            let mut out: Option<Vec<LogError>> = None;
            for (idx, member) in members.iter().enumerate() {
                if member.id.is_some_and(|id| ancestors.contains(&id)) {
                    let vec = out.get_or_insert_with(|| members[..idx].to_vec());
                    vec.push(LogError::new("[Circular]"));
                } else if let Cow::Owned(m) =
                    truncate_error_for_postcard(member, depth + 1, max_depth, ancestors)
                {
                    let vec = out.get_or_insert_with(|| members[..idx].to_vec());
                    vec.push(m);
                } else if let Some(vec) = out.as_mut() {
                    vec.push(member.clone());
                }
            }
            if let Some(vec) = out {
                changed = true;
                new_errors = Some(Some(vec));
            }
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let sup_cyc = sup.id.is_some_and(|id| ancestors.contains(&id));
        let pri_cyc = primary.id.is_some_and(|id| ancestors.contains(&id));
        if sup_cyc || pri_cyc || depth + 1 >= max_depth {
            changed = true;
            new_suppressed = Some(None);
            extra_props.push((
                "suppressed".to_string(),
                if sup_cyc {
                    LogValue::Circular
                } else {
                    LogValue::String("[Object]".to_string())
                },
            ));
            extra_props.push((
                "error".to_string(),
                if pri_cyc {
                    LogValue::Circular
                } else {
                    LogValue::String("[Object]".to_string())
                },
            ));
        } else {
            let s = truncate_error_for_postcard(sup, depth + 1, max_depth, ancestors);
            let p = truncate_error_for_postcard(primary, depth + 1, max_depth, ancestors);
            if matches!(s, Cow::Owned(_)) || matches!(p, Cow::Owned(_)) {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.into_owned()), Box::new(p.into_owned()))));
            }
        }
    }

    let mut new_props: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (k, v)) in err.properties.iter().enumerate() {
        match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
            Cow::Borrowed(_) => {
                if let Some(m) = new_props.as_mut() {
                    m.insert(k.clone(), v.clone());
                }
            }
            Cow::Owned(tv) => {
                let m = new_props.get_or_insert_with(|| {
                    err.properties
                        .iter()
                        .take(idx)
                        .map(|(pk, pv)| (pk.clone(), pv.clone()))
                        .collect()
                });
                m.insert(k.clone(), tv);
            }
        }
    }
    if new_props.is_some() {
        changed = true;
    }

    if pushed {
        ancestors.pop();
    }

    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = new_props.unwrap_or_else(|| err.properties.clone());
    for (k, v) in extra_props {
        properties.insert(k, v);
    }

    Cow::Owned(LogError {
        id: err.id,
        name: err.name.clone(),
        message: err.message.clone(),
        stack: err.stack.clone(),
        cause: new_cause.unwrap_or_else(|| err.cause.clone()),
        errors: new_errors.unwrap_or_else(|| err.errors.clone()),
        suppressed: new_suppressed.unwrap_or_else(|| err.suppressed.clone()),
        properties,
    })
}

fn truncate_value_for_postcard<'a>(
    value: &'a LogValue,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    match value {
        LogValue::Null
        | LogValue::Bool(_)
        | LogValue::Int(_)
        | LogValue::Float(_)
        | LogValue::BigInt(_)
        | LogValue::String(_)
        | LogValue::Date(_)
        | LogValue::Bytes(_)
        | LogValue::Circular
        | LogValue::Unformattable => Cow::Borrowed(value),
        LogValue::Array(_) if depth >= max_depth => {
            Cow::Owned(LogValue::String("[Array]".to_string()))
        }
        LogValue::Object(_) | LogValue::TaggedObject { .. } | LogValue::Error(_)
            if depth >= max_depth =>
        {
            Cow::Owned(LogValue::String("[Object]".to_string()))
        }
        LogValue::Array(items) => {
            let mut out: Option<Vec<LogValue>> = None;
            for (idx, item) in items.iter().enumerate() {
                match truncate_value_for_postcard(item, depth + 1, max_depth, ancestors) {
                    Cow::Borrowed(_) => {
                        if let Some(vec) = out.as_mut() {
                            vec.push(item.clone());
                        }
                    }
                    Cow::Owned(tv) => {
                        let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                        vec.push(tv);
                    }
                }
            }
            match out {
                Some(vec) => Cow::Owned(LogValue::Array(vec)),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::Object(map) => {
            let mut out: Option<BTreeMap<String, LogValue>> = None;
            for (idx, (k, v)) in map.iter().enumerate() {
                match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
                    Cow::Borrowed(_) => {
                        if let Some(m) = out.as_mut() {
                            m.insert(k.clone(), v.clone());
                        }
                    }
                    Cow::Owned(tv) => {
                        let m = out.get_or_insert_with(|| {
                            map.iter()
                                .take(idx)
                                .map(|(pk, pv)| (pk.clone(), pv.clone()))
                                .collect()
                        });
                        m.insert(k.clone(), tv);
                    }
                }
            }
            match out {
                Some(m) => Cow::Owned(LogValue::Object(m)),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::TaggedObject { tag, fields } => {
            let mut out: Option<BTreeMap<String, LogValue>> = None;
            for (idx, (k, v)) in fields.iter().enumerate() {
                match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
                    Cow::Borrowed(_) => {
                        if let Some(m) = out.as_mut() {
                            m.insert(k.clone(), v.clone());
                        }
                    }
                    Cow::Owned(tv) => {
                        let m = out.get_or_insert_with(|| {
                            fields
                                .iter()
                                .take(idx)
                                .map(|(pk, pv)| (pk.clone(), pv.clone()))
                                .collect()
                        });
                        m.insert(k.clone(), tv);
                    }
                }
            }
            match out {
                Some(m) => Cow::Owned(LogValue::TaggedObject {
                    tag: tag.clone(),
                    fields: m,
                }),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::Error(err) => {
            if err.id.is_some_and(|id| ancestors.contains(&id)) {
                return Cow::Owned(LogValue::Circular);
            }
            match truncate_error_for_postcard(err, depth, max_depth, ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(te) => Cow::Owned(LogValue::Error(te)),
            }
        }
    }
}

/// Encodes a [`Message`] into compact `postcard` binary bytes after applying optional
/// declarative redaction and bounded depth / cycle truncation without mutating the input.
pub fn encode_message_postcard(
    message: &Message,
    options: &SanitizeOptions,
) -> Result<Vec<u8>, postcard::Error> {
    let max_depth = options.max_depth.unwrap_or(DEFAULT_INSPECT_DEPTH);
    let compiled = options
        .redact
        .as_ref()
        .and_then(CompiledRedact::from_config);
    let redacted = match &compiled {
        Some(c) => redact_message_compiled(message, c),
        None => Cow::Borrowed(message),
    };

    let mut ancestors = Vec::new();
    let mut new_args: Option<Vec<LogValue>> = None;
    for (idx, arg) in redacted.args.iter().enumerate() {
        ancestors.clear();
        match truncate_value_for_postcard(arg, 0, max_depth, &mut ancestors) {
            Cow::Borrowed(_) => {
                if let Some(vec) = new_args.as_mut() {
                    vec.push(arg.clone());
                }
            }
            Cow::Owned(tv) => {
                let vec = new_args.get_or_insert_with(|| redacted.args[..idx].to_vec());
                vec.push(tv);
            }
        }
    }

    let mut new_bindings: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (k, v)) in redacted.bindings.iter().enumerate() {
        ancestors.clear();
        match truncate_value_for_postcard(v, 0, max_depth, &mut ancestors) {
            Cow::Borrowed(_) => {
                if let Some(m) = new_bindings.as_mut() {
                    m.insert(k.clone(), v.clone());
                }
            }
            Cow::Owned(tv) => {
                let m = new_bindings.get_or_insert_with(|| {
                    redacted
                        .bindings
                        .iter()
                        .take(idx)
                        .map(|(pk, pv)| (pk.clone(), pv.clone()))
                        .collect()
                });
                m.insert(k.clone(), tv);
            }
        }
    }

    if new_args.is_none() && new_bindings.is_none() {
        return redacted.to_postcard();
    }

    let prepared = Message {
        sn: redacted.sn,
        ts: redacted.ts,
        name: redacted.name.clone(),
        kind: redacted.kind,
        level: redacted.level,
        args: new_args.unwrap_or_else(|| redacted.args.clone()),
        fiber: redacted.fiber.clone(),
        bindings: new_bindings.map_or_else(|| Arc::clone(&redacted.bindings), Arc::new),
        trace_id: redacted.trace_id.clone(),
        span_id: redacted.span_id.clone(),
        trace_flags: redacted.trace_flags,
    };
    prepared.to_postcard()
}

/// Severity method name (`error`, `warn`, `info`, `debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggerType {
    Error,
    Warn,
    Info,
    Debug,
}

impl LoggerType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    pub const fn level(self) -> LoggerLevel {
        match self {
            Self::Error => LoggerLevel::Error,
            Self::Warn => LoggerLevel::Warn,
            Self::Info => LoggerLevel::Info,
            Self::Debug => LoggerLevel::Debug,
        }
    }
}

impl fmt::Display for LoggerType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error representation supporting `cause`, `AggregateError`, `SuppressedError`,
/// and own enumerable properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogError {
    /// Optional identity for deduplicating shared causes or cyclic graphs.
    pub id: Option<u64>,
    pub name: String,
    pub message: String,
    pub stack: Option<String>,
    pub cause: Option<Box<LogError>>,
    /// Non-`None` only for `AggregateError`.
    pub errors: Option<Vec<LogError>>,
    /// Non-`None` only for `SuppressedError`: `(suppressed, error)`.
    pub suppressed: Option<(Box<LogError>, Box<LogError>)>,
    /// Own enumerable properties attached to this error object.
    #[serde(default)]
    pub properties: BTreeMap<String, LogValue>,
}

impl LogError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "Error".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: None,
            suppressed: None,
            properties: BTreeMap::new(),
        }
    }

    pub fn with_id(mut self, id: u64) -> Self {
        self.id = Some(id);
        self
    }

    pub fn with_stack(mut self, stack: impl Into<String>) -> Self {
        self.stack = Some(stack.into());
        self
    }

    pub fn with_cause(mut self, cause: LogError) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    pub fn with_property(mut self, key: impl Into<String>, value: LogValue) -> Self {
        self.properties.insert(key.into(), value);
        self
    }

    pub fn with_properties<K, I>(mut self, properties: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        for (k, v) in properties {
            self.properties.insert(k.into(), v);
        }
        self
    }

    pub fn aggregate(errors: Vec<LogError>, message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "AggregateError".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: Some(errors),
            suppressed: None,
            properties: BTreeMap::new(),
        }
    }

    pub fn suppressed(error: LogError, suppressed: LogError, message: impl Into<String>) -> Self {
        Self {
            id: None,
            name: "SuppressedError".to_string(),
            message: message.into(),
            stack: None,
            cause: None,
            errors: None,
            suppressed: Some((Box::new(suppressed), Box::new(error))),
            properties: BTreeMap::new(),
        }
    }

    pub fn display_text(&self) -> String {
        if let Some(stack) = &self.stack
            && !stack.is_empty()
        {
            return stack.clone();
        }
        if self.message.is_empty() {
            self.name.clone()
        } else {
            format!("{}: {}", self.name, self.message)
        }
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            f.write_str(&self.name)
        } else {
            write!(f, "{}: {}", self.name, self.message)
        }
    }
}

/// Structured log argument value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// BigInt decimal representation (serialized as `"<digits>n"` in `%o`/`%O`).
    BigInt(String),
    String(String),
    Error(LogError),
    Array(Vec<LogValue>),
    Object(BTreeMap<String, LogValue>),
    /// Sentinel for circular object references.
    Circular,
    /// Sentinel for values that fail formatting.
    Unformattable,
    /// Non-plain structured object (class instance, custom-prototype object, or tagged map).
    TaggedObject {
        tag: String,
        fields: BTreeMap<String, LogValue>,
    },
    /// Atomic timestamp/date value (ISO-8601 string, never traversed by path redaction).
    Date(String),
    /// Atomic binary byte buffer (e.g., `Uint8Array` / `ArrayBuffer`, never traversed by path redaction).
    Bytes(Vec<u8>),
}

impl From<&str> for LogValue {
    fn from(s: &str) -> Self {
        Self::String(s.to_string())
    }
}

impl From<String> for LogValue {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<i64> for LogValue {
    fn from(n: i64) -> Self {
        Self::Int(n)
    }
}

impl From<f64> for LogValue {
    fn from(n: f64) -> Self {
        Self::Float(n)
    }
}

impl From<bool> for LogValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<LogError> for LogValue {
    fn from(err: LogError) -> Self {
        Self::Error(err)
    }
}

impl LogValue {
    pub fn object<K, I>(fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        Self::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    pub fn tagged_object<K, I>(tag: impl Into<String>, fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        Self::TaggedObject {
            tag: tag.into(),
            fields: fields.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        }
    }

    pub fn date(iso: impl Into<String>) -> Self {
        Self::Date(iso.into())
    }

    pub fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(bytes.into())
    }

    pub fn is_object_like(&self) -> bool {
        matches!(
            self,
            Self::Array(_)
                | Self::Object(_)
                | Self::TaggedObject { .. }
                | Self::Error(_)
                | Self::Circular
        )
    }

    pub fn to_display_string(&self) -> String {
        let mut out = String::new();
        self.write_display_into(&mut out);
        out
    }

    fn write_display_into<S: TextSink>(&self, out: &mut S) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(n) => write_js_number(out, *n),
            Self::BigInt(s) | Self::String(s) | Self::Date(s) => out.push_str(s),
            Self::Bytes(bytes) => {
                let _ = write!(out, "[Bytes({})]", bytes.len());
            }
            Self::Error(err) => {
                let _ = write!(out, "{err}");
            }
            Self::Array(_) | Self::Object(_) => out.push_str("[object Object]"),
            Self::TaggedObject { tag, .. } => {
                if tag.is_empty() {
                    out.push_str("[object Object]");
                } else {
                    out.push_str("[object ");
                    out.push_str(tag);
                    out.push_char(']');
                }
            }
            Self::Circular => out.push_str("[Circular]"),
            Self::Unformattable => out.push_str("[unformattable]"),
        }
    }

    pub fn to_number(&self) -> f64 {
        match self {
            Self::Null => 0.0,
            Self::Bool(true) => 1.0,
            Self::Bool(false) => 0.0,
            Self::Int(n) => *n as f64,
            Self::Float(n) => *n,
            Self::BigInt(s) => s.parse::<f64>().unwrap_or(f64::NAN),
            Self::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    0.0
                } else {
                    trimmed.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }

    /// Serializes a [`LogValue`] to JSON-like string matching `packages/logger/src/index.ts:L63-L74`.
    pub fn stringify(&self) -> Result<String, &'static str> {
        let mut out = String::new();
        self.write_stringify_into(&mut out)?;
        Ok(out)
    }

    fn write_stringify_into<S: TextSink>(&self, out: &mut S) -> Result<(), &'static str> {
        match self {
            Self::Null => {
                out.push_str("null");
                Ok(())
            }
            Self::Bool(true) => {
                out.push_str("true");
                Ok(())
            }
            Self::Bool(false) => {
                out.push_str("false");
                Ok(())
            }
            Self::Int(n) => {
                let _ = write!(out, "{n}");
                Ok(())
            }
            Self::Float(n) => {
                if n.is_finite() {
                    write_js_number(out, *n);
                } else {
                    out.push_str("null");
                }
                Ok(())
            }
            Self::BigInt(s) => {
                out.push_char('"');
                out.push_str(s);
                out.push_str("n\"");
                Ok(())
            }
            Self::String(s) | Self::Date(s) => {
                write_escaped_json_string(out, s);
                Ok(())
            }
            Self::Bytes(bytes) => {
                out.push_char('[');
                for (idx, b) in bytes.iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    let _ = write!(out, "{b}");
                }
                out.push_char(']');
                Ok(())
            }
            Self::Error(err) => {
                write_escaped_json_error(out, err);
                Ok(())
            }
            Self::Circular => {
                out.push_str("\"[Circular]\"");
                Ok(())
            }
            Self::Unformattable => Err("unformattable"),
            Self::Array(items) => {
                out.push_char('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    item.write_stringify_into(out)?;
                }
                out.push_char(']');
                Ok(())
            }
            Self::Object(map) | Self::TaggedObject { fields: map, .. } => {
                write_bindings_json_into(out, map)
            }
        }
    }
}

trait TextSink: fmt::Write {
    fn push_str(&mut self, s: &str);
    fn push_char(&mut self, ch: char);
}

impl TextSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        String::push(self, ch);
    }
}

fn write_spaces<S: TextSink>(out: &mut S, mut count: usize) {
    const SPACES: &str = "                                ";
    while count >= SPACES.len() {
        out.push_str(SPACES);
        count -= SPACES.len();
    }
    if count > 0 {
        out.push_str(&SPACES[..count]);
    }
}

fn write_color_prefix<S: TextSink>(out: &mut S, colors: Option<u8>, code: u8, decoration: &str) {
    let Some(depth) = colors else {
        return;
    };
    if depth == 0 {
        return;
    }
    out.push_str("\u{001b}[3");
    if code < 8 {
        let _ = write!(out, "{code}");
    } else {
        let _ = write!(out, "8;5;{code}");
    }
    if depth >= 2 {
        out.push_str(decoration);
    }
    out.push_char('m');
}

fn write_color_suffix<S: TextSink>(out: &mut S, colors: Option<u8>) {
    if matches!(colors, Some(depth) if depth > 0) {
        out.push_str("\u{001b}[0m");
    }
}

fn write_color<S: TextSink>(
    out: &mut S,
    colors: Option<u8>,
    code: u8,
    value: &str,
    decoration: &str,
) {
    write_color_prefix(out, colors, code, decoration);
    out.push_str(value);
    write_color_suffix(out, colors);
}

fn write_bindings_json_into<S: TextSink>(
    out: &mut S,
    map: &BTreeMap<String, LogValue>,
) -> Result<(), &'static str> {
    out.push_char('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push_char(',');
        }
        write_escaped_json_string(out, k);
        out.push_char(':');
        v.write_stringify_into(out)?;
    }
    out.push_char('}');
    Ok(())
}

fn write_bindings_json_or_empty(out: &mut String, map: &BTreeMap<String, LogValue>) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    let saved_len = out.len();
    if write_bindings_json_into(out, map).is_err() {
        out.truncate(saved_len);
        out.push_str("{}");
    }
}

fn write_js_number<S: TextSink>(out: &mut S, n: f64) {
    if n.is_nan() {
        out.push_str("NaN");
    } else if n.is_infinite() {
        if n.is_sign_positive() {
            out.push_str("Infinity");
        } else {
            out.push_str("-Infinity");
        }
    } else if n == 0.0 {
        out.push_char('0');
    } else if n.fract() == 0.0 && n.abs() < 1e20 {
        let _ = write!(out, "{n:.0}");
    } else {
        let _ = write!(out, "{n}");
    }
}

fn write_escaped_json_body<S: TextSink>(out: &mut S, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        if let Some(esc) = esc {
            out.push_str(esc);
        } else {
            let _ = write!(out, "\\u{:04x}", b);
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
}

fn write_escaped_json_string<S: TextSink>(out: &mut S, s: &str) {
    out.push_char('"');
    write_escaped_json_body(out, s);
    out.push_char('"');
}

fn write_escaped_json_error<S: TextSink>(out: &mut S, err: &LogError) {
    out.push_char('"');
    write_escaped_json_body(out, &err.name);
    if !err.message.is_empty() {
        out.push_str(": ");
        write_escaped_json_body(out, &err.message);
    }
    out.push_char('"');
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((decode_lower_hex_nibble(hi)? << 4) | decode_lower_hex_nibble(lo)?)
}

fn write_hex_lower(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

/// Compact W3C Trace Context identifier triple (`trace_id`, `span_id`, `trace_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceContext {
    /// 16-byte W3C trace identifier (must not be all-zero in valid `traceparent` headers).
    pub trace_id: [u8; 16],
    /// 8-byte W3C parent/span identifier (must not be all-zero in valid `traceparent` headers).
    pub span_id: [u8; 8],
    /// 8-bit W3C trace flags bitfield (bit 0 = sampled).
    pub trace_flags: u8,
}

impl TraceContext {
    /// Constructs a [`TraceContext`] from raw bytes and flags.
    pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
        Self {
            trace_id,
            span_id,
            trace_flags,
        }
    }

    /// Returns `true` if the W3C sampled flag (bit `0x01`) is set.
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    /// Formats `trace_id` as 32 lowercase hexadecimal characters.
    pub fn trace_id_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        write_hex_lower(&mut out, &self.trace_id);
        out
    }

    /// Formats `span_id` as 16 lowercase hexadecimal characters.
    pub fn span_id_hex(&self) -> String {
        let mut out = String::with_capacity(16);
        write_hex_lower(&mut out, &self.span_id);
        out
    }

    /// Formats `trace_flags` as 2 lowercase hexadecimal characters.
    pub fn trace_flags_hex(&self) -> String {
        let mut out = String::with_capacity(2);
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }

    /// Parses a fixed-length 55-byte W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    ///
    /// Rejects wrong lengths, invalid separators, non-lowercase hex digits, version `ff`,
    /// all-zero `trace_id`, and all-zero `span_id`.
    pub fn parse_traceparent(header: &str) -> Option<Self> {
        let bytes = header.as_bytes();
        if bytes.len() != 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
            return None;
        }
        let version = decode_lower_hex_byte(bytes[0], bytes[1])?;
        if version == 0xff {
            return None;
        }

        let mut trace_id = [0u8; 16];
        for (i, slot) in trace_id.iter_mut().enumerate() {
            let offset = 3 + i * 2;
            *slot = decode_lower_hex_byte(bytes[offset], bytes[offset + 1])?;
        }
        if trace_id == [0u8; 16] {
            return None;
        }

        let mut span_id = [0u8; 8];
        for (i, slot) in span_id.iter_mut().enumerate() {
            let offset = 36 + i * 2;
            *slot = decode_lower_hex_byte(bytes[offset], bytes[offset + 1])?;
        }
        if span_id == [0u8; 8] {
            return None;
        }

        let trace_flags = decode_lower_hex_byte(bytes[53], bytes[54])?;
        Some(Self {
            trace_id,
            span_id,
            trace_flags,
        })
    }

    /// Formats this context as a 55-byte W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    pub fn to_traceparent(&self) -> String {
        let mut out = String::with_capacity(55);
        out.push_str("00-");
        write_hex_lower(&mut out, &self.trace_id);
        out.push('-');
        write_hex_lower(&mut out, &self.span_id);
        out.push('-');
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }
}

thread_local! {
    static SYNC_TRACE_CONTEXT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static ASYNC_TRACE_CONTEXT: TraceContext;
}

struct SyncTraceContextGuard(Option<TraceContext>);

impl Drop for SyncTraceContextGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        SYNC_TRACE_CONTEXT.with(|cell| {
            if let Ok(mut guard) = cell.try_borrow_mut() {
                *guard = prev;
            }
        });
    }
}

/// Runs a synchronous closure with `ctx` installed in the current thread's trace context,
/// restoring any previous synchronous context when the closure returns or unwinds.
pub fn with_sync_trace_context<R>(ctx: TraceContext, f: impl FnOnce() -> R) -> R {
    let prev = SYNC_TRACE_CONTEXT.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut guard| guard.replace(ctx))
    });
    let _guard = SyncTraceContextGuard(prev);
    f()
}

/// Runs an asynchronous future with `ctx` bound to the current Tokio task in O(1) time.
#[cfg(not(target_arch = "wasm32"))]
pub async fn scope_trace_context<F>(ctx: TraceContext, fut: F) -> F::Output
where
    F: std::future::Future,
{
    ASYNC_TRACE_CONTEXT.scope(ctx, fut).await
}

/// Spawns a Tokio task with `ctx` automatically bound via [`scope_trace_context`].
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_with_trace_context<F>(ctx: TraceContext, fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_trace_context(ctx, fut))
}

/// Returns the active [`TraceContext`] from the innermost synchronous thread-local scope
/// or (on native targets) active Tokio task-local scope in O(1) time.
pub fn current_trace_context() -> Option<TraceContext> {
    let sync = SYNC_TRACE_CONTEXT.with(|cell| cell.try_borrow().ok().and_then(|g| *g));
    if sync.is_some() {
        return sync;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ASYNC_TRACE_CONTEXT.try_with(|ctx| *ctx).ok()
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

/// Structured log record emitted by [`Logger`] and delivered to exporters.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// Monotonically increasing sequence number assigned on dispatch.
    pub sn: u64,
    /// Dispatch timestamp in milliseconds since the Unix epoch.
    pub ts: u64,
    /// Logger name.
    pub name: Arc<str>,
    /// Severity method name.
    pub kind: LoggerType,
    /// Numeric severity level (`LoggerLevel`).
    pub level: u8,
    /// Raw arguments passed to the log call.
    pub args: Vec<LogValue>,
    /// Optional originating fiber identifier.
    pub fiber: Option<String>,
    /// Structured key-value bindings inherited from parent and child loggers.
    pub bindings: Arc<BTreeMap<String, LogValue>>,
    /// Optional W3C trace identifier (32 lowercase hex characters).
    pub trace_id: Option<String>,
    /// Optional W3C span identifier (16 lowercase hex characters).
    pub span_id: Option<String>,
    /// Optional W3C trace flags byte.
    pub trace_flags: Option<u8>,
}

#[derive(Serialize)]
struct MessageHumanRef<'a> {
    sn: u64,
    ts: u64,
    name: &'a str,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: &'a [LogValue],
    fiber: &'a Option<String>,
    bindings: &'a BTreeMap<String, LogValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_flags: &'a Option<u8>,
}

#[derive(Serialize)]
struct MessageBinaryRef<'a> {
    sn: u64,
    ts: u64,
    name: &'a str,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: &'a [LogValue],
    fiber: &'a Option<String>,
    bindings: &'a BTreeMap<String, LogValue>,
    trace_id: &'a Option<String>,
    span_id: &'a Option<String>,
    trace_flags: &'a Option<u8>,
}

#[derive(Deserialize)]
struct MessageWire {
    sn: u64,
    ts: u64,
    name: String,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: Vec<LogValue>,
    fiber: Option<String>,
    #[serde(default)]
    bindings: BTreeMap<String, LogValue>,
    #[serde(default)]
    trace_id: Option<String>,
    #[serde(default)]
    span_id: Option<String>,
    #[serde(default)]
    trace_flags: Option<u8>,
}

#[derive(Deserialize)]
struct LegacyMessageWire {
    sn: u64,
    ts: u64,
    name: String,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: Vec<LogValue>,
    fiber: Option<String>,
    #[serde(default)]
    bindings: BTreeMap<String, LogValue>,
}

impl Serialize for Message {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            MessageHumanRef {
                sn: self.sn,
                ts: self.ts,
                name: &self.name,
                kind: self.kind,
                level: self.level,
                args: &self.args,
                fiber: &self.fiber,
                bindings: &self.bindings,
                trace_id: &self.trace_id,
                span_id: &self.span_id,
                trace_flags: &self.trace_flags,
            }
            .serialize(serializer)
        } else {
            MessageBinaryRef {
                sn: self.sn,
                ts: self.ts,
                name: &self.name,
                kind: self.kind,
                level: self.level,
                args: &self.args,
                fiber: &self.fiber,
                bindings: &self.bindings,
                trace_id: &self.trace_id,
                span_id: &self.span_id,
                trace_flags: &self.trace_flags,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Message {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = MessageWire::deserialize(deserializer)?;
        Ok(Self {
            sn: wire.sn,
            ts: wire.ts,
            name: Arc::from(wire.name),
            kind: wire.kind,
            level: wire.level,
            args: wire.args,
            fiber: wire.fiber,
            bindings: Arc::new(wire.bindings),
            trace_id: wire.trace_id,
            span_id: wire.span_id,
            trace_flags: wire.trace_flags,
        })
    }
}

impl Message {
    /// Encodes this message using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes a [`Message`] from `postcard` binary bytes, falling back to legacy
    /// payloads encoded without trace context fields.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        match postcard::from_bytes::<Self>(bytes) {
            Ok(msg) => Ok(msg),
            Err(postcard::Error::DeserializeUnexpectedEnd) => {
                let legacy: LegacyMessageWire = postcard::from_bytes(bytes)?;
                Ok(Self {
                    sn: legacy.sn,
                    ts: legacy.ts,
                    name: Arc::from(legacy.name),
                    kind: legacy.kind,
                    level: legacy.level,
                    args: legacy.args,
                    fiber: legacy.fiber,
                    bindings: Arc::new(legacy.bindings),
                    trace_id: None,
                    span_id: None,
                    trace_flags: None,
                })
            }
            Err(err) => Err(err),
        }
    }
}

/// Custom placeholder formatter callback.
pub type FormatterFn =
    Arc<dyn Fn(&LogValue, &ExporterConfig, &Message) -> Result<String, String> + Send + Sync>;

fn deserialize_levels<'de, D>(deserializer: D) -> Result<Option<BTreeMap<String, u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Option::<BTreeMap<String, u8>>::deserialize(deserializer);
    }

    struct LevelEntry(u8);

    impl<'de> serde::Deserialize<'de> for LevelEntry {
        fn deserialize<D2>(deserializer: D2) -> Result<Self, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            struct Visitor;
            impl serde::de::Visitor<'_> for Visitor {
                type Value = LevelEntry;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(
                        "a numeric log level (0-255) or level name (error, warn, info, debug)",
                    )
                }

                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                    u8::try_from(v)
                        .map(LevelEntry)
                        .map_err(|_| E::custom(format!("log level out of u8 range: {v}")))
                }

                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                    u8::try_from(v)
                        .map(LevelEntry)
                        .map_err(|_| E::custom(format!("log level out of u8 range: {v}")))
                }

                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    parse_log_level(v)
                        .map(LevelEntry)
                        .ok_or_else(|| E::custom(format!("invalid log level: {v:?}")))
                }
            }
            deserializer.deserialize_any(Visitor)
        }
    }

    let opt = Option::<BTreeMap<String, LevelEntry>>::deserialize(deserializer)?;
    Ok(opt.map(|m| m.into_iter().map(|(k, v)| (k, v.0)).collect()))
}

/// Serializable configuration subset for an exporter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExporterMeta {
    /// Color depth (`None` or `Some(0)` to disable, `Some(1)` for 16-color, `Some(2+)` for 256-color).
    pub colors: Option<u8>,
    /// Maximum characters per formatted line before truncation (default `10240`).
    pub max_length: Option<usize>,
    /// Per-logger severity thresholds, with `"default"` as the fallback key.
    /// Accepts numeric integers or string level names (`error`, `warn`, `info`, `debug`) in human-readable formats.
    #[serde(default, deserialize_with = "deserialize_levels")]
    pub levels: Option<BTreeMap<String, u8>>,
    /// Output format mode (`pretty` [default], `json`, or `postcard`).
    #[serde(default)]
    pub format: OutputFormat,
    /// Optional declarative path-based redaction configuration.
    #[serde(default)]
    pub redact: Option<RedactConfig>,
}

/// Full exporter configuration including optional custom placeholder formatters.
#[derive(Clone, Default)]
pub struct ExporterConfig {
    pub meta: ExporterMeta,
    pub formatters: BTreeMap<char, FormatterFn>,
    compiled_redact: Option<Arc<CompiledRedact>>,
}

impl ExporterConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_colors(mut self, colors: Option<u8>) -> Self {
        self.meta.colors = colors;
        self
    }

    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.meta.max_length = Some(max_length);
        self
    }

    pub fn with_default_level(mut self, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert("default".to_string(), level);
        self
    }

    pub fn with_default_level_name(self, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_default_level(parsed))
    }

    pub fn with_level(mut self, name: impl Into<String>, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert(name.into(), level);
        self
    }

    pub fn with_level_name(self, name: impl Into<String>, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_level(name, parsed))
    }

    /// Merges all directives from `filter` into `meta.levels`.
    pub fn with_level_filter(mut self, filter: &LogLevelFilter) -> Self {
        if filter.is_empty() {
            return self;
        }
        let map = self.meta.levels.get_or_insert_with(BTreeMap::new);
        if let Some(default) = filter.default_level() {
            map.insert("default".to_string(), default);
        }
        for (target, level) in filter.targets() {
            map.insert(target.to_string(), level);
        }
        self
    }

    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.meta.format = format;
        self
    }

    pub fn with_redact(mut self, redact: RedactConfig) -> Self {
        self.compiled_redact = CompiledRedact::from_config(&redact).map(Arc::new);
        self.meta.redact = Some(redact);
        self
    }

    pub fn with_formatter(mut self, specifier: char, formatter: FormatterFn) -> Self {
        self.formatters.insert(specifier, formatter);
        self
    }

    fn sync_compiled_redact(&mut self) {
        self.compiled_redact = match &self.meta.redact {
            Some(redact) => match &self.compiled_redact {
                Some(compiled) if compiled.source == *redact => Some(Arc::clone(compiled)),
                _ => CompiledRedact::from_config(redact).map(Arc::new),
            },
            None => None,
        };
    }

    fn resolve_compiled_redact(&self) -> Option<Cow<'_, CompiledRedact>> {
        let redact = self.meta.redact.as_ref()?;
        if redact.paths.is_empty() {
            return None;
        }
        if let Some(compiled) = &self.compiled_redact
            && compiled.source == *redact
        {
            return Some(Cow::Borrowed(compiled.as_ref()));
        }
        CompiledRedact::from_config(redact).map(Cow::Owned)
    }
}

/// Outcome of delivering a message to an exporter.
#[derive(Debug, Clone, PartialEq)]
pub enum ExportOutcome {
    /// Delivered synchronously.
    Delivered,
    /// Failed synchronously with an error.
    Failed(LogError),
    /// Settling asynchronously; caller will invoke [`LoggerService::resolve_export`]
    /// or [`LoggerService::reject_export`] with the returned `(exporter_id, sn)`.
    Pending,
}

/// Log exporter sink.
pub trait Exporter: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn config(&self) -> Result<ExporterConfig, LogError>;
    fn export(&self, message: &Message) -> ExportOutcome;

    /// Returns a shared reference to the exporter's configuration to avoid per-dispatch cloning.
    #[allow(clippy::result_large_err)]
    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        self.config().map(Arc::new)
    }

    /// Exports a message that has already had service-wide and exporter-level redaction applied.
    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export(message)
    }

    /// Flushes any buffered output held by this exporter.
    fn flush(&self) {}

    #[doc(hidden)]
    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        _is_report: bool,
    ) -> ExportOutcome {
        self.export_pre_redacted(message)
    }

    #[doc(hidden)]
    fn attach_settlement(
        &self,
        _on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        _on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
    }

    #[doc(hidden)]
    fn detach_settlement(&self) {}
}

/// Default timestamp template prefixed by [`ConsoleExporter`] when `show_time` is enabled.
pub const DEFAULT_SHOW_TIME: &str = "yyyy-MM-dd hh:mm:ss ";

/// Horizontal alignment of logger name labels within [`LabelStyle::width`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabelAlign {
    #[default]
    Left,
    Right,
}

/// Layout options for logger name labels in [`ConsoleExporter`].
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
fn utc_parts_from_millis(ts_ms: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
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

fn write_timestamp_template(out: &mut String, template: &str, ts_ms: u64) -> usize {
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

fn write_duration_ms(out: &mut String, ms: u64) {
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

const SCRATCH_MAX_CAPACITY: usize = 64 * 1024;

thread_local! {
    #[cfg(target_arch = "wasm32")]
    static FORMAT_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(512));
    static MSG_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(256));
}

#[cfg(not(target_arch = "wasm32"))]
const THREAD_BUFFER_POOL_LIMIT: usize = 256;
#[cfg(not(target_arch = "wasm32"))]
const THREAD_SENDER_CACHE_LIMIT: usize = 8;

#[cfg(not(target_arch = "wasm32"))]
static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(not(target_arch = "wasm32"))]
static NEXT_BUFFER_POOL_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
struct ThreadBufferPool {
    id: u64,
    local_free: Vec<Vec<u8>>,
    return_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    return_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ThreadBufferPool {
    fn new() -> Self {
        let id = NEXT_BUFFER_POOL_ID.fetch_add(1, Ordering::Relaxed);
        let (return_tx, return_rx) = std::sync::mpsc::sync_channel(THREAD_BUFFER_POOL_LIMIT);
        Self {
            id,
            local_free: Vec::with_capacity(8),
            return_rx,
            return_tx,
        }
    }

    #[inline]
    fn acquire(&mut self) -> (String, u64) {
        if let Some(buf) = self.local_free.pop() {
            return (empty_vec_to_string(buf), self.id);
        }
        while let Ok(buf) = self.return_rx.try_recv() {
            if self.local_free.len() < THREAD_BUFFER_POOL_LIMIT {
                self.local_free.push(buf);
            }
        }
        if let Some(buf) = self.local_free.pop() {
            return (empty_vec_to_string(buf), self.id);
        }
        (String::with_capacity(512), self.id)
    }

    #[inline]
    fn release(&mut self, mut buf: Vec<u8>) {
        if self.local_free.len() < THREAD_BUFFER_POOL_LIMIT {
            buf.clear();
            if buf.capacity() > SCRATCH_MAX_CAPACITY {
                buf.shrink_to(SCRATCH_MAX_CAPACITY);
            }
            self.local_free.push(buf);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn empty_vec_to_string(mut buf: Vec<u8>) -> String {
    buf.clear();
    String::from_utf8(buf).unwrap_or_else(|_| String::with_capacity(512))
}

#[cfg(not(target_arch = "wasm32"))]
struct CachedSender {
    writer_id: u64,
    tx: std::sync::mpsc::SyncSender<ConsoleWriteOp>,
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static BUFFER_POOL: RefCell<ThreadBufferPool> = RefCell::new(ThreadBufferPool::new());
    static CONSOLE_SENDER_CACHE: RefCell<Vec<CachedSender>> = const { RefCell::new(Vec::new()) };
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn acquire_format_buffer() -> (String, u64) {
    BUFFER_POOL.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.acquire()
        } else {
            (String::with_capacity(512), 0)
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn release_format_buffer(buf: Vec<u8>) {
    let _ = BUFFER_POOL.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.release(buf);
        }
    });
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn current_thread_recycler() -> Option<(u64, std::sync::mpsc::SyncSender<Vec<u8>>)> {
    BUFFER_POOL
        .try_with(|cell| {
            cell.try_borrow()
                .ok()
                .map(|pool| (pool.id, pool.return_tx.clone()))
        })
        .ok()
        .flatten()
}

fn with_scratch_buf<R>(
    tls: &'static std::thread::LocalKey<RefCell<String>>,
    f: impl FnOnce(&mut String) -> R,
) -> R {
    tls.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            buf.clear();
            let result = f(&mut buf);
            if buf.capacity() > SCRATCH_MAX_CAPACITY {
                buf.clear();
                buf.shrink_to(SCRATCH_MAX_CAPACITY);
            }
            result
        } else {
            let mut fallback = String::with_capacity(256);
            f(&mut fallback)
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
enum ConsoleStream {
    Stdout,
    Stderr,
}

#[cfg(not(target_arch = "wasm32"))]
enum ConsoleWriteOp {
    Write {
        stream: ConsoleStream,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    },
    Flush(std::sync::mpsc::SyncSender<()>),
    Shutdown,
}

#[cfg(not(target_arch = "wasm32"))]
struct SettlementCallbacks {
    on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
    on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
}

#[cfg(not(target_arch = "wasm32"))]
enum WorkerSink {
    Stdio {
        stdout: std::io::BufWriter<std::io::Stdout>,
        stderr: std::io::BufWriter<std::io::Stderr>,
    },
    Single(std::io::BufWriter<Box<dyn Write + Send>>),
    Split {
        stdout: std::io::BufWriter<Box<dyn Write + Send>>,
        stderr: std::io::BufWriter<Box<dyn Write + Send>>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkerSink {
    fn is_single(&self) -> bool {
        matches!(self, Self::Single(_))
    }

    fn write_bytes(&mut self, stream: ConsoleStream, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
            Self::Single(writer) => writer.write_all(bytes),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
        }
    }

    fn flush_stream(&mut self, stream: ConsoleStream) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
        }
    }

    fn flush_all(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum SettlementEvent {
    Resolve(u64),
    Reject(u64, LogError),
}

#[cfg(not(target_arch = "wasm32"))]
impl SettlementEvent {
    fn sort_key(&self) -> (u64, u8) {
        match self {
            Self::Reject(sn, _) => (*sn, 0),
            Self::Resolve(sn) => (*sn, 1),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct BatchSettlement {
    single_dirty: bool,
    stdout_dirty: bool,
    stderr_dirty: bool,
    pending_single_sns: Vec<u64>,
    pending_stdout_sns: Vec<u64>,
    pending_stderr_sns: Vec<u64>,
    events: Vec<SettlementEvent>,
}

#[cfg(not(target_arch = "wasm32"))]
impl BatchSettlement {
    fn new() -> Self {
        Self {
            single_dirty: false,
            stdout_dirty: false,
            stderr_dirty: false,
            pending_single_sns: Vec::new(),
            pending_stdout_sns: Vec::new(),
            pending_stderr_sns: Vec::new(),
            events: Vec::new(),
        }
    }

    fn apply_write(
        &mut self,
        sink: &mut WorkerSink,
        stream: ConsoleStream,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
    ) {
        let is_single = sink.is_single();
        match sink.write_bytes(stream, bytes) {
            Ok(()) => {
                if is_single {
                    self.single_dirty = true;
                    if !is_report && sn > 0 {
                        self.pending_single_sns.push(sn);
                    }
                } else {
                    match stream {
                        ConsoleStream::Stdout => {
                            self.stdout_dirty = true;
                            if !is_report && sn > 0 {
                                self.pending_stdout_sns.push(sn);
                            }
                        }
                        ConsoleStream::Stderr => {
                            self.stderr_dirty = true;
                            if !is_report && sn > 0 {
                                self.pending_stderr_sns.push(sn);
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if !is_report && sn > 0 {
                    self.events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) => {
                if !is_report && sn > 0 {
                    self.events
                        .push(SettlementEvent::Reject(sn, LogError::new(err.to_string())));
                }
            }
        }
    }

    fn settle_flush_result(
        res: std::io::Result<()>,
        pending_sns: &mut Vec<u64>,
        events: &mut Vec<SettlementEvent>,
    ) {
        match res {
            Ok(()) => {
                for &sn in pending_sns.iter() {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                for &sn in pending_sns.iter() {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) => {
                if let Some(&first_sn) = pending_sns.iter().min() {
                    events.push(SettlementEvent::Reject(
                        first_sn,
                        LogError::new(err.to_string()),
                    ));
                }
            }
        }
        pending_sns.clear();
    }

    fn flush_and_settle(
        &mut self,
        sink: &mut WorkerSink,
        settlement: &Mutex<Option<SettlementCallbacks>>,
        has_settlement: &AtomicBool,
        force_flush: bool,
    ) {
        if sink.is_single() {
            if self.single_dirty || force_flush {
                let res = sink.flush_all();
                self.single_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_single_sns, &mut self.events);
            }
        } else {
            if self.stdout_dirty || force_flush {
                let res = sink.flush_stream(ConsoleStream::Stdout);
                self.stdout_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_stdout_sns, &mut self.events);
            }
            if self.stderr_dirty || force_flush {
                let res = sink.flush_stream(ConsoleStream::Stderr);
                self.stderr_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_stderr_sns, &mut self.events);
            }
        }

        if !self.events.is_empty() {
            if !has_settlement.load(Ordering::Acquire) {
                self.events.clear();
                return;
            }
            let callbacks = {
                let guard = lock(settlement);
                guard
                    .as_ref()
                    .map(|cb| (Arc::clone(&cb.on_resolve), Arc::clone(&cb.on_reject)))
            };
            if let Some((on_resolve, on_reject)) = callbacks {
                self.events.sort_by_key(SettlementEvent::sort_key);
                for event in self.events.drain(..) {
                    match event {
                        SettlementEvent::Resolve(sn) => on_resolve(sn),
                        SettlementEvent::Reject(sn, err) => on_reject(sn, err),
                    }
                }
            } else {
                self.events.clear();
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
type PendingRecyclerList = Arc<Mutex<Vec<(u64, std::sync::mpsc::SyncSender<Vec<u8>>)>>>;

#[cfg(not(target_arch = "wasm32"))]
fn worker_recycle_buffer(
    recyclers: &mut HashMap<u64, std::sync::mpsc::SyncSender<Vec<u8>>>,
    pending_recyclers: &PendingRecyclerList,
    has_pending_recyclers: &AtomicBool,
    recycler_id: u64,
    mut bytes: Vec<u8>,
) {
    if recycler_id == 0 {
        return;
    }
    if !recyclers.contains_key(&recycler_id) && has_pending_recyclers.swap(false, Ordering::AcqRel)
    {
        let mut guard = lock(pending_recyclers);
        for (id, tx) in guard.drain(..) {
            recyclers.insert(id, tx);
        }
    }
    if let Some(tx) = recyclers.get(&recycler_id) {
        bytes.clear();
        if bytes.capacity() > SCRATCH_MAX_CAPACITY {
            bytes.shrink_to(SCRATCH_MAX_CAPACITY);
        }
        if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = tx.try_send(bytes) {
            recyclers.remove(&recycler_id);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct BackgroundConsoleWriter {
    id: u64,
    sender: Mutex<Option<std::sync::mpsc::SyncSender<ConsoleWriteOp>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: AtomicU64,
    has_settlement: Arc<AtomicBool>,
    settlement: Arc<Mutex<Option<SettlementCallbacks>>>,
    shutdown_requested: Arc<AtomicBool>,
    has_pending_recyclers: Arc<AtomicBool>,
    pending_recyclers: PendingRecyclerList,
}

#[cfg(not(target_arch = "wasm32"))]
impl BackgroundConsoleWriter {
    fn spawn(mut sink: WorkerSink, capacity: usize) -> Self {
        let id = NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed);
        let cap = capacity.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<ConsoleWriteOp>(cap);
        let has_settlement = Arc::new(AtomicBool::new(false));
        let worker_has_settlement = Arc::clone(&has_settlement);
        let settlement = Arc::new(Mutex::new(None));
        let worker_settlement = Arc::clone(&settlement);
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown_requested);
        let has_pending_recyclers = Arc::new(AtomicBool::new(false));
        let worker_has_pending_recyclers = Arc::clone(&has_pending_recyclers);
        let pending_recyclers: PendingRecyclerList = Arc::new(Mutex::new(Vec::new()));
        let worker_pending_recyclers = Arc::clone(&pending_recyclers);
        let handle = std::thread::Builder::new()
            .name("cordis-logger-console".to_string())
            .spawn(move || {
                let mut batch = BatchSettlement::new();
                let mut recyclers: HashMap<u64, std::sync::mpsc::SyncSender<Vec<u8>>> =
                    HashMap::new();
                loop {
                    let first = match rx.try_recv() {
                        Ok(op) => op,
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            if worker_shutdown.load(Ordering::SeqCst) {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                break;
                            }
                            match rx.recv() {
                                Ok(op) => op,
                                Err(_) => {
                                    batch.flush_and_settle(
                                        &mut sink,
                                        &worker_settlement,
                                        &worker_has_settlement,
                                        true,
                                    );
                                    break;
                                }
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                true,
                            );
                            break;
                        }
                    };

                    match first {
                        ConsoleWriteOp::Write {
                            stream,
                            bytes,
                            sn,
                            is_report,
                            recycler_id,
                        } => {
                            batch.apply_write(&mut sink, stream, &bytes, sn, is_report);
                            worker_recycle_buffer(
                                &mut recyclers,
                                &worker_pending_recyclers,
                                &worker_has_pending_recyclers,
                                recycler_id,
                                bytes,
                            );
                        }
                        ConsoleWriteOp::Flush(ack) => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                false,
                            );
                            let _ = ack.send(());
                            continue;
                        }
                        ConsoleWriteOp::Shutdown => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                true,
                            );
                            break;
                        }
                    }

                    let mut shutdown = false;
                    loop {
                        match rx.try_recv() {
                            Ok(ConsoleWriteOp::Write {
                                stream,
                                bytes,
                                sn,
                                is_report,
                                recycler_id,
                            }) => {
                                batch.apply_write(&mut sink, stream, &bytes, sn, is_report);
                                worker_recycle_buffer(
                                    &mut recyclers,
                                    &worker_pending_recyclers,
                                    &worker_has_pending_recyclers,
                                    recycler_id,
                                    bytes,
                                );
                            }
                            Ok(ConsoleWriteOp::Flush(ack)) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    false,
                                );
                                let _ = ack.send(());
                                break;
                            }
                            Ok(ConsoleWriteOp::Shutdown) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                shutdown = true;
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Empty) => {
                                let force = worker_shutdown.load(Ordering::SeqCst);
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    force,
                                );
                                if force {
                                    shutdown = true;
                                }
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                shutdown = true;
                                break;
                            }
                        }
                    }
                    if shutdown {
                        break;
                    }
                }
                let _ = sink.flush_all();
            })
            .expect("failed to spawn cordis-logger console writer thread");
        Self {
            id,
            sender: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(handle)),
            dropped: AtomicU64::new(0),
            has_settlement,
            settlement,
            shutdown_requested,
            has_pending_recyclers,
            pending_recyclers,
        }
    }

    #[inline]
    fn try_send_lock_free(
        &self,
        op: ConsoleWriteOp,
    ) -> Result<(), std::sync::mpsc::TrySendError<ConsoleWriteOp>> {
        let writer_id = self.id;
        CONSOLE_SENDER_CACHE.with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                if let Some(pos) = cache.iter().position(|entry| entry.writer_id == writer_id) {
                    let res = cache[pos].tx.try_send(op);
                    if matches!(res, Err(std::sync::mpsc::TrySendError::Disconnected(_))) {
                        cache.remove(pos);
                    }
                    return res;
                }
                // Cold path: clone sender once per thread per writer and register this thread's recycler.
                let cloned = lock(&self.sender).clone();
                if let Some(tx) = cloned {
                    if let Some(recycler) = current_thread_recycler() {
                        lock(&self.pending_recyclers).push(recycler);
                        self.has_pending_recyclers.store(true, Ordering::Release);
                    }
                    let res = tx.try_send(op);
                    if !matches!(res, Err(std::sync::mpsc::TrySendError::Disconnected(_))) {
                        if cache.len() >= THREAD_SENDER_CACHE_LIMIT {
                            cache.remove(0);
                        }
                        cache.push(CachedSender { writer_id, tx });
                    }
                    return res;
                }
                return Err(std::sync::mpsc::TrySendError::Disconnected(op));
            }
            // Re-entrant fallback: lock sender directly.
            let guard = lock(&self.sender);
            match guard.as_ref() {
                Some(tx) => tx.try_send(op),
                None => Err(std::sync::mpsc::TrySendError::Disconnected(op)),
            }
        })
    }

    fn enqueue(
        &self,
        stream: ConsoleStream,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    ) -> ExportOutcome {
        if self.shutdown_requested.load(Ordering::Acquire) {
            if recycler_id != 0 {
                release_format_buffer(bytes);
            }
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return ExportOutcome::Failed(LogError::new(
                "console exporter background writer disconnected: record dropped",
            ));
        }
        let has_settlement = self.has_settlement.load(Ordering::Acquire);
        let sent = self.try_send_lock_free(ConsoleWriteOp::Write {
            stream,
            bytes,
            sn,
            is_report,
            recycler_id,
        });
        match sent {
            Ok(()) => {
                if has_settlement && !is_report && sn > 0 {
                    ExportOutcome::Pending
                } else {
                    ExportOutcome::Delivered
                }
            }
            Err(std::sync::mpsc::TrySendError::Full(op)) => {
                if let ConsoleWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "console exporter queue full (backpressure): record dropped",
                ))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(op)) => {
                if let ConsoleWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "console exporter background writer disconnected: record dropped",
                ))
            }
        }
    }

    fn flush(&self) {
        let tx = lock(&self.sender).clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(ConsoleWriteOp::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        *lock(&self.settlement) = Some(SettlementCallbacks {
            on_resolve,
            on_reject,
        });
        self.has_settlement.store(true, Ordering::Release);
    }

    fn detach_settlement(&self) {
        self.has_settlement.store(false, Ordering::Release);
        *lock(&self.settlement) = None;
    }

    fn shutdown_and_join(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        let writer_id = self.id;
        let _ = CONSOLE_SENDER_CACHE.try_with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                cache.retain(|entry| entry.writer_id != writer_id);
            }
        });
        if let Some(tx) = lock(&self.sender).take() {
            let _ = tx.try_send(ConsoleWriteOp::Shutdown);
            drop(tx);
        }
        if let Some(handle) = lock(&self.worker).take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

#[cfg(target_arch = "wasm32")]
enum ConsoleTarget {
    Stdio,
    SingleWriter(Mutex<Box<dyn Write + Send>>),
    SplitWriters {
        stdout: Mutex<Box<dyn Write + Send>>,
        stderr: Mutex<Box<dyn Write + Send>>,
    },
}

#[cfg(target_arch = "wasm32")]
fn handle_write_result(result: std::io::Result<()>) -> ExportOutcome {
    match result {
        Ok(()) => ExportOutcome::Delivered,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => ExportOutcome::Delivered,
        Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
    }
}

/// Built-in console exporter that formats log records using [`Logger::format`] (or
/// [`Logger::format_json`] / `postcard` according to [`ExporterMeta::format`]), routes
/// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets via a
/// bounded non-blocking background writer, swallows `EPIPE` (`BrokenPipe`) errors
/// gracefully, and acts as a safe no-op for stdio on `wasm32`.
pub struct ConsoleExporter {
    config: Arc<ExporterConfig>,
    stdout_colors: Option<u8>,
    stderr_colors: Option<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    writer: BackgroundConsoleWriter,
    #[cfg(target_arch = "wasm32")]
    target: ConsoleTarget,
    #[cfg(target_arch = "wasm32")]
    dropped: AtomicU64,
    label: LabelStyle,
    show_time: Option<String>,
    show_diff: bool,
    last_timestamp: Mutex<Option<u64>>,
}

impl Drop for ConsoleExporter {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.shutdown_and_join();
        }
    }
}

impl Default for ConsoleExporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleExporter {
    /// Creates a `ConsoleExporter` with independent auto-detected terminal color depths for
    /// `stdout` and `stderr`, routing `error`/`warn` to `stderr` and `info`/`debug` to `stdout`
    /// on native targets (and acting as a safe no-op on `wasm32`).
    pub fn new() -> Self {
        let (stdout_depth, stderr_depth) = detect_stream_color_depths();
        let stdout_colors = (stdout_depth > 0).then_some(stdout_depth);
        let stderr_colors = (stderr_depth > 0).then_some(stderr_depth);
        let config = if let Some(depth) = stdout_colors {
            ExporterConfig::new().with_colors(Some(depth))
        } else {
            ExporterConfig::new()
        };
        Self::with_config(config).with_stream_colors(stdout_colors, stderr_colors)
    }

    /// Creates a `ConsoleExporter` with an explicit [`ExporterConfig`], routing
    /// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets
    /// (and acting as a safe no-op on `wasm32`).
    pub fn with_config(mut config: ExporterConfig) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Stdio {
                    stdout: std::io::BufWriter::new(std::io::stdout()),
                    stderr: std::io::BufWriter::new(std::io::stderr()),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::Stdio,
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Creates a `ConsoleExporter` backed by a single custom [`Write`] sink (useful for
    /// deterministic tests and custom destinations on both native and `wasm32` targets).
    pub fn with_writer<W: Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
        Self::with_writer_capacity(config, writer, DEFAULT_CONSOLE_CHANNEL_CAPACITY)
    }

    /// Creates a `ConsoleExporter` backed by a single custom [`Write`] sink with an explicit
    /// bounded channel capacity on native targets (ignored on `wasm32`).
    pub fn with_writer_capacity<W: Write + Send + 'static>(
        mut config: ExporterConfig,
        writer: W,
        capacity: usize,
    ) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        #[cfg(target_arch = "wasm32")]
        let _ = capacity;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Single(std::io::BufWriter::new(Box::new(writer))),
                capacity,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SingleWriter(Mutex::new(Box::new(writer))),
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Creates a `ConsoleExporter` backed by separate `stdout` and `stderr` [`Write`] sinks,
    /// routing `error`/`warn` records to `stderr` and `info`/`debug` (plus binary `postcard`
    /// records) to `stdout`.
    pub fn with_writers<O, E>(mut config: ExporterConfig, stdout: O, stderr: E) -> Self
    where
        O: Write + Send + 'static,
        E: Write + Send + 'static,
    {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Split {
                    stdout: std::io::BufWriter::new(Box::new(stdout)),
                    stderr: std::io::BufWriter::new(Box::new(stderr)),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SplitWriters {
                stdout: Mutex::new(Box::new(stdout)),
                stderr: Mutex::new(Box::new(stderr)),
            },
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Overrides the ANSI color depths independently for `stdout` (`info`/`debug`) and
    /// `stderr` (`error`/`warn`).
    pub fn with_stream_colors(
        mut self,
        stdout_colors: Option<u8>,
        stderr_colors: Option<u8>,
    ) -> Self {
        self.stdout_colors = stdout_colors;
        self.stderr_colors = stderr_colors;
        self
    }

    #[inline]
    fn colors_for_kind(&self, kind: LoggerType) -> Option<u8> {
        if matches!(kind, LoggerType::Error | LoggerType::Warn) {
            self.stderr_colors
        } else {
            self.stdout_colors
        }
    }

    /// Configures label padding, margin, and alignment.
    pub fn with_label(mut self, label: LabelStyle) -> Self {
        self.label = label;
        self
    }

    /// Configures the timestamp template prefixed to each pretty-formatted message.
    /// Passing an empty string disables timestamps.
    pub fn with_show_time(mut self, template: impl Into<String>) -> Self {
        let tpl = template.into();
        self.show_time = if tpl.is_empty() { None } else { Some(tpl) };
        self
    }

    /// Enables or disables appending the elapsed delta since the previous rendered message.
    pub fn with_show_diff(mut self, show_diff: bool) -> Self {
        self.show_diff = show_diff;
        self
    }

    /// Seeds the previous timestamp used for `show_diff` calculations.
    pub fn with_initial_timestamp(self, ts_ms: u64) -> Self {
        *lock(&self.last_timestamp) = Some(ts_ms);
        self
    }

    /// Flushes all queued records to the underlying writer(s) and waits until flushing completes.
    pub fn flush(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.flush();
        }
        #[cfg(target_arch = "wasm32")]
        {
            match &self.target {
                ConsoleTarget::Stdio => {}
                ConsoleTarget::SingleWriter(writer) => {
                    let _ = lock(writer).flush();
                }
                ConsoleTarget::SplitWriters { stdout, stderr } => {
                    let _ = lock(stdout).flush();
                    let _ = lock(stderr).flush();
                }
            }
        }
    }

    /// Returns the number of records dropped due to channel backpressure.
    pub fn dropped_count(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.dropped_count()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.dropped.load(Ordering::Relaxed)
        }
    }

    /// Formats `message` into a single console text record (`Pretty` or `Json`), applying
    /// `self.config.meta.redact` when configured.
    pub fn render(&self, message: &Message) -> String {
        let effective = match &self.config.compiled_redact {
            Some(compiled) => redact_message_compiled(message, compiled),
            None => Cow::Borrowed(message),
        };
        self.render_pre_redacted(&effective)
    }

    fn render_pre_redacted(&self, message: &Message) -> String {
        let mut out = String::with_capacity(128);
        self.render_pre_redacted_into(message, &mut out);
        out
    }

    fn render_pre_redacted_into(&self, message: &Message, output: &mut String) {
        if self.config.meta.format == OutputFormat::Json {
            if self.show_diff {
                *lock(&self.last_timestamp) = Some(message.ts);
            }
            Logger::format_json_redacted_into(&self.config, message, output);
            return;
        }

        let colors = self.colors_for_kind(message.kind);
        let prefix = match message.kind {
            LoggerType::Error => "[E]",
            LoggerType::Warn => "[W]",
            LoggerType::Info => "[I]",
            LoggerType::Debug => "[D]",
        };
        let mut indent = 3 + self.label.margin;

        if let Some(tpl) = &self.show_time {
            write_color_prefix(output, colors, 8, "");
            indent += write_timestamp_template(output, tpl, message.ts);
            write_color_suffix(output, colors);
        }

        let code = Logger::code(&message.name, colors).unwrap_or(0);
        let name_width = message.name.chars().count();
        let pad_len = self.label.width.saturating_sub(name_width);

        match self.label.align {
            LabelAlign::Right => {
                write_spaces(output, pad_len);
                write_color(output, colors, code, &message.name, ";1");
                write_spaces(output, self.label.margin);
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                indent += self.label.width + self.label.margin;
            }
            LabelAlign::Left => {
                output.push_str(prefix);
                write_spaces(output, self.label.margin);
                write_color(output, colors, code, &message.name, ";1");
                write_spaces(output, pad_len);
                write_spaces(output, self.label.margin);
            }
        }

        Logger::format_redacted_with_colors_into(&self.config, message, colors, indent, output);

        if !message.bindings.is_empty() {
            output.push(' ');
            write_bindings_json_or_empty(output, &message.bindings);
        }

        if let Some(trace_id) = &message.trace_id {
            output.push_str(" trace_id=");
            output.push_str(trace_id);
        }
        if let Some(span_id) = &message.span_id {
            output.push_str(" span_id=");
            output.push_str(span_id);
        }
        if let Some(trace_flags) = message.trace_flags {
            output.push_str(" trace_flags=");
            write_hex_lower(output, &[trace_flags]);
        }

        if self.show_diff {
            let prev_ts = {
                let mut guard = lock(&self.last_timestamp);
                guard.replace(message.ts)
            };
            if let Some(prev) = prev_ts {
                let diff = message.ts.saturating_sub(prev);
                write_color_prefix(output, colors, code, "");
                output.push_str(" +");
                write_duration_ms(output, diff);
                write_color_suffix(output, colors);
            }
        }
    }

    fn encode_pre_redacted(&self, message: &Message) -> Result<EncodedRecord, postcard::Error> {
        Logger::encode_redacted(&self.config, message)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn write_owned_line_bytes(
        &self,
        kind: LoggerType,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    ) -> ExportOutcome {
        let stream = if matches!(kind, LoggerType::Error | LoggerType::Warn) {
            ConsoleStream::Stderr
        } else {
            ConsoleStream::Stdout
        };
        self.writer
            .enqueue(stream, bytes, sn, is_report, recycler_id)
    }

    #[cfg(target_arch = "wasm32")]
    fn write_line_bytes(
        &self,
        kind: LoggerType,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
    ) -> ExportOutcome {
        let to_stderr = matches!(kind, LoggerType::Error | LoggerType::Warn);
        let _ = (sn, is_report);
        match &self.target {
            ConsoleTarget::Stdio => {
                let _ = (to_stderr, bytes);
                ExportOutcome::Delivered
            }
            ConsoleTarget::SingleWriter(writer) => {
                let mut guard = lock(writer);
                handle_write_result(guard.write_all(bytes))
            }
            ConsoleTarget::SplitWriters { stdout, stderr } => {
                let target = if to_stderr { stderr } else { stdout };
                let mut guard = lock(target);
                handle_write_result(guard.write_all(bytes))
            }
        }
    }

    fn write_bytes(&self, bytes: Vec<u8>, sn: u64, is_report: bool) -> ExportOutcome {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer
                .enqueue(ConsoleStream::Stdout, bytes, sn, is_report, 0)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (sn, is_report);
            match &self.target {
                ConsoleTarget::Stdio => {
                    let _ = bytes;
                    ExportOutcome::Delivered
                }
                ConsoleTarget::SingleWriter(writer) => {
                    let mut guard = lock(writer);
                    handle_write_result(guard.write_all(&bytes))
                }
                ConsoleTarget::SplitWriters { stdout, .. } => {
                    let mut guard = lock(stdout);
                    handle_write_result(guard.write_all(&bytes))
                }
            }
        }
    }
}

impl Exporter for ConsoleExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok((*self.config).clone())
    }

    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        Ok(Arc::clone(&self.config))
    }

    fn export(&self, message: &Message) -> ExportOutcome {
        let effective = match &self.config.compiled_redact {
            Some(compiled) => redact_message_compiled(message, compiled),
            None => Cow::Borrowed(message),
        };
        self.export_pre_redacted(&effective)
    }

    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export_pre_redacted_with_context(message, false)
    }

    fn flush(&self) {
        ConsoleExporter::flush(self);
    }

    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        is_report: bool,
    ) -> ExportOutcome {
        if self.config.meta.format == OutputFormat::Postcard {
            return match self.encode_pre_redacted(message) {
                Ok(EncodedRecord::Binary(bytes)) => self.write_bytes(bytes, message.sn, is_report),
                Ok(EncodedRecord::Text(mut text)) => {
                    text.push('\n');
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        self.write_owned_line_bytes(
                            message.kind,
                            text.into_bytes(),
                            message.sn,
                            is_report,
                            0,
                        )
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        self.write_line_bytes(message.kind, text.as_bytes(), message.sn, is_report)
                    }
                }
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (mut buf, recycler_id) = acquire_format_buffer();
            self.render_pre_redacted_into(message, &mut buf);
            buf.push('\n');
            self.write_owned_line_bytes(
                message.kind,
                buf.into_bytes(),
                message.sn,
                is_report,
                recycler_id,
            )
        }
        #[cfg(target_arch = "wasm32")]
        {
            with_scratch_buf(&FORMAT_SCRATCH, |buf| {
                self.render_pre_redacted_into(message, buf);
                buf.push('\n');
                self.write_line_bytes(message.kind, buf.as_bytes(), message.sn, is_report)
            })
        }
    }

    fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.attach_settlement(on_resolve, on_reject);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (on_resolve, on_reject);
        }
    }

    fn detach_settlement(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.detach_settlement();
        }
    }
}

/// Static utility methods and named logging facade.
#[derive(Clone)]
pub struct Logger {
    pub name: String,
    pub level: Option<u8>,
    pub fiber: Option<String>,
    pub bindings: Arc<BTreeMap<String, LogValue>>,
    pub trace_context: Option<TraceContext>,
    shared_name: Arc<str>,
    service: LoggerService,
}

impl Logger {
    /// Wrap `value` in ANSI color escape sequences according to `colors`, or return
    /// `value` unchanged when color output is disabled (`None` or `Some(0)`).
    pub fn color(colors: Option<u8>, code: u8, value: &str, decoration: &str) -> String {
        let mut out = String::with_capacity(value.len() + 16);
        write_color(&mut out, colors, code, value, decoration);
        out
    }

    /// Compute a deterministic ANSI palette index for `name` based on color depth `level`.
    ///
    /// Preserves exact JavaScript 32-bit signed integer wrapping arithmetic from
    /// `packages/logger/src/index.ts:L301-L309`.
    pub fn code(name: &str, level: Option<u8>) -> Option<u8> {
        let depth = level?;
        if depth == 0 {
            return None;
        }
        let mut hash: i32 = 0;
        for unit in name.encode_utf16() {
            hash = hash
                .wrapping_shl(3)
                .wrapping_sub(hash)
                .wrapping_add(unit as i32)
                .wrapping_add(13);
        }
        let palette: &[u8] = if depth >= 2 { &C256 } else { &C16 };
        let idx = (hash.unsigned_abs() as usize) % palette.len();
        Some(palette[idx])
    }

    /// Format `message` into text using `exporter.formatters` (falling back to
    /// built-in formatters) and truncating each line to `exporter.meta.max_length`
    /// (default `10240`). Applies `exporter.meta.redact` before formatting when configured.
    pub fn format(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::format_redacted(exporter, &effective)
    }

    fn format_redacted(exporter: &ExporterConfig, message: &Message) -> String {
        Self::format_redacted_with_colors(exporter, message, exporter.meta.colors)
    }

    fn format_redacted_with_colors(
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
    ) -> String {
        let mut out = String::with_capacity(64);
        Self::format_redacted_with_colors_into(exporter, message, colors, 0, &mut out);
        out
    }

    fn format_redacted_with_colors_into(
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        indent: usize,
        out: &mut String,
    ) {
        let max_length = exporter.meta.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        let mut writer = LineTruncatingWriter::new(out, max_length, indent);

        let arg_idx = match message.args.first() {
            Some(LogValue::Error(err)) => {
                if let Some(custom) = exporter.formatters.get(&'s') {
                    let val = LogValue::String(err.display_text());
                    match custom(&val, exporter, message) {
                        Ok(s) => writer.push_str(&s),
                        Err(_) => writer.push_str("[unformattable]"),
                    }
                } else {
                    write_error_display_text(&mut writer, err);
                }
                1
            }
            Some(LogValue::String(template)) => Self::format_template_into(
                template,
                &message.args,
                1,
                exporter,
                message,
                colors,
                &mut writer,
            ),
            _ => Self::format_template_into(
                "%o",
                &message.args,
                0,
                exporter,
                message,
                colors,
                &mut writer,
            ),
        };

        let custom_o = exporter.formatters.get(&'o');
        for arg in message.args.iter().skip(arg_idx) {
            writer.push_char(' ');
            if arg.is_object_like() {
                if let Some(custom) = custom_o {
                    match custom(arg, exporter, message) {
                        Ok(s) => writer.push_str(&s),
                        Err(_) => writer.push_str("[unformattable]"),
                    }
                } else {
                    write_builtin_into('o', arg, colors, message, &mut writer);
                }
            } else {
                arg.write_display_into(&mut writer);
            }
        }

        writer.finish();
    }

    fn format_template_into(
        template: &str,
        args: &[LogValue],
        mut arg_idx: usize,
        exporter: &ExporterConfig,
        message: &Message,
        colors: Option<u8>,
        writer: &mut LineTruncatingWriter<'_>,
    ) -> usize {
        let bytes = template.as_bytes();
        let mut pos = 0;
        let mut seg_start = 0;
        while pos < bytes.len() {
            if bytes[pos] == b'%' && pos + 1 < bytes.len() {
                let next_byte = bytes[pos + 1];
                if next_byte == b'%' {
                    if seg_start < pos {
                        writer.push_str(&template[seg_start..pos]);
                    }
                    writer.push_char('%');
                    pos += 2;
                    seg_start = pos;
                    continue;
                }
                if next_byte.is_ascii_alphabetic() {
                    let next = next_byte as char;
                    if let Some(custom) = exporter.formatters.get(&next) {
                        if seg_start < pos {
                            writer.push_str(&template[seg_start..pos]);
                        }
                        let val = args.get(arg_idx).unwrap_or(&LogValue::Null);
                        if arg_idx < args.len() {
                            arg_idx += 1;
                        }
                        match custom(val, exporter, message) {
                            Ok(s) => writer.push_str(&s),
                            Err(_) => writer.push_str("[unformattable]"),
                        }
                        pos += 2;
                        seg_start = pos;
                        continue;
                    }
                    if is_builtin_specifier(next) {
                        if seg_start < pos {
                            writer.push_str(&template[seg_start..pos]);
                        }
                        let val = args.get(arg_idx).unwrap_or(&LogValue::Null);
                        if arg_idx < args.len() {
                            arg_idx += 1;
                        }
                        write_builtin_into(next, val, colors, message, writer);
                        pos += 2;
                        seg_start = pos;
                        continue;
                    }
                }
            }
            pos += 1;
        }
        if seg_start < bytes.len() {
            writer.push_str(&template[seg_start..]);
        }
        arg_idx
    }

    /// Formats `message` as a single-line NDJSON record containing `ts`, `level`, `type`, `name`,
    /// `msg`, and merged `bindings`, applying `exporter.meta.redact` before encoding.
    pub fn format_json(exporter: &ExporterConfig, message: &Message) -> String {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::format_json_redacted(exporter, &effective)
    }

    fn format_json_redacted(exporter: &ExporterConfig, message: &Message) -> String {
        let mut out = String::with_capacity(128);
        Self::format_json_redacted_into(exporter, message, &mut out);
        out
    }

    fn format_json_redacted_into(exporter: &ExporterConfig, message: &Message, out: &mut String) {
        use std::fmt::Write as _;
        with_scratch_buf(&MSG_SCRATCH, |msg_buf| {
            if exporter.formatters.is_empty()
                || (exporter.meta.colors.is_none() && exporter.meta.redact.is_none())
            {
                Self::format_redacted_with_colors_into(exporter, message, None, 0, msg_buf);
            } else {
                let mut plain_cfg = exporter.clone();
                plain_cfg.meta.colors = None;
                plain_cfg.meta.redact = None;
                plain_cfg.compiled_redact = None;
                Self::format_redacted_with_colors_into(&plain_cfg, message, None, 0, msg_buf);
            }

            let _ = write!(
                out,
                "{{\"ts\":{},\"level\":{},\"type\":",
                message.ts, message.level
            );
            write_escaped_json_string(out, message.kind.as_str());
            out.push_str(",\"name\":");
            write_escaped_json_string(out, &message.name);
            out.push_str(",\"msg\":");
            write_escaped_json_string(out, msg_buf);
            if let Some(trace_id) = &message.trace_id {
                out.push_str(",\"trace_id\":");
                write_escaped_json_string(out, trace_id);
            }
            if let Some(span_id) = &message.span_id {
                out.push_str(",\"span_id\":");
                write_escaped_json_string(out, span_id);
            }
            if let Some(trace_flags) = message.trace_flags {
                let _ = write!(out, ",\"trace_flags\":{trace_flags}");
            }
            out.push_str(",\"bindings\":");
            write_bindings_json_or_empty(out, &message.bindings);
            out.push('}');
        });
    }

    /// Encodes `message` according to `exporter.meta.format` (`Pretty`, `Json`, or `Postcard`),
    /// applying `exporter.meta.redact` before formatting or encoding.
    pub fn encode(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        let effective = match exporter.resolve_compiled_redact() {
            Some(compiled) => redact_message_compiled(message, &compiled),
            None => Cow::Borrowed(message),
        };
        Self::encode_redacted(exporter, &effective)
    }

    fn encode_redacted(
        exporter: &ExporterConfig,
        message: &Message,
    ) -> Result<EncodedRecord, postcard::Error> {
        match exporter.meta.format {
            OutputFormat::Pretty => Ok(EncodedRecord::Text(Self::format_redacted(
                exporter, message,
            ))),
            OutputFormat::Json => Ok(EncodedRecord::Text(Self::format_json_redacted(
                exporter, message,
            ))),
            OutputFormat::Postcard => Ok(EncodedRecord::Binary(message.to_postcard()?)),
        }
    }

    /// Creates a child [`Logger`] that inherits this logger's bindings and merges `bindings`
    /// without mutating the parent logger.
    pub fn child<K, I>(&self, bindings: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        let overrides: BTreeMap<String, LogValue> =
            bindings.into_iter().map(|(k, v)| (k.into(), v)).collect();
        let merged = if overrides.is_empty() {
            Arc::clone(&self.bindings)
        } else {
            Arc::new(merge_bindings(&self.bindings, &overrides))
        };
        let shared_name = if self.shared_name.as_ref() == self.name.as_str() {
            Arc::clone(&self.shared_name)
        } else {
            Arc::from(self.name.as_str())
        };
        Self {
            name: self.name.clone(),
            level: self.level,
            fiber: self.fiber.clone(),
            bindings: merged,
            trace_context: self.trace_context,
            shared_name,
            service: self.service.clone(),
        }
    }

    /// Creates a child [`Logger`] that inherits this logger's bindings, merges `bindings`,
    /// and sets an explicit severity level override (`None` clears any inherited override)
    /// without mutating the parent logger.
    pub fn child_with_level<K, I>(&self, bindings: I, level: Option<u8>) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        let mut child = self.child(bindings);
        child.level = level;
        child
    }

    /// Returns a cloned [`Logger`] with an overridden severity level without mutating `self`.
    pub fn with_level(&self, level: Option<u8>) -> Self {
        let mut cloned = self.clone();
        cloned.level = level;
        cloned
    }

    /// Returns a cloned [`Logger`] bound to an explicit [`TraceContext`] without mutating `self`.
    ///
    /// Explicit logger trace context takes precedence over any active task-local or
    /// thread-local trace context during dispatch.
    pub fn with_trace_context(&self, ctx: TraceContext) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = Some(ctx);
        cloned
    }

    /// Returns a cloned [`Logger`] with any explicit [`TraceContext`] cleared without mutating `self`.
    pub fn without_trace_context(&self) -> Self {
        let mut cloned = self.clone();
        cloned.trace_context = None;
        cloned
    }

    #[inline]
    fn resolved_shared_name(&self) -> Cow<'_, Arc<str>> {
        if self.shared_name.as_ref() == self.name.as_str() {
            Cow::Borrowed(&self.shared_name)
        } else {
            Cow::Owned(Arc::from(self.name.as_str()))
        }
    }

    pub fn error(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Error,
            LoggerLevel::Error.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn warn(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Warn,
            LoggerLevel::Warn.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn info(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Info,
            LoggerLevel::Info.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }

    pub fn debug(&self, args: Vec<LogValue>) {
        let name = self.resolved_shared_name();
        self.service.log_shared_with_trace(
            LoggerType::Debug,
            LoggerLevel::Debug.as_u8(),
            args,
            name.as_ref(),
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
            self.trace_context,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CsiParamState {
    Empty,
    SingleZero,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi(CsiParamState),
    OscStart,
    Osc8ExpectSemi,
    Osc8Params,
    Osc8Uri { has_uri: bool },
    OscOther,
    OscEsc { is_osc8: bool, has_uri: bool },
}

struct LineTruncatingWriter<'a> {
    out: &'a mut String,
    max_length: usize,
    indent: usize,
    line_chars: usize,
    truncated: bool,
    pending_cr: bool,
    ansi_state: AnsiState,
    sgr_active: bool,
    osc8_active: bool,
}

#[derive(Clone, Copy)]
struct LineWriterCheckpoint {
    out_len: usize,
    line_chars: usize,
    truncated: bool,
    pending_cr: bool,
    ansi_state: AnsiState,
    sgr_active: bool,
    osc8_active: bool,
}

impl<'a> LineTruncatingWriter<'a> {
    fn new(out: &'a mut String, max_length: usize, indent: usize) -> Self {
        Self {
            out,
            max_length,
            indent,
            line_chars: 0,
            truncated: false,
            pending_cr: false,
            ansi_state: AnsiState::Normal,
            sgr_active: false,
            osc8_active: false,
        }
    }

    fn checkpoint(&self) -> LineWriterCheckpoint {
        LineWriterCheckpoint {
            out_len: self.out.len(),
            line_chars: self.line_chars,
            truncated: self.truncated,
            pending_cr: self.pending_cr,
            ansi_state: self.ansi_state,
            sgr_active: self.sgr_active,
            osc8_active: self.osc8_active,
        }
    }

    fn restore(&mut self, cp: LineWriterCheckpoint) {
        self.out.truncate(cp.out_len);
        self.line_chars = cp.line_chars;
        self.truncated = cp.truncated;
        self.pending_cr = cp.pending_cr;
        self.ansi_state = cp.ansi_state;
        self.sgr_active = cp.sgr_active;
        self.osc8_active = cp.osc8_active;
    }

    #[inline]
    fn emit_regular_char(&mut self, ch: char) {
        if !self.truncated {
            if self.line_chars < self.max_length {
                self.out.push(ch);
                self.line_chars += 1;
            } else {
                if self.osc8_active {
                    self.out.push_str("\u{001b}]8;;\u{001b}\\");
                    self.osc8_active = false;
                }
                if self.sgr_active {
                    self.out.push_str("\u{001b}[0m");
                    self.sgr_active = false;
                }
                self.out.push_str("...");
                self.truncated = true;
            }
        }
    }

    #[inline]
    fn emit_newline(&mut self) {
        self.out.push('\n');
        if self.indent > 0 {
            write_spaces(self.out, self.indent);
        }
        self.line_chars = 0;
        self.truncated = false;
        self.ansi_state = AnsiState::Normal;
    }

    fn finish(mut self) {
        if self.pending_cr {
            self.pending_cr = false;
            self.emit_regular_char('\r');
        }
        if self.ansi_state == AnsiState::Esc {
            self.ansi_state = AnsiState::Normal;
            self.emit_regular_char('\u{001b}');
        }
    }
}

impl fmt::Write for LineTruncatingWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        TextSink::push_str(self, s);
        Ok(())
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        TextSink::push_char(self, c);
        Ok(())
    }
}

impl TextSink for LineTruncatingWriter<'_> {
    fn push_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if !self.pending_cr
            && !self.truncated
            && self.ansi_state == AnsiState::Normal
            && s.is_ascii()
            && self.line_chars.saturating_add(s.len()) <= self.max_length
            && !s
                .as_bytes()
                .iter()
                .any(|&b| b == b'\n' || b == b'\r' || b == 0x1b)
        {
            self.out.push_str(s);
            self.line_chars += s.len();
            return;
        }
        for ch in s.chars() {
            self.push_char(ch);
        }
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        if self.pending_cr {
            self.pending_cr = false;
            if ch == '\n' {
                self.emit_newline();
                return;
            }
            self.emit_regular_char('\r');
        }
        if ch == '\r' {
            if self.ansi_state == AnsiState::Esc {
                self.ansi_state = AnsiState::Normal;
                self.emit_regular_char('\u{001b}');
            } else if self.ansi_state != AnsiState::Normal {
                self.ansi_state = AnsiState::Normal;
            }
            self.pending_cr = true;
            return;
        }
        if ch == '\n' {
            if self.ansi_state == AnsiState::Esc {
                self.ansi_state = AnsiState::Normal;
                self.emit_regular_char('\u{001b}');
            }
            self.emit_newline();
            return;
        }
        if self.truncated {
            return;
        }

        match self.ansi_state {
            AnsiState::Normal => {
                if ch == '\u{001b}' {
                    self.ansi_state = AnsiState::Esc;
                } else {
                    self.emit_regular_char(ch);
                }
            }
            AnsiState::Esc => match ch {
                '[' => {
                    self.out.push_str("\u{001b}[");
                    self.ansi_state = AnsiState::Csi(CsiParamState::Empty);
                }
                ']' => {
                    self.out.push_str("\u{001b}]");
                    self.ansi_state = AnsiState::OscStart;
                }
                _ => {
                    self.ansi_state = AnsiState::Normal;
                    self.emit_regular_char('\u{001b}');
                    if !self.truncated {
                        if ch == '\u{001b}' {
                            self.ansi_state = AnsiState::Esc;
                        } else {
                            self.emit_regular_char(ch);
                        }
                    }
                }
            },
            AnsiState::Csi(param) => {
                let code = ch as u32;
                if (0x20..=0x3f).contains(&code) {
                    self.out.push(ch);
                    self.ansi_state = AnsiState::Csi(match (param, ch) {
                        (CsiParamState::Empty | CsiParamState::SingleZero, '0') => {
                            CsiParamState::SingleZero
                        }
                        _ => CsiParamState::Other,
                    });
                } else if (0x40..=0x7e).contains(&code) {
                    self.out.push(ch);
                    if ch == 'm' {
                        self.sgr_active = matches!(param, CsiParamState::Other);
                    }
                    self.ansi_state = AnsiState::Normal;
                } else {
                    self.ansi_state = AnsiState::Normal;
                    if ch == '\u{001b}' {
                        self.ansi_state = AnsiState::Esc;
                    } else {
                        self.emit_regular_char(ch);
                    }
                }
            }
            AnsiState::OscStart => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    '8' => AnsiState::Osc8ExpectSemi,
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::OscOther,
                };
            }
            AnsiState::Osc8ExpectSemi => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    ';' => AnsiState::Osc8Params,
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::OscOther,
                };
            }
            AnsiState::Osc8Params => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    ';' => AnsiState::Osc8Uri { has_uri: false },
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::Osc8Params,
                };
            }
            AnsiState::Osc8Uri { has_uri } => {
                self.out.push(ch);
                match ch {
                    '\u{0007}' => {
                        self.osc8_active = has_uri;
                        self.ansi_state = AnsiState::Normal;
                    }
                    '\u{001b}' => {
                        self.ansi_state = AnsiState::OscEsc {
                            is_osc8: true,
                            has_uri,
                        };
                    }
                    _ => {
                        self.ansi_state = AnsiState::Osc8Uri { has_uri: true };
                    }
                }
            }
            AnsiState::OscOther => {
                self.out.push(ch);
                match ch {
                    '\u{0007}' => self.ansi_state = AnsiState::Normal,
                    '\u{001b}' => {
                        self.ansi_state = AnsiState::OscEsc {
                            is_osc8: false,
                            has_uri: false,
                        };
                    }
                    _ => {}
                }
            }
            AnsiState::OscEsc { is_osc8, has_uri } => {
                self.out.push(ch);
                match ch {
                    '\\' => {
                        if is_osc8 {
                            self.osc8_active = has_uri;
                        }
                        self.ansi_state = AnsiState::Normal;
                    }
                    '\u{0007}' => self.ansi_state = AnsiState::Normal,
                    '\u{001b}' => {}
                    _ => {
                        self.ansi_state = if is_osc8 {
                            AnsiState::Osc8Uri { has_uri: true }
                        } else {
                            AnsiState::OscOther
                        };
                    }
                }
            }
        }
    }
}

fn write_error_display_text<S: TextSink>(out: &mut S, err: &LogError) {
    if let Some(stack) = &err.stack
        && !stack.is_empty()
    {
        out.push_str(stack);
        return;
    }
    out.push_str(&err.name);
    if !err.message.is_empty() {
        out.push_str(": ");
        out.push_str(&err.message);
    }
}

fn is_builtin_specifier(ch: char) -> bool {
    matches!(ch, 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
}

fn write_builtin_into(
    specifier: char,
    value: &LogValue,
    colors: Option<u8>,
    message: &Message,
    out: &mut LineTruncatingWriter<'_>,
) {
    match specifier {
        's' => value.write_display_into(out),
        'd' | 'i' => {
            let n = value.to_number().trunc();
            write_js_number(out, n);
        }
        'f' => write_js_number(out, value.to_number()),
        'o' | 'O' => {
            let cp = out.checkpoint();
            if value.write_stringify_into(out).is_err() {
                out.restore(cp);
                value.write_display_into(out);
            }
        }
        'c' => {}
        'C' => {
            let code = Logger::code(&message.name, colors).unwrap_or(0);
            write_color_prefix(out, colors, code, "");
            value.write_display_into(out);
            write_color_suffix(out, colors);
        }
        _ => {
            out.push_char('%');
            out.push_char(specifier);
        }
    }
}

/// Flattens nested `cause`, `AggregateError`, and `SuppressedError` structures into
/// occurrence order, visiting each identified error at most once.
pub fn expand_error(error: &LogError) -> Vec<LogError> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    expand_error_inner(error, &mut visited, &mut out);
    out
}

fn expand_error_inner(error: &LogError, visited: &mut HashSet<u64>, out: &mut Vec<LogError>) {
    if let Some(id) = error.id
        && !visited.insert(id)
    {
        return;
    }

    if let Some(cause) = &error.cause {
        expand_error_inner(cause, visited, out);
        out.push(error.clone());
        return;
    }

    if error.name == "AggregateError" {
        if let Some(members) = &error.errors {
            for member in members {
                expand_error_inner(member, visited, out);
            }
            return;
        }
    } else if error.name == "SuppressedError"
        && let Some((suppressed, err)) = &error.suppressed
    {
        expand_error_inner(suppressed, visited, out);
        expand_error_inner(err, visited, out);
        return;
    }

    out.push(error.clone());
}

/// Hyphenates a camelCase or underscore identifier (matching `cosmokit`'s `hyphenate`).
pub fn hyphenate(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && chars[idx - 1] != '-' && chars[idx - 1] != '_' && chars[idx - 1] != ':' {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Clock source for timestamping log messages (injectable for deterministic testing).
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

const DYNAMIC_MAX_LEVEL: u8 = u8::MAX;

fn exporter_max_level(cfg: &ExporterConfig, env_filter: Option<&LogLevelFilter>) -> u8 {
    let fallback = env_filter.map_or(LoggerLevel::Info.as_u8(), |f| {
        f.max_level_with_fallback(LoggerLevel::Info.as_u8())
    });
    match &cfg.meta.levels {
        None => fallback,
        Some(levels) => {
            let max_configured = levels.values().copied().max().unwrap_or(0);
            if levels.contains_key("default") {
                max_configured
            } else {
                max_configured.max(fallback)
            }
        }
    }
}

fn detect_static_config(exporter: &dyn Exporter) -> Option<Arc<ExporterConfig>> {
    let first = exporter.shared_config().ok()?;
    let second = exporter.shared_config().ok()?;
    Arc::ptr_eq(&first, &second).then_some(first)
}

fn recompute_max_active_level(
    exporters: &[Arc<RegisteredExporter>],
    env_filter: Option<&LogLevelFilter>,
) -> u8 {
    let mut max_level = 0u8;
    for entry in exporters {
        match &entry.static_config {
            Some(cfg) => {
                max_level = max_level.max(exporter_max_level(cfg, env_filter));
            }
            None => return DYNAMIC_MAX_LEVEL,
        }
    }
    max_level
}

struct RegisteredExporter {
    id: u64,
    exporter: Arc<dyn Exporter>,
    static_config: Option<Arc<ExporterConfig>>,
    static_redact: Option<Arc<CompiledRedact>>,
    is_buffer: bool,
    success: AtomicU64,
    reported: Mutex<Option<u64>>,
}

struct RingBuffer {
    limit: usize,
    messages: VecDeque<Arc<Message>>,
}

struct RegistryState {
    sn_exporter: u64,
    buffer_exporter_id: Option<u64>,
    console_exporter_id: Option<u64>,
    exporters: Arc<Vec<Arc<RegisteredExporter>>>,
    exporter_index: HashMap<u64, Arc<RegisteredExporter>>,
    redact: Option<Arc<CompiledRedact>>,
    env_filter: Option<Arc<LogLevelFilter>>,
}

struct ServiceState {
    sn_message: AtomicU64,
    max_active_level: AtomicU8,
    clock: ClockFn,
    empty_bindings: Arc<BTreeMap<String, LogValue>>,
    report_logger_name: Arc<str>,
    buffer: Mutex<RingBuffer>,
    registry: RwLock<RegistryState>,
}

/// Central logging service managing registered exporters, bounded message buffering,
/// lazy sequence allocation, and per-exporter failure suppression.
#[derive(Clone)]
pub struct LoggerService {
    state: Arc<ServiceState>,
}

impl Default for LoggerService {
    fn default() -> Self {
        Self::new()
    }
}

impl LoggerService {
    /// Creates a new `LoggerService` with a default 1,000-entry bounded buffer exporter
    /// and a default [`ConsoleExporter`] sink.
    pub fn new() -> Self {
        Self::with_clock(default_clock())
    }

    /// Creates a new `LoggerService` with a custom clock function (useful for tests & WASM).
    pub fn with_clock(clock: ClockFn) -> Self {
        let initial_env = resolve_env_log_filter().map(Arc::new);
        let service = Self {
            state: Arc::new(ServiceState {
                sn_message: AtomicU64::new(0),
                max_active_level: AtomicU8::new(0),
                clock,
                empty_bindings: Arc::new(BTreeMap::new()),
                report_logger_name: Arc::from("logger"),
                buffer: Mutex::new(RingBuffer {
                    limit: DEFAULT_BUFFER_SIZE,
                    messages: VecDeque::new(),
                }),
                registry: RwLock::new(RegistryState {
                    sn_exporter: 0,
                    buffer_exporter_id: None,
                    console_exporter_id: None,
                    exporters: Arc::new(Vec::new()),
                    exporter_index: HashMap::new(),
                    redact: None,
                    env_filter: initial_env,
                }),
            }),
        };

        // Built-in ring-buffer exporter matching packages/logger/src/index.ts:L428-L440.
        let weak_state = Arc::downgrade(&service.state);
        struct BufferExporter {
            config: Arc<ExporterConfig>,
            state: Weak<ServiceState>,
        }
        impl Exporter for BufferExporter {
            fn config(&self) -> Result<ExporterConfig, LogError> {
                Ok((*self.config).clone())
            }
            fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
                Ok(Arc::clone(&self.config))
            }
            fn export(&self, message: &Message) -> ExportOutcome {
                if let Some(state) = self.state.upgrade() {
                    push_ring_buffer(&state.buffer, Arc::new(message.clone()));
                }
                ExportOutcome::Delivered
            }
        }
        let buffer_id = service.register_exporter_inner(
            Arc::new(BufferExporter {
                config: Arc::new(ExporterConfig::new().with_colors(Some(3))),
                state: weak_state,
            }),
            true,
        );
        let console_id = service.register_exporter_inner(Arc::new(ConsoleExporter::new()), false);
        {
            let mut guard = write(&service.state.registry);
            guard.buffer_exporter_id = Some(buffer_id);
            guard.console_exporter_id = Some(console_id);
        }
        service
    }

    /// Flushes all registered exporters (including the built-in [`ConsoleExporter`]).
    pub fn flush(&self) {
        let exporters = Arc::clone(&read(&self.state.registry).exporters);
        for entry in exporters.iter() {
            entry.exporter.flush();
        }
    }

    /// Re-reads `CORDIS_LOG_LEVEL` / `LOG_LEVEL` from the process environment, updates the
    /// cached level filter and atomic dispatch fast path, and returns the resolved default level.
    pub fn refresh_env_log_level(&self) -> Option<u8> {
        self.refresh_env_log_filter()
            .and_then(|filter| filter.default_level())
    }

    /// Re-reads the log level filter using a custom environment lookup, updates the cached
    /// level filter and atomic dispatch fast path, and returns the resolved default level.
    pub fn refresh_env_log_level_from<F>(&self, get_var: F) -> Option<u8>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.refresh_env_log_filter_from(get_var)
            .and_then(|filter| filter.default_level())
    }

    /// Re-reads `CORDIS_LOG_LEVEL` / `LOG_LEVEL` from the process environment, updates the
    /// cached [`LogLevelFilter`] and atomic dispatch fast path, and returns the resolved filter.
    pub fn refresh_env_log_filter(&self) -> Option<LogLevelFilter> {
        self.apply_env_log_filter(resolve_env_log_filter())
    }

    /// Re-reads the [`LogLevelFilter`] using a custom environment lookup, updates the cached
    /// filter and atomic dispatch fast path, and returns the resolved filter.
    pub fn refresh_env_log_filter_from<F>(&self, get_var: F) -> Option<LogLevelFilter>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.apply_env_log_filter(resolve_env_log_filter_from(get_var))
    }

    fn apply_env_log_filter(&self, next: Option<LogLevelFilter>) -> Option<LogLevelFilter> {
        let mut guard = write(&self.state.registry);
        guard.env_filter = next.clone().map(Arc::new);
        let max_level = recompute_max_active_level(&guard.exporters, guard.env_filter.as_deref());
        self.state
            .max_active_level
            .store(max_level, Ordering::Release);
        next
    }

    /// Returns `true` if at least one external log exporter (excluding the built-in
    /// in-memory buffer exporter) is currently registered.
    pub fn has_external_exporter(&self) -> bool {
        let guard = read(&self.state.registry);
        guard
            .exporters
            .iter()
            .any(|entry| Some(entry.id) != guard.buffer_exporter_id)
    }

    /// Returns the numeric exporter ID of the default [`ConsoleExporter`] if it is still
    /// registered, or `None` if it has been removed or cleared.
    pub fn console_exporter_id(&self) -> Option<u64> {
        read(&self.state.registry).console_exporter_id
    }

    /// Configures service-wide declarative path redaction applied before dispatch to all
    /// exporters (including the built-in in-memory ring buffer).
    pub fn set_redact(&self, config: Option<RedactConfig>) {
        let compiled = config
            .as_ref()
            .and_then(CompiledRedact::from_config)
            .map(Arc::new);
        write(&self.state.registry).redact = compiled;
    }

    /// Creates a named [`Logger`] backed by this service.
    pub fn logger(&self, name: impl Into<String>) -> Logger {
        let name = name.into();
        let shared_name: Arc<str> = Arc::from(name.as_str());
        Logger {
            name,
            level: None,
            fiber: None,
            bindings: Arc::clone(&self.state.empty_bindings),
            trace_context: None,
            shared_name,
            service: self.clone(),
        }
    }

    /// Creates a [`Logger`] with explicit name, default level, and fiber label.
    pub fn logger_with_options(
        &self,
        name: impl Into<String>,
        level: Option<u8>,
        fiber: Option<String>,
    ) -> Logger {
        let name = name.into();
        let shared_name: Arc<str> = Arc::from(name.as_str());
        Logger {
            name,
            level,
            fiber,
            bindings: Arc::clone(&self.state.empty_bindings),
            trace_context: None,
            shared_name,
            service: self.clone(),
        }
    }

    /// Sets the maximum number of messages retained in the built-in ring buffer.
    pub fn set_buffer_size(&self, size: usize) {
        let mut guard = lock(&self.state.buffer);
        guard.limit = size;
        while guard.messages.len() > size {
            guard.messages.pop_front();
        }
    }

    /// Returns a snapshot of the bounded ring buffer in chronological order.
    pub fn buffer_snapshot(&self) -> Vec<Message> {
        lock(&self.state.buffer)
            .messages
            .iter()
            .map(|msg| (**msg).clone())
            .collect()
    }

    /// Returns the current sequence number (`_snMessage`).
    pub fn sequence_number(&self) -> u64 {
        self.state.sn_message.load(Ordering::Acquire)
    }

    /// Registers an exporter and returns its numeric ID (pass to [`Self::remove_exporter`]).
    pub fn register_exporter(&self, exporter: Arc<dyn Exporter>) -> u64 {
        self.register_exporter_inner(exporter, false)
    }

    fn register_exporter_inner(&self, exporter: Arc<dyn Exporter>, is_buffer: bool) -> u64 {
        let static_config = detect_static_config(exporter.as_ref());
        let static_redact = static_config.as_ref().and_then(|cfg| {
            cfg.meta
                .redact
                .as_ref()
                .and_then(|r| match &cfg.compiled_redact {
                    Some(compiled) if compiled.source == *r => Some(Arc::clone(compiled)),
                    _ => CompiledRedact::from_config(r).map(Arc::new),
                })
        });

        let (id, registered) = {
            let mut guard = write(&self.state.registry);
            guard.sn_exporter += 1;
            let id = guard.sn_exporter;
            let entry = Arc::new(RegisteredExporter {
                id,
                exporter: Arc::clone(&exporter),
                static_config,
                static_redact,
                is_buffer,
                success: AtomicU64::new(0),
                reported: Mutex::new(None),
            });
            let mut next = (*guard.exporters).clone();
            next.push(Arc::clone(&entry));
            guard.exporter_index.insert(id, Arc::clone(&entry));
            let max_level = recompute_max_active_level(&next, guard.env_filter.as_deref());
            guard.exporters = Arc::new(next);
            self.state
                .max_active_level
                .store(max_level, Ordering::Release);
            (id, entry)
        };
        if !is_buffer {
            let weak_entry = Arc::downgrade(&registered);
            let weak_reject = Arc::downgrade(&self.state);
            registered.exporter.attach_settlement(
                Arc::new(move |sn| {
                    if let Some(entry) = weak_entry.upgrade() {
                        entry.success.fetch_max(sn, Ordering::AcqRel);
                    }
                }),
                Arc::new(move |sn, err| {
                    if let Some(state) = weak_reject.upgrade() {
                        let service = LoggerService { state };
                        service.reject_export(id, sn, false, err);
                    }
                }),
            );
        }
        id
    }

    /// Removes a previously registered exporter by ID. Returns `true` if removed.
    pub fn remove_exporter(&self, id: u64) -> bool {
        let removed_entry = {
            let mut guard = write(&self.state.registry);
            let entry = guard.exporter_index.remove(&id);
            if entry.is_some() {
                let mut next = (*guard.exporters).clone();
                next.retain(|item| item.id != id);
                if guard.buffer_exporter_id == Some(id) {
                    guard.buffer_exporter_id = None;
                }
                if guard.console_exporter_id == Some(id) {
                    guard.console_exporter_id = None;
                }
                let max_level = recompute_max_active_level(&next, guard.env_filter.as_deref());
                guard.exporters = Arc::new(next);
                self.state
                    .max_active_level
                    .store(max_level, Ordering::Release);
            }
            entry
        };
        if let Some(entry) = removed_entry {
            entry.exporter.detach_settlement();
            true
        } else {
            false
        }
    }

    /// Removes all registered exporters (including the default buffer and console exporters).
    pub fn clear_exporters(&self) {
        let old_exporters = {
            let mut guard = write(&self.state.registry);
            let old = Arc::clone(&guard.exporters);
            guard.exporters = Arc::new(Vec::new());
            guard.exporter_index.clear();
            guard.buffer_exporter_id = None;
            guard.console_exporter_id = None;
            self.state.max_active_level.store(0, Ordering::Release);
            old
        };
        for entry in old_exporters.iter() {
            entry.exporter.detach_settlement();
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as delivered.
    pub fn resolve_export(&self, exporter_id: u64, sn: u64, is_report: bool) {
        if is_report {
            return;
        }
        let guard = read(&self.state.registry);
        if let Some(entry) = guard.exporter_index.get(&exporter_id) {
            entry.success.fetch_max(sn, Ordering::AcqRel);
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as failed and reports the error
    /// if failure suppression allows it.
    pub fn reject_export(&self, exporter_id: u64, sn: u64, is_report: bool, error: LogError) {
        if is_report {
            return;
        }
        let entry = {
            let guard = read(&self.state.registry);
            guard.exporter_index.get(&exporter_id).cloned()
        };
        let should_report = entry.is_some_and(|entry| reject_entry(&entry, sn));
        if should_report {
            self.report_error(&error);
        }
    }

    pub fn log(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
    ) {
        let shared_name: Arc<str> = Arc::from(name);
        self.log_shared_with_trace(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &self.state.empty_bindings,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_with_bindings(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &BTreeMap<String, LogValue>,
    ) {
        let shared_name: Arc<str> = Arc::from(name);
        let shared_bindings = if bindings.is_empty() {
            Arc::clone(&self.state.empty_bindings)
        } else {
            Arc::new(bindings.clone())
        };
        self.log_shared_with_trace(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &shared_bindings,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn log_shared_with_trace(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &Arc<str>,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &Arc<BTreeMap<String, LogValue>>,
        explicit_trace: Option<TraceContext>,
    ) {
        if args.len() == 1
            && let LogValue::Error(err) = &args[0]
        {
            let service_redact = read(&self.state.registry).redact.clone();
            let effective_err = match &service_redact {
                Some(compiled) => {
                    let refs = compiled.pattern_refs();
                    let mut ancestors = Vec::new();
                    redact_error_cow(
                        err,
                        &refs,
                        &compiled.source.censor,
                        compiled.source.remove,
                        0,
                        &mut ancestors,
                    )
                }
                None => Cow::Borrowed(err),
            };
            for expanded in expand_error(effective_err.as_ref()) {
                self.dispatch(
                    kind,
                    level,
                    vec![LogValue::Error(expanded)],
                    false,
                    name,
                    logger_level,
                    fiber,
                    bindings,
                    explicit_trace,
                );
            }
            return;
        }
        self.dispatch(
            kind,
            level,
            args,
            false,
            name,
            logger_level,
            fiber,
            bindings,
            explicit_trace,
        );
    }

    fn report_error(&self, error: &LogError) {
        for expanded in expand_error(error) {
            self.dispatch(
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                vec![LogValue::Error(expanded)],
                true,
                &self.state.report_logger_name,
                None,
                None,
                &self.state.empty_bindings,
                None,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        is_report: bool,
        name: &Arc<str>,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &Arc<BTreeMap<String, LogValue>>,
        explicit_trace: Option<TraceContext>,
    ) {
        let max_active = self.state.max_active_level.load(Ordering::Acquire);
        if max_active != DYNAMIC_MAX_LEVEL {
            let effective_max = logger_level.map_or(max_active, |ll| max_active.max(ll));
            if level > effective_max {
                return;
            }
        }

        // Snapshot immutable exporter list, pre-compiled service redaction config, and
        // cached env level filter under a shared read lock so exporters execute without
        // holding the registry lock.
        let (exporters, service_redact, env_filter) = {
            let guard = read(&self.state.registry);
            (
                Arc::clone(&guard.exporters),
                guard.redact.clone(),
                guard.env_filter.clone(),
            )
        };
        if exporters.is_empty() {
            return;
        }

        enum LazyMessage {
            Empty,
            Owned(Message),
            Shared(Arc<Message>),
        }
        impl LazyMessage {
            #[inline]
            fn as_message(&self) -> &Message {
                match self {
                    Self::Owned(m) => m,
                    Self::Shared(m) => m,
                    Self::Empty => unreachable!(),
                }
            }
            #[inline]
            fn as_shared(&mut self) -> Arc<Message> {
                match self {
                    Self::Shared(m) => Arc::clone(m),
                    Self::Owned(_) => {
                        let Self::Owned(msg) = std::mem::replace(self, Self::Empty) else {
                            unreachable!();
                        };
                        let shared = Arc::new(msg);
                        *self = Self::Shared(Arc::clone(&shared));
                        shared
                    }
                    Self::Empty => unreachable!(),
                }
            }
        }

        let mut sn: Option<u64> = None;
        let mut ts: Option<u64> = None;
        let mut errors: Vec<LogError> = Vec::new();
        let mut raw_args = Some(args);
        let mut base_message: Option<LazyMessage> = None;

        let alloc_sn_ts = |sn: &mut Option<u64>, ts: &mut Option<u64>| {
            if sn.is_none() {
                let next_sn = self.state.sn_message.fetch_add(1, Ordering::AcqRel) + 1;
                *sn = Some(next_sn);
                *ts = Some((self.state.clock)());
            }
        };

        for entry in exporters.iter() {
            let dynamic_cfg;
            let cfg: &ExporterConfig = match &entry.static_config {
                Some(static_cfg) => static_cfg.as_ref(),
                None => match entry.exporter.shared_config() {
                    Ok(c) => {
                        dynamic_cfg = c;
                        dynamic_cfg.as_ref()
                    }
                    Err(err) => {
                        alloc_sn_ts(&mut sn, &mut ts);
                        let cur_sn = sn.unwrap();
                        if !is_report && reject_entry(entry, cur_sn) {
                            errors.push(err);
                        }
                        continue;
                    }
                },
            };

            let target_level = cfg
                .meta
                .levels
                .as_ref()
                .and_then(|map| resolve_levels_map(map, name))
                .or(logger_level)
                .or_else(|| env_filter.as_deref().and_then(|f| f.resolve(name)))
                .unwrap_or(LoggerLevel::Info.as_u8());

            if target_level < level {
                continue;
            }

            alloc_sn_ts(&mut sn, &mut ts);
            let cur_sn = sn.unwrap();

            let base_msg = base_message.get_or_insert_with(|| {
                let owned_args = raw_args.take().unwrap_or_default();
                let (final_args, final_bindings) = match &service_redact {
                    Some(compiled) => {
                        let refs = compiled.pattern_refs();
                        let censor = &compiled.source.censor;
                        let remove = compiled.source.remove;
                        let mut ancestors = Vec::new();
                        let redacted_args = owned_args
                            .into_iter()
                            .map(|arg| {
                                ancestors.clear();
                                match redact_value_cow(
                                    &arg,
                                    &refs,
                                    censor,
                                    remove,
                                    0,
                                    &mut ancestors,
                                ) {
                                    Cow::Borrowed(_) => arg,
                                    Cow::Owned(redacted) => redacted,
                                }
                            })
                            .collect();
                        ancestors.clear();
                        let redacted_bindings = match redact_map_cow(
                            bindings,
                            &refs,
                            censor,
                            remove,
                            0,
                            &mut ancestors,
                        ) {
                            Cow::Borrowed(_) => Arc::clone(bindings),
                            Cow::Owned(redacted) => Arc::new(redacted),
                        };
                        (redacted_args, redacted_bindings)
                    }
                    None => (owned_args, Arc::clone(bindings)),
                };
                let active_trace = explicit_trace.or_else(current_trace_context);
                let (trace_id, span_id, trace_flags) = match active_trace {
                    Some(ctx) => (
                        Some(ctx.trace_id_hex()),
                        Some(ctx.span_id_hex()),
                        Some(ctx.trace_flags),
                    ),
                    None => (None, None, None),
                };
                LazyMessage::Owned(Message {
                    sn: cur_sn,
                    ts: ts.unwrap(),
                    name: Arc::clone(name),
                    kind,
                    level,
                    args: final_args,
                    fiber: fiber.map(ToString::to_string),
                    bindings: final_bindings,
                    trace_id,
                    span_id,
                    trace_flags,
                })
            });

            if entry.is_buffer {
                push_ring_buffer(&self.state.buffer, base_msg.as_shared());
                if !is_report {
                    entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                }
                continue;
            }

            let msg_ref = base_msg.as_message();
            let outcome = if let Some(compiled) = &entry.static_redact {
                let redacted = redact_message_compiled(msg_ref, compiled);
                entry
                    .exporter
                    .export_pre_redacted_with_context(redacted.as_ref(), is_report)
            } else if entry.static_config.is_some() {
                entry
                    .exporter
                    .export_pre_redacted_with_context(msg_ref, is_report)
            } else if let Some(compiled) = cfg.resolve_compiled_redact() {
                let redacted = redact_message_compiled(msg_ref, &compiled);
                entry
                    .exporter
                    .export_pre_redacted_with_context(redacted.as_ref(), is_report)
            } else {
                entry
                    .exporter
                    .export_pre_redacted_with_context(msg_ref, is_report)
            };

            match outcome {
                ExportOutcome::Delivered => {
                    if !is_report {
                        entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                    }
                }
                ExportOutcome::Pending => {}
                ExportOutcome::Failed(err) => {
                    if !is_report && reject_entry(entry, cur_sn) {
                        errors.push(err);
                    }
                }
            }
        }

        for err in errors {
            self.report_error(&err);
        }
    }
}

fn push_ring_buffer(buffer: &Mutex<RingBuffer>, message: Arc<Message>) {
    let mut guard = lock(buffer);
    let limit = guard.limit;
    guard.messages.push_back(message);
    while guard.messages.len() > limit {
        guard.messages.pop_front();
    }
}

fn reject_entry(entry: &RegisteredExporter, sn: u64) -> bool {
    let mut reported_guard = lock(&entry.reported);
    let success = entry.success.load(Ordering::Acquire);
    if let Some(reported) = *reported_guard
        && !(reported < success && success < sn)
    {
        return false;
    }
    *reported_guard = Some(sn);
    true
}

fn default_clock() -> ClockFn {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(|| 0)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Barrier;

    #[test]
    fn buffer_pool_recycles_backing_allocations_in_steady_state() {
        let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), std::io::sink());
        let msg = Message {
            sn: 1,
            ts: 1_700_000_000_000,
            name: Arc::from("recycle"),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args: vec!["steady-state line".into()],
            fiber: None,
            bindings: Arc::new(BTreeMap::new()),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        };

        // Warm up sender cache and recycler registration.
        for _ in 0..4 {
            assert_eq!(exporter.export_pre_redacted(&msg), ExportOutcome::Delivered);
            exporter.flush();
        }

        // Track buffer pointers across 32 sequential format + flush cycles.
        let mut seen_ptrs = HashSet::new();
        let mut reuse_hits = 0usize;
        for _ in 0..32 {
            let (mut buf, recycler_id) = acquire_format_buffer();
            assert_ne!(recycler_id, 0);
            let ptr = buf.as_ptr() as usize;
            if !seen_ptrs.insert(ptr) {
                reuse_hits += 1;
            }
            exporter.render_pre_redacted_into(&msg, &mut buf);
            buf.push('\n');
            assert_eq!(
                exporter.write_owned_line_bytes(
                    msg.kind,
                    buf.into_bytes(),
                    msg.sn,
                    false,
                    recycler_id,
                ),
                ExportOutcome::Delivered
            );
            exporter.flush();
        }

        assert!(
            reuse_hits >= 28,
            "expected steady-state buffer pointer reuse across cycles, got {reuse_hits} hits across {} unique pointers",
            seen_ptrs.len()
        );
    }

    #[test]
    fn background_writer_settlement_flag_toggles_atomically_on_attach_and_detach() {
        let writer = BackgroundConsoleWriter::spawn(
            WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink()))),
            64,
        );
        assert!(!writer.has_settlement.load(Ordering::Acquire));

        assert_eq!(
            writer.enqueue(ConsoleStream::Stdout, b"before\n".to_vec(), 1, false, 0),
            ExportOutcome::Delivered
        );
        writer.flush();

        let resolved = Arc::new(Mutex::new(Vec::<u64>::new()));
        let resolved_cb = Arc::clone(&resolved);
        writer.attach_settlement(
            Arc::new(move |sn| lock(&resolved_cb).push(sn)),
            Arc::new(|_, _| {}),
        );
        assert!(writer.has_settlement.load(Ordering::Acquire));

        assert_eq!(
            writer.enqueue(ConsoleStream::Stdout, b"attached\n".to_vec(), 2, false, 0),
            ExportOutcome::Pending
        );
        writer.flush();
        assert_eq!(*lock(&resolved), vec![2]);

        writer.detach_settlement();
        assert!(!writer.has_settlement.load(Ordering::Acquire));

        assert_eq!(
            writer.enqueue(ConsoleStream::Stdout, b"detached\n".to_vec(), 3, false, 0),
            ExportOutcome::Delivered
        );
        writer.flush();
        assert_eq!(*lock(&resolved), vec![2]);

        writer.shutdown_and_join();
    }

    #[test]
    fn background_writer_ordered_flush_and_clean_shutdown_with_cached_senders() {
        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        struct VecSink(Arc<Mutex<Vec<u8>>>);
        impl Write for VecSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                lock(&self.0).extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let writer = Arc::new(BackgroundConsoleWriter::spawn(
            WorkerSink::Single(std::io::BufWriter::new(Box::new(VecSink(Arc::clone(
                &output,
            ))))),
            1024,
        ));

        let done_enqueue = Arc::new(Barrier::new(4));
        let allow_exit = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for tid in 0..3usize {
            let w = Arc::clone(&writer);
            let b1 = Arc::clone(&done_enqueue);
            let b2 = Arc::clone(&allow_exit);
            handles.push(std::thread::spawn(move || {
                for i in 0..100usize {
                    let line = format!("t{tid}-{i}\n").into_bytes();
                    assert_eq!(
                        w.enqueue(
                            ConsoleStream::Stdout,
                            line,
                            (tid * 100 + i + 1) as u64,
                            false,
                            0
                        ),
                        ExportOutcome::Delivered
                    );
                }
                // Keep thread alive (retaining TLS cached SyncSender) while main thread shuts down.
                b1.wait();
                b2.wait();
            }));
        }

        done_enqueue.wait();
        writer.flush();
        writer.shutdown_and_join();
        allow_exit.wait();
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(writer.dropped_count(), 0);
        let text = String::from_utf8(lock(&output).clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 300);

        // Verify per-thread ordering is preserved.
        for tid in 0..3usize {
            let prefix = format!("t{tid}-");
            let seq: Vec<usize> = lines
                .iter()
                .filter_map(|line| line.strip_prefix(&prefix)?.parse::<usize>().ok())
                .collect();
            assert_eq!(seq, (0..100).collect::<Vec<_>>());
        }

        // Enqueue after shutdown must fail cleanly and increment dropped count.
        assert!(matches!(
            writer.enqueue(ConsoleStream::Stdout, b"after\n".to_vec(), 999, false, 0),
            ExportOutcome::Failed(_)
        ));
        assert_eq!(writer.dropped_count(), 1);
    }
}
