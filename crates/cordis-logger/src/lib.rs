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

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};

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

/// Resolves default log level from `CORDIS_LOG_LEVEL` first and `LOG_LEVEL` second using a custom lookup.
pub fn resolve_env_log_level_from<F>(get_var: F) -> Option<u8>
where
    F: Fn(&str) -> Option<String>,
{
    get_var("CORDIS_LOG_LEVEL")
        .and_then(|v| parse_log_level(&v))
        .or_else(|| get_var("LOG_LEVEL").and_then(|v| parse_log_level(&v)))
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
            if let Some(id) = err.id {
                if error_ancestors.contains(&id) {
                    return Cow::Owned(LogValue::Circular);
                }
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

    Cow::Owned(Message {
        sn: message.sn,
        ts: message.ts,
        name: message.name.clone(),
        kind: message.kind,
        level: message.level,
        args: new_args.unwrap_or_else(|| message.args.clone()),
        fiber: message.fiber.clone(),
        bindings: bindings_cow.into_owned(),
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
    if let Some(id) = err.id {
        if ancestors.contains(&id) {
            return LogValue::String("[Circular]".to_string());
        }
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
    if let Some(stack) = &err.stack {
        if !stack.is_empty() {
            out.insert("stack".to_string(), LogValue::String(stack.clone()));
        }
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
        bindings: new_bindings.unwrap_or_else(|| redacted.bindings.clone()),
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
        if let Some(stack) = &self.stack {
            if !stack.is_empty() {
                return stack.clone();
            }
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
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Float(n) => format_js_number(*n),
            Self::BigInt(s) => s.clone(),
            Self::String(s) => s.clone(),
            Self::Date(iso) => iso.clone(),
            Self::Bytes(bytes) => format!("[Bytes({})]", bytes.len()),
            Self::Error(err) => err.to_string(),
            Self::Array(_) | Self::Object(_) => "[object Object]".to_string(),
            Self::TaggedObject { tag, .. } => {
                if tag.is_empty() {
                    "[object Object]".to_string()
                } else {
                    format!("[object {tag}]")
                }
            }
            Self::Circular => "[Circular]".to_string(),
            Self::Unformattable => "[unformattable]".to_string(),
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
        match self {
            Self::Null => Ok("null".to_string()),
            Self::Bool(b) => Ok(b.to_string()),
            Self::Int(n) => Ok(n.to_string()),
            Self::Float(n) => {
                if n.is_finite() {
                    Ok(format_js_number(*n))
                } else {
                    Ok("null".to_string())
                }
            }
            Self::BigInt(s) => Ok(format!("\"{s}n\"")),
            Self::String(s) => Ok(escape_json_string(s)),
            Self::Date(iso) => Ok(escape_json_string(iso)),
            Self::Bytes(bytes) => {
                let mut out = String::with_capacity(bytes.len() * 4 + 2);
                out.push('[');
                for (idx, b) in bytes.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b}");
                }
                out.push(']');
                Ok(out)
            }
            Self::Error(err) => Ok(escape_json_string(&err.to_string())),
            Self::Circular => Ok("\"[Circular]\"".to_string()),
            Self::Unformattable => Err("unformattable"),
            Self::Array(items) => {
                let mut out = String::from("[");
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&item.stringify()?);
                }
                out.push(']');
                Ok(out)
            }
            Self::Object(map) | Self::TaggedObject { fields: map, .. } => {
                let mut out = String::from("{");
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&escape_json_string(k));
                    out.push(':');
                    out.push_str(&v.stringify()?);
                }
                out.push('}');
                Ok(out)
            }
        }
    }
}

fn format_js_number(n: f64) -> String {
    if n.is_nan() {
        "NaN".to_string()
    } else if n.is_infinite() {
        if n.is_sign_positive() {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        }
    } else if n == 0.0 {
        "0".to_string()
    } else if n.fract() == 0.0 && n.abs() < 1e20 {
        format!("{:.0}", n)
    } else {
        n.to_string()
    }
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Structured log record emitted by [`Logger`] and delivered to exporters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Monotonically increasing sequence number assigned on dispatch.
    pub sn: u64,
    /// Dispatch timestamp in milliseconds since the Unix epoch.
    pub ts: u64,
    /// Logger name.
    pub name: String,
    /// Severity method name.
    #[serde(rename = "type")]
    pub kind: LoggerType,
    /// Numeric severity level (`LoggerLevel`).
    pub level: u8,
    /// Raw arguments passed to the log call.
    pub args: Vec<LogValue>,
    /// Optional originating fiber identifier.
    pub fiber: Option<String>,
    /// Structured key-value bindings inherited from parent and child loggers.
    #[serde(default)]
    pub bindings: BTreeMap<String, LogValue>,
}

impl Message {
    /// Encodes this message using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes a [`Message`] from `postcard` binary bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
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
        if let Some(compiled) = &self.compiled_redact {
            if compiled.source == *redact {
                return Some(Cow::Borrowed(compiled.as_ref()));
            }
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
    let (year, month, day, hour, minute, second, millis) = utc_parts_from_millis(ts_ms);
    let mut out = String::with_capacity(template.len() + 4);
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("yyyy") {
            out.push_str(&format!("{year:04}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("yy") {
            out.push_str(&format!("{:02}", year.rem_euclid(100)));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("MM") {
            out.push_str(&format!("{month:02}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("dd") {
            out.push_str(&format!("{day:02}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("hh").or_else(|| rest.strip_prefix("HH")) {
            out.push_str(&format!("{hour:02}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("mm") {
            out.push_str(&format!("{minute:02}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("ss") {
            out.push_str(&format!("{second:02}"));
            rest = after;
        } else if let Some(after) = rest.strip_prefix("SSS") {
            out.push_str(&format!("{millis:03}"));
            rest = after;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

/// Formats an elapsed duration in milliseconds for `show_diff` (matching `cosmokit`'s `Time.format`).
pub fn format_duration_ms(ms: u64) -> String {
    const SECOND: u64 = 1_000;
    const MINUTE: u64 = 60 * SECOND;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    if ms >= DAY {
        format!("{}d", (ms + DAY / 2) / DAY)
    } else if ms >= HOUR {
        format!("{}h", (ms + HOUR / 2) / HOUR)
    } else if ms >= MINUTE {
        format!("{}m", (ms + MINUTE / 2) / MINUTE)
    } else if ms >= SECOND {
        format!("{}s", (ms + SECOND / 2) / SECOND)
    } else {
        format!("{ms}ms")
    }
}

enum ConsoleTarget {
    Stdio,
    SingleWriter(Mutex<Box<dyn Write + Send>>),
    SplitWriters {
        stdout: Mutex<Box<dyn Write + Send>>,
        stderr: Mutex<Box<dyn Write + Send>>,
    },
}

fn handle_write_result(result: std::io::Result<()>) -> ExportOutcome {
    match result {
        Ok(()) => ExportOutcome::Delivered,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => ExportOutcome::Delivered,
        Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
    }
}

/// Built-in console exporter that formats log records using [`Logger::format`] (or
/// [`Logger::format_json`] / `postcard` according to [`ExporterMeta::format`]), routes
/// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets, swallows
/// `EPIPE` (`BrokenPipe`) errors gracefully, and acts as a safe no-op on `wasm32`.
pub struct ConsoleExporter {
    config: Arc<ExporterConfig>,
    target: ConsoleTarget,
    label: LabelStyle,
    show_time: Option<String>,
    show_diff: bool,
    last_timestamp: Mutex<Option<u64>>,
}

impl Default for ConsoleExporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleExporter {
    /// Creates a `ConsoleExporter` with auto-detected terminal color depth, routing
    /// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets
    /// (and acting as a safe no-op on `wasm32`).
    pub fn new() -> Self {
        let depth = detect_color_depth();
        let config = if depth > 0 {
            ExporterConfig::new().with_colors(Some(depth))
        } else {
            ExporterConfig::new()
        };
        Self::with_config(config)
    }

    /// Creates a `ConsoleExporter` with an explicit [`ExporterConfig`], routing
    /// `error`/`warn` to `stderr` and `info`/`debug` to `stdout` on native targets
    /// (and acting as a safe no-op on `wasm32`).
    pub fn with_config(mut config: ExporterConfig) -> Self {
        config.sync_compiled_redact();
        Self {
            config: Arc::new(config),
            target: ConsoleTarget::Stdio,
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    /// Creates a `ConsoleExporter` backed by a single custom [`Write`] sink (useful for
    /// deterministic tests and custom destinations on both native and `wasm32` targets).
    pub fn with_writer<W: Write + Send + 'static>(mut config: ExporterConfig, writer: W) -> Self {
        config.sync_compiled_redact();
        Self {
            config: Arc::new(config),
            target: ConsoleTarget::SingleWriter(Mutex::new(Box::new(writer))),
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
        Self {
            config: Arc::new(config),
            target: ConsoleTarget::SplitWriters {
                stdout: Mutex::new(Box::new(stdout)),
                stderr: Mutex::new(Box::new(stderr)),
            },
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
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
        *self.last_timestamp.lock().unwrap() = Some(ts_ms);
        self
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
        if self.config.meta.format == OutputFormat::Json {
            if self.show_diff {
                *self.last_timestamp.lock().unwrap() = Some(message.ts);
            }
            return Logger::format_json_redacted(&self.config, message);
        }

        let prefix = match message.kind {
            LoggerType::Error => "[E]",
            LoggerType::Warn => "[W]",
            LoggerType::Info => "[I]",
            LoggerType::Debug => "[D]",
        };
        let space = " ".repeat(self.label.margin);
        let mut indent = 3 + self.label.margin;
        let mut output = String::new();

        if let Some(tpl) = &self.show_time {
            let formatted_time = format_timestamp_template(tpl, message.ts);
            indent += formatted_time.chars().count();
            output.push_str(&Logger::color(
                self.config.meta.colors,
                8,
                &formatted_time,
                "",
            ));
        }

        let code = Logger::code(&message.name, self.config.meta.colors).unwrap_or(0);
        let label = Logger::color(self.config.meta.colors, code, &message.name, ";1");
        let name_width = message.name.chars().count();
        let pad = " ".repeat(self.label.width.saturating_sub(name_width));

        match self.label.align {
            LabelAlign::Right => {
                output.push_str(&pad);
                output.push_str(&label);
                output.push_str(&space);
                output.push_str(prefix);
                output.push_str(&space);
                indent += self.label.width + self.label.margin;
            }
            LabelAlign::Left => {
                output.push_str(prefix);
                output.push_str(&space);
                output.push_str(&label);
                output.push_str(&pad);
                output.push_str(&space);
            }
        }

        let indent_str = format!("\n{}", " ".repeat(indent));
        let body = Logger::format_redacted(&self.config, message).replace('\n', &indent_str);
        output.push_str(&body);

        if !message.bindings.is_empty() {
            let bindings = LogValue::Object(message.bindings.clone())
                .stringify()
                .unwrap_or_else(|_| "{}".to_string());
            output.push(' ');
            output.push_str(&bindings);
        }

        if self.show_diff {
            let prev_ts = {
                let mut guard = self.last_timestamp.lock().unwrap();
                guard.replace(message.ts)
            };
            if let Some(prev) = prev_ts {
                let diff = message.ts.saturating_sub(prev);
                let diff_text = format!(" +{}", format_duration_ms(diff));
                output.push_str(&Logger::color(
                    self.config.meta.colors,
                    code,
                    &diff_text,
                    "",
                ));
            }
        }

        output
    }

    fn encode_pre_redacted(&self, message: &Message) -> Result<EncodedRecord, postcard::Error> {
        Logger::encode_redacted(&self.config, message)
    }

    fn write_line(&self, kind: LoggerType, line: &str) -> ExportOutcome {
        let to_stderr = matches!(kind, LoggerType::Error | LoggerType::Warn);
        match &self.target {
            ConsoleTarget::Stdio => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let res = if to_stderr {
                        writeln!(std::io::stderr(), "{line}")
                    } else {
                        writeln!(std::io::stdout(), "{line}")
                    };
                    handle_write_result(res)
                }
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = (to_stderr, line);
                    ExportOutcome::Delivered
                }
            }
            ConsoleTarget::SingleWriter(writer) => {
                let mut guard = writer.lock().unwrap();
                handle_write_result(writeln!(guard, "{line}"))
            }
            ConsoleTarget::SplitWriters { stdout, stderr } => {
                let target = if to_stderr { stderr } else { stdout };
                let mut guard = target.lock().unwrap();
                handle_write_result(writeln!(guard, "{line}"))
            }
        }
    }

    fn write_bytes(&self, bytes: &[u8]) -> ExportOutcome {
        match &self.target {
            ConsoleTarget::Stdio => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    handle_write_result(std::io::stdout().write_all(bytes))
                }
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = bytes;
                    ExportOutcome::Delivered
                }
            }
            ConsoleTarget::SingleWriter(writer) => {
                let mut guard = writer.lock().unwrap();
                handle_write_result(guard.write_all(bytes))
            }
            ConsoleTarget::SplitWriters { stdout, .. } => {
                let mut guard = stdout.lock().unwrap();
                handle_write_result(guard.write_all(bytes))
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
        if self.config.meta.format == OutputFormat::Postcard {
            return match self.encode_pre_redacted(message) {
                Ok(EncodedRecord::Binary(bytes)) => self.write_bytes(&bytes),
                Ok(EncodedRecord::Text(text)) => self.write_line(message.kind, &text),
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }
        let line = self.render_pre_redacted(message);
        self.write_line(message.kind, &line)
    }
}

/// Static utility methods and named logging facade.
#[derive(Clone)]
pub struct Logger {
    pub name: String,
    pub level: Option<u8>,
    pub fiber: Option<String>,
    pub bindings: BTreeMap<String, LogValue>,
    service: LoggerService,
}

impl Logger {
    /// Wrap `value` in ANSI color escape sequences according to `colors`, or return
    /// `value` unchanged when color output is disabled (`None` or `Some(0)`).
    pub fn color(colors: Option<u8>, code: u8, value: &str, decoration: &str) -> String {
        let Some(depth) = colors else {
            return value.to_string();
        };
        if depth == 0 {
            return value.to_string();
        }
        let color_part = if code < 8 {
            code.to_string()
        } else {
            format!("8;5;{code}")
        };
        let dec = if depth >= 2 { decoration } else { "" };
        format!("\u{001b}[3{color_part}{dec}m{value}\u{001b}[0m")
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
        let mut args: VecDeque<LogValue> = message.args.iter().cloned().collect();
        match args.front() {
            Some(LogValue::Error(err)) => {
                let text = err.display_text();
                args[0] = LogValue::String(text);
                args.push_front(LogValue::String("%s".to_string()));
            }
            Some(LogValue::String(_)) => {}
            _ => {
                args.push_front(LogValue::String("%o".to_string()));
            }
        }

        let template = match args.pop_front() {
            Some(LogValue::String(s)) => s,
            Some(other) => other.to_display_string(),
            None => String::new(),
        };

        let mut output = String::with_capacity(template.len());
        let chars: Vec<char> = template.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' && i + 1 < chars.len() {
                let next = chars[i + 1];
                if next == '%' {
                    output.push('%');
                    i += 2;
                    continue;
                }
                if next.is_ascii_alphabetic() {
                    if let Some(custom) = exporter.formatters.get(&next) {
                        let val = args.pop_front().unwrap_or(LogValue::Null);
                        match custom(&val, exporter, message) {
                            Ok(s) => output.push_str(&s),
                            Err(_) => output.push_str("[unformattable]"),
                        }
                        i += 2;
                        continue;
                    }
                    if is_builtin_specifier(next) {
                        let val = args.pop_front().unwrap_or(LogValue::Null);
                        output.push_str(&format_builtin(next, &val, colors, message));
                        i += 2;
                        continue;
                    }
                }
            }
            output.push(chars[i]);
            i += 1;
        }

        let custom_o = exporter.formatters.get(&'o');
        for arg in args {
            output.push(' ');
            if arg.is_object_like() {
                if let Some(custom) = custom_o {
                    match custom(&arg, exporter, message) {
                        Ok(s) => output.push_str(&s),
                        Err(_) => output.push_str("[unformattable]"),
                    }
                } else {
                    output.push_str(&format_builtin('o', &arg, colors, message));
                }
            } else {
                output.push_str(&arg.to_display_string());
            }
        }

        let max_length = exporter.meta.max_length.unwrap_or(DEFAULT_MAX_LENGTH);
        output
            .replace("\r\n", "\n")
            .split('\n')
            .map(|line| {
                let char_count = line.chars().count();
                if char_count > max_length {
                    let truncated: String = line.chars().take(max_length).collect();
                    format!("{truncated}...")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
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
        let msg = if exporter.formatters.is_empty()
            || (exporter.meta.colors.is_none() && exporter.meta.redact.is_none())
        {
            Self::format_redacted_with_colors(exporter, message, None)
        } else {
            let mut plain_cfg = exporter.clone();
            plain_cfg.meta.colors = None;
            plain_cfg.meta.redact = None;
            plain_cfg.compiled_redact = None;
            Self::format_redacted_with_colors(&plain_cfg, message, None)
        };
        let bindings_json = if message.bindings.is_empty() {
            "{}".to_string()
        } else {
            LogValue::Object(message.bindings.clone())
                .stringify()
                .unwrap_or_else(|_| "{}".to_string())
        };
        format!(
            "{{\"ts\":{},\"level\":{},\"type\":{},\"name\":{},\"msg\":{},\"bindings\":{}}}",
            message.ts,
            message.level,
            escape_json_string(message.kind.as_str()),
            escape_json_string(&message.name),
            escape_json_string(&msg),
            bindings_json,
        )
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
        Self {
            name: self.name.clone(),
            level: self.level,
            fiber: self.fiber.clone(),
            bindings: merge_bindings(&self.bindings, &overrides),
            service: self.service.clone(),
        }
    }

    pub fn error(&self, args: Vec<LogValue>) {
        self.service.log_with_bindings(
            LoggerType::Error,
            LoggerLevel::Error.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
        );
    }

    pub fn warn(&self, args: Vec<LogValue>) {
        self.service.log_with_bindings(
            LoggerType::Warn,
            LoggerLevel::Warn.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
        );
    }

    pub fn info(&self, args: Vec<LogValue>) {
        self.service.log_with_bindings(
            LoggerType::Info,
            LoggerLevel::Info.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
        );
    }

    pub fn debug(&self, args: Vec<LogValue>) {
        self.service.log_with_bindings(
            LoggerType::Debug,
            LoggerLevel::Debug.as_u8(),
            args,
            &self.name,
            self.level,
            self.fiber.as_deref(),
            &self.bindings,
        );
    }
}

fn is_builtin_specifier(ch: char) -> bool {
    matches!(ch, 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
}

fn format_builtin(
    specifier: char,
    value: &LogValue,
    colors: Option<u8>,
    message: &Message,
) -> String {
    match specifier {
        's' => value.to_display_string(),
        'd' | 'i' => {
            let n = value.to_number().trunc();
            format_js_number(n)
        }
        'f' => format_js_number(value.to_number()),
        'o' | 'O' => match value.stringify() {
            Ok(s) => s,
            Err(_) => value.to_display_string(),
        },
        'c' => String::new(),
        'C' => {
            let code = Logger::code(&message.name, colors).unwrap_or(0);
            Logger::color(colors, code, &value.to_display_string(), "")
        }
        _ => format!("%{specifier}"),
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
    if let Some(id) = error.id {
        if !visited.insert(id) {
            return;
        }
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
    } else if error.name == "SuppressedError" {
        if let Some((suppressed, err)) = &error.suppressed {
            expand_error_inner(suppressed, visited, out);
            expand_error_inner(err, visited, out);
            return;
        }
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

const ENV_LEVEL_NONE: u8 = u8::MAX;
const DYNAMIC_MAX_LEVEL: u8 = u8::MAX;

fn encode_env_level(level: Option<u8>) -> u8 {
    level.map_or(ENV_LEVEL_NONE, |v| v.min(ENV_LEVEL_NONE - 1))
}

fn decode_env_level(raw: u8) -> Option<u8> {
    (raw != ENV_LEVEL_NONE).then_some(raw)
}

fn exporter_max_level(cfg: &ExporterConfig, env_level: Option<u8>) -> u8 {
    let fallback = env_level.unwrap_or(LoggerLevel::Info.as_u8());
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

fn recompute_max_active_level(exporters: &[Arc<RegisteredExporter>], env_level: Option<u8>) -> u8 {
    let mut max_level = 0u8;
    for entry in exporters {
        match &entry.static_config {
            Some(cfg) => {
                max_level = max_level.max(exporter_max_level(cfg, env_level));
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
    redact: Option<Arc<CompiledRedact>>,
}

struct ServiceState {
    sn_message: AtomicU64,
    env_level: AtomicU8,
    max_active_level: AtomicU8,
    clock: ClockFn,
    buffer: Mutex<RingBuffer>,
    registry: Mutex<RegistryState>,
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
        let initial_env = resolve_env_log_level();
        let service = Self {
            state: Arc::new(ServiceState {
                sn_message: AtomicU64::new(0),
                env_level: AtomicU8::new(encode_env_level(initial_env)),
                max_active_level: AtomicU8::new(0),
                clock,
                buffer: Mutex::new(RingBuffer {
                    limit: DEFAULT_BUFFER_SIZE,
                    messages: VecDeque::new(),
                }),
                registry: Mutex::new(RegistryState {
                    sn_exporter: 0,
                    buffer_exporter_id: None,
                    console_exporter_id: None,
                    exporters: Arc::new(Vec::new()),
                    redact: None,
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
            let mut guard = service.state.registry.lock().unwrap();
            guard.buffer_exporter_id = Some(buffer_id);
            guard.console_exporter_id = Some(console_id);
        }
        service
    }

    /// Re-reads `CORDIS_LOG_LEVEL` / `LOG_LEVEL` from the process environment, updates the
    /// cached level and atomic dispatch fast path, and returns the resolved level.
    pub fn refresh_env_log_level(&self) -> Option<u8> {
        self.apply_env_log_level(resolve_env_log_level())
    }

    /// Re-reads the default log level using a custom environment lookup, updates the cached
    /// level and atomic dispatch fast path, and returns the resolved level.
    pub fn refresh_env_log_level_from<F>(&self, get_var: F) -> Option<u8>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.apply_env_log_level(resolve_env_log_level_from(get_var))
    }

    fn apply_env_log_level(&self, next: Option<u8>) -> Option<u8> {
        let guard = self.state.registry.lock().unwrap();
        self.state
            .env_level
            .store(encode_env_level(next), Ordering::Release);
        let max_level = recompute_max_active_level(&guard.exporters, next);
        self.state
            .max_active_level
            .store(max_level, Ordering::Release);
        next
    }

    /// Returns `true` if at least one external log exporter (excluding the built-in
    /// in-memory buffer exporter) is currently registered.
    pub fn has_external_exporter(&self) -> bool {
        let guard = self.state.registry.lock().unwrap();
        guard
            .exporters
            .iter()
            .any(|entry| Some(entry.id) != guard.buffer_exporter_id)
    }

    /// Returns the numeric exporter ID of the default [`ConsoleExporter`] if it is still
    /// registered, or `None` if it has been removed or cleared.
    pub fn console_exporter_id(&self) -> Option<u64> {
        self.state.registry.lock().unwrap().console_exporter_id
    }

    /// Configures service-wide declarative path redaction applied before dispatch to all
    /// exporters (including the built-in in-memory ring buffer).
    pub fn set_redact(&self, config: Option<RedactConfig>) {
        let compiled = config
            .as_ref()
            .and_then(CompiledRedact::from_config)
            .map(Arc::new);
        self.state.registry.lock().unwrap().redact = compiled;
    }

    /// Creates a named [`Logger`] backed by this service.
    pub fn logger(&self, name: impl Into<String>) -> Logger {
        Logger {
            name: name.into(),
            level: None,
            fiber: None,
            bindings: BTreeMap::new(),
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
        Logger {
            name: name.into(),
            level,
            fiber,
            bindings: BTreeMap::new(),
            service: self.clone(),
        }
    }

    /// Sets the maximum number of messages retained in the built-in ring buffer.
    pub fn set_buffer_size(&self, size: usize) {
        let mut guard = self.state.buffer.lock().unwrap();
        guard.limit = size;
        while guard.messages.len() > size {
            guard.messages.pop_front();
        }
    }

    /// Returns a snapshot of the bounded ring buffer in chronological order.
    pub fn buffer_snapshot(&self) -> Vec<Message> {
        self.state
            .buffer
            .lock()
            .unwrap()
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

        let mut guard = self.state.registry.lock().unwrap();
        guard.sn_exporter += 1;
        let id = guard.sn_exporter;
        let mut next = (*guard.exporters).clone();
        next.push(Arc::new(RegisteredExporter {
            id,
            exporter,
            static_config,
            static_redact,
            is_buffer,
            success: AtomicU64::new(0),
            reported: Mutex::new(None),
        }));
        let env_level = decode_env_level(self.state.env_level.load(Ordering::Acquire));
        let max_level = recompute_max_active_level(&next, env_level);
        guard.exporters = Arc::new(next);
        self.state
            .max_active_level
            .store(max_level, Ordering::Release);
        id
    }

    /// Removes a previously registered exporter by ID. Returns `true` if removed.
    pub fn remove_exporter(&self, id: u64) -> bool {
        let mut guard = self.state.registry.lock().unwrap();
        let before = guard.exporters.len();
        let mut next = (*guard.exporters).clone();
        next.retain(|entry| entry.id != id);
        let removed = next.len() < before;
        if removed {
            if guard.buffer_exporter_id == Some(id) {
                guard.buffer_exporter_id = None;
            }
            if guard.console_exporter_id == Some(id) {
                guard.console_exporter_id = None;
            }
            let env_level = decode_env_level(self.state.env_level.load(Ordering::Acquire));
            let max_level = recompute_max_active_level(&next, env_level);
            guard.exporters = Arc::new(next);
            self.state
                .max_active_level
                .store(max_level, Ordering::Release);
        }
        removed
    }

    /// Removes all registered exporters (including the default buffer and console exporters).
    pub fn clear_exporters(&self) {
        let mut guard = self.state.registry.lock().unwrap();
        guard.exporters = Arc::new(Vec::new());
        guard.buffer_exporter_id = None;
        guard.console_exporter_id = None;
        self.state.max_active_level.store(0, Ordering::Release);
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as delivered.
    pub fn resolve_export(&self, exporter_id: u64, sn: u64, is_report: bool) {
        if is_report {
            return;
        }
        let exporters = Arc::clone(&self.state.registry.lock().unwrap().exporters);
        if let Some(entry) = exporters.iter().find(|e| e.id == exporter_id) {
            entry.success.fetch_max(sn, Ordering::AcqRel);
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as failed and reports the error
    /// if failure suppression allows it.
    pub fn reject_export(&self, exporter_id: u64, sn: u64, is_report: bool, error: LogError) {
        if is_report {
            return;
        }
        let exporters = Arc::clone(&self.state.registry.lock().unwrap().exporters);
        let should_report = exporters
            .iter()
            .find(|e| e.id == exporter_id)
            .is_some_and(|entry| reject_entry(entry, sn));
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
        self.log_with_bindings(
            kind,
            level,
            args,
            name,
            logger_level,
            fiber,
            &BTreeMap::new(),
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
        if args.len() == 1 {
            if let LogValue::Error(err) = &args[0] {
                let service_redact = self.state.registry.lock().unwrap().redact.clone();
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
                    );
                }
                return;
            }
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
        );
    }

    fn report_error(&self, error: &LogError) {
        let empty = BTreeMap::new();
        for expanded in expand_error(error) {
            self.dispatch(
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                vec![LogValue::Error(expanded)],
                true,
                "logger",
                None,
                None,
                &empty,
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
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &BTreeMap<String, LogValue>,
    ) {
        let max_active = self.state.max_active_level.load(Ordering::Acquire);
        if max_active != DYNAMIC_MAX_LEVEL {
            let effective_max = logger_level.map_or(max_active, |ll| max_active.max(ll));
            if level > effective_max {
                return;
            }
        }

        // Snapshot immutable exporter list and pre-compiled service redaction config in one
        // brief lock so exporters execute without holding the registry lock.
        let (exporters, service_redact) = {
            let guard = self.state.registry.lock().unwrap();
            (Arc::clone(&guard.exporters), guard.redact.clone())
        };
        if exporters.is_empty() {
            return;
        }

        let env_level = decode_env_level(self.state.env_level.load(Ordering::Acquire));
        let mut sn: Option<u64> = None;
        let mut ts: Option<u64> = None;
        let mut errors: Vec<LogError> = Vec::new();
        let mut raw_args = Some(args);
        let mut base_message: Option<Arc<Message>> = None;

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
                .and_then(|map| map.get(name).or_else(|| map.get("default")).copied())
                .or(logger_level)
                .or(env_level)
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
                        let redacted_bindings =
                            redact_map_cow(bindings, &refs, censor, remove, 0, &mut ancestors)
                                .into_owned();
                        (redacted_args, redacted_bindings)
                    }
                    None => (owned_args, bindings.clone()),
                };
                Arc::new(Message {
                    sn: cur_sn,
                    ts: ts.unwrap(),
                    name: name.to_string(),
                    kind,
                    level,
                    args: final_args,
                    fiber: fiber.map(ToString::to_string),
                    bindings: final_bindings,
                })
            });

            if entry.is_buffer {
                push_ring_buffer(&self.state.buffer, Arc::clone(base_msg));
                if !is_report {
                    entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                }
                continue;
            }

            let outcome = if let Some(compiled) = &entry.static_redact {
                let redacted = redact_message_compiled(base_msg, compiled);
                entry.exporter.export_pre_redacted(redacted.as_ref())
            } else if entry.static_config.is_some() {
                entry.exporter.export_pre_redacted(base_msg)
            } else if let Some(compiled) = cfg.resolve_compiled_redact() {
                let redacted = redact_message_compiled(base_msg, &compiled);
                entry.exporter.export_pre_redacted(redacted.as_ref())
            } else {
                entry.exporter.export_pre_redacted(base_msg)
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
    let mut guard = buffer.lock().unwrap();
    let limit = guard.limit;
    guard.messages.push_back(message);
    while guard.messages.len() > limit {
        guard.messages.pop_front();
    }
}

fn reject_entry(entry: &RegisteredExporter, sn: u64) -> bool {
    let mut reported_guard = entry.reported.lock().unwrap();
    let success = entry.success.load(Ordering::Acquire);
    if let Some(reported) = *reported_guard {
        if !(reported < success && success < sn) {
            return false;
        }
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
