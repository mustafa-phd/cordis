use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::value::{LogError, LogValue, Message};

/// Default replacement string for redacted values.
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

/// Maximum nesting depth traversed by declarative path redaction before truncating containers.
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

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

pub(crate) fn redact_value_cow<'a>(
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

pub(crate) fn redact_error_cow<'a>(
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
pub(crate) struct CompiledRedact {
    pub(crate) source: RedactConfig,
    patterns: Vec<Vec<String>>,
}

impl CompiledRedact {
    pub(crate) fn from_config(config: &RedactConfig) -> Option<Self> {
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

    pub(crate) fn pattern_refs(&self) -> Vec<&[String]> {
        self.patterns.iter().map(Vec::as_slice).collect()
    }
}

pub(crate) fn redact_map_cow<'a>(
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

pub(crate) fn redact_value_compiled<'a>(
    value: &'a LogValue,
    compiled: &CompiledRedact,
) -> Cow<'a, LogValue> {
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

pub(crate) fn redact_message_compiled<'a>(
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
