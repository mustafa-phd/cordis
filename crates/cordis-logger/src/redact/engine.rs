use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::value::{LogValue, Message};

use super::config::{DEFAULT_REDACT_MAX_DEPTH, RedactConfig};
use super::error::redact_error_cow;
use super::trie::{ActiveNodes, CompiledRedact, StepResult, format_usize_stack, step_active};

pub(crate) fn redact_value_cow<'a>(
    value: &'a LogValue,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    if active.is_empty() {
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
            match redact_map_cow(map, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::TaggedObject { fields, .. } => {
            if fields.is_empty() {
                return Cow::Borrowed(value);
            }
            match redact_map_cow(fields, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::Array(items) => {
            if items.is_empty() || !active.can_match_array() {
                return Cow::Borrowed(value);
            }
            let mut out: Option<Vec<LogValue>> = None;
            if active.needs_index_key() {
                let mut key_buf = [0u8; 20];
                for (idx, item) in items.iter().enumerate() {
                    let key = format_usize_stack(idx, &mut key_buf);
                    match step_active(active, Some(key)) {
                        StepResult::Matched => {
                            let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                            if !remove {
                                vec.push(LogValue::String(censor.to_string()));
                            }
                        }
                        StepResult::Continue(next) => {
                            match redact_value_cow(
                                item,
                                &next,
                                censor,
                                remove,
                                depth + 1,
                                error_ancestors,
                            ) {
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
                        }
                        StepResult::NoMatch => {
                            if let Some(vec) = out.as_mut() {
                                vec.push(item.clone());
                            }
                        }
                    }
                }
            } else {
                match step_active(active, None) {
                    StepResult::Matched => {
                        if remove {
                            return Cow::Owned(LogValue::Array(Vec::new()));
                        }
                        return Cow::Owned(LogValue::Array(vec![
                            LogValue::String(
                                censor.to_string()
                            );
                            items.len()
                        ]));
                    }
                    StepResult::Continue(next) => {
                        for (idx, item) in items.iter().enumerate() {
                            match redact_value_cow(
                                item,
                                &next,
                                censor,
                                remove,
                                depth + 1,
                                error_ancestors,
                            ) {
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
                        }
                    }
                    StepResult::NoMatch => {}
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
            match redact_error_cow(err, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(redacted) => Cow::Owned(LogValue::Error(redacted)),
            }
        }
    }
}

pub(crate) fn redact_map_cow<'a>(
    map: &'a BTreeMap<String, LogValue>,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() || active.is_empty() {
        return Cow::Borrowed(map);
    }
    if let ActiveNodes::Single(node) = active
        && !node.is_globstar
        && node.wildcard.is_none()
        && node.globstar.is_none()
    {
        let mut out: Option<BTreeMap<String, LogValue>> = None;
        for (idx, (key, val)) in map.iter().enumerate() {
            if let Some(child) = node.exact.get(key) {
                if child.terminal {
                    let m = out.get_or_insert_with(|| {
                        map.iter()
                            .take(idx)
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    });
                    if !remove {
                        m.insert(key.clone(), LogValue::String(censor.to_string()));
                    }
                } else {
                    let next = ActiveNodes::single(child);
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
                }
            } else if let Some(m) = out.as_mut() {
                m.insert(key.clone(), val.clone());
            }
        }
        return match out {
            Some(m) => Cow::Owned(m),
            None => Cow::Borrowed(map),
        };
    }

    let mut out: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (key, val)) in map.iter().enumerate() {
        match step_active(active, Some(key)) {
            StepResult::Matched => {
                let m = out.get_or_insert_with(|| {
                    map.iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                if !remove {
                    m.insert(key.clone(), LogValue::String(censor.to_string()));
                }
            }
            StepResult::Continue(next) => {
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
            }
            StepResult::NoMatch => {
                if let Some(m) = out.as_mut() {
                    m.insert(key.clone(), val.clone());
                }
            }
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
    let root = ActiveNodes::single(compiled.root());
    let mut ancestors = Vec::new();
    redact_value_cow(
        value,
        &root,
        &compiled.source.censor,
        compiled.source.remove,
        0,
        &mut ancestors,
    )
}

pub(super) fn redact_map_compiled<'a>(
    map: &'a BTreeMap<String, LogValue>,
    compiled: &CompiledRedact,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() {
        return Cow::Borrowed(map);
    }
    let root = ActiveNodes::single(compiled.root());
    let mut ancestors = Vec::new();
    redact_map_cow(
        map,
        &root,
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
    let root = ActiveNodes::single(compiled.root());
    let censor = &compiled.source.censor;
    let remove = compiled.source.remove;
    let mut ancestors = Vec::new();

    let mut new_args: Option<Vec<LogValue>> = None;
    for (idx, arg) in message.args.iter().enumerate() {
        ancestors.clear();
        match redact_value_cow(arg, &root, censor, remove, 0, &mut ancestors) {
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
    let bindings_cow = redact_map_cow(&message.bindings, &root, censor, remove, 0, &mut ancestors);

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
