use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::redact::{CompiledRedact, RedactConfig, redact_message_compiled, redact_value_compiled};
use crate::value::{LogError, LogValue, Message};

/// Default maximum nesting depth for [`sanitize_for_json`] and [`encode_message_postcard`].
pub const DEFAULT_INSPECT_DEPTH: usize = 6;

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
