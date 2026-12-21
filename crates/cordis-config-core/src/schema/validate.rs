use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::value::ConfigValue;

use super::types::{SchemaError, SchemaType};

const MAX_SUGGESTION_DISTANCE: usize = 2;

impl SchemaType {
    /// Validates `value` against this schema starting at root path `"$"`, returning the first error.
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
        self.validate_at(value, "$")
    }

    /// Validates `value` against this schema starting at a custom JSON path prefix, returning the first error.
    pub fn validate_at(&self, value: &ConfigValue, path: &str) -> Result<(), SchemaError> {
        match self.validate_all_at(value, path) {
            Ok(()) => Ok(()),
            Err(mut errors) => Err(errors.remove(0)),
        }
    }

    /// Validates `value` against this schema starting at root path `"$"`, collecting all errors.
    pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
        self.validate_all_at(value, "$")
    }

    /// Validates `value` against this schema starting at a custom JSON path prefix, collecting all errors.
    pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
        let mut errors = Vec::new();
        let mut path_stack = PathStack::new(path);
        self.check_all(value, &mut path_stack, &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn check_all<'a>(
        &'a self,
        value: &'a ConfigValue,
        path: &mut PathStack<'a>,
        errors: &mut Vec<SchemaError>,
    ) {
        let push_err = |path: &PathStack<'_>, errors: &mut Vec<SchemaError>, message: String| {
            errors.push(SchemaError {
                path: path.materialize(),
                message,
            });
        };
        match (self, value) {
            (SchemaType::Any, _) => {}
            (SchemaType::Null, ConfigValue::Null) => {}
            (SchemaType::Boolean, ConfigValue::Bool(_)) => {}
            (SchemaType::Number { min, max, .. }, ConfigValue::Int(i)) => {
                let n = *i as f64;
                if let Some(min) = min
                    && n < *min
                {
                    push_err(path, errors, format!("{i} is below the minimum {min}"));
                }
                if let Some(max) = max
                    && n > *max
                {
                    push_err(path, errors, format!("{i} is above the maximum {max}"));
                }
            }
            (SchemaType::Number { min, max, integer }, ConfigValue::Float(n)) => {
                if !n.is_finite() {
                    push_err(path, errors, format!("expected finite number, got {n}"));
                    return;
                }
                if *integer && n.fract() != 0.0 {
                    push_err(path, errors, format!("expected integer, got {n}"));
                }
                if let Some(min) = min
                    && n < min
                {
                    push_err(path, errors, format!("{n} is below the minimum {min}"));
                }
                if let Some(max) = max
                    && n > max
                {
                    push_err(path, errors, format!("{n} is above the maximum {max}"));
                }
            }
            (
                SchemaType::String {
                    min_len,
                    max_len,
                    one_of,
                },
                ConfigValue::String(s),
            ) => {
                let len = s.chars().count();
                if let Some(min) = min_len
                    && len < *min
                {
                    push_err(path, errors, format!("string shorter than {min} chars"));
                }
                if let Some(max) = max_len
                    && len > *max
                {
                    push_err(path, errors, format!("string longer than {max} chars"));
                }
                if let Some(allowed) = one_of
                    && !allowed.iter().any(|a| a == s)
                {
                    let hint =
                        format_did_you_mean(s, allowed.iter().map(std::string::String::as_str));
                    push_err(
                        path,
                        errors,
                        format!("value must be one of {allowed:?}{hint}"),
                    );
                }
            }
            (SchemaType::Array { items, max_items }, ConfigValue::Array(a)) => {
                if let Some(max) = max_items
                    && a.len() > *max
                {
                    push_err(path, errors, format!("more than {max} items"));
                }
                for (i, v) in a.iter().enumerate() {
                    path.push_index(i);
                    items.check_all(v, path, errors);
                    path.pop();
                }
            }
            (SchemaType::Object { fields, strict }, ConfigValue::Object(entries)) => {
                for (key, field) in fields {
                    match entries.get(key.as_str()) {
                        Some(v) => {
                            path.push_field(key.as_str());
                            field.schema.check_all(v, path, errors);
                            path.pop();
                        }
                        None if field.required => {
                            push_err(path, errors, format!("missing required field \"{key}\""));
                        }
                        None => {}
                    }
                }
                if *strict {
                    for (unknown, _) in entries {
                        if !fields.contains_key(unknown) {
                            let hint = format_did_you_mean(
                                unknown,
                                fields.keys().map(std::string::String::as_str),
                            );
                            push_err(path, errors, format!("unknown field \"{unknown}\"{hint}"));
                        }
                    }
                }
            }
            (SchemaType::Map { values }, ConfigValue::Object(entries)) => {
                for (key, v) in entries {
                    path.push_field(key.as_str());
                    values.check_all(v, path, errors);
                    path.pop();
                }
            }
            (SchemaType::Union { variants }, v) => {
                let mut reasons = Vec::with_capacity(variants.len());
                let mut current_path: Option<String> = None;
                for variant in variants {
                    let mut variant_errors = Vec::new();
                    variant.check_all(v, path, &mut variant_errors);
                    if variant_errors.is_empty() {
                        return;
                    }
                    let first = &variant_errors[0];
                    let cur = current_path.get_or_insert_with(|| path.materialize());
                    if first.path == *cur {
                        reasons.push(first.message.clone());
                    } else {
                        reasons.push(format!("{}: {}", first.path, first.message));
                    }
                }
                if reasons.is_empty() {
                    push_err(
                        path,
                        errors,
                        format!("no union variant matched a {}", v.kind()),
                    );
                } else {
                    push_err(
                        path,
                        errors,
                        format!(
                            "no union variant matched a {} ({})",
                            v.kind(),
                            reasons.join("; ")
                        ),
                    );
                }
            }
            (SchemaType::Optional { .. }, ConfigValue::Null) => {}
            (SchemaType::Optional { inner }, v) => inner.check_all(v, path, errors),
            (expected, got) => {
                push_err(
                    path,
                    errors,
                    format!("expected {}, got {}", expected.name(), got.kind()),
                );
            }
        }
    }
}

enum PathFrame<'a> {
    Field(&'a str),
    Index(usize),
}

struct PathStack<'a> {
    root: &'a str,
    frames: Vec<PathFrame<'a>>,
}

impl<'a> PathStack<'a> {
    fn new(root: &'a str) -> Self {
        Self {
            root,
            frames: Vec::new(),
        }
    }

    fn push_field(&mut self, key: &'a str) {
        self.frames.push(PathFrame::Field(key));
    }

    fn push_index(&mut self, index: usize) {
        self.frames.push(PathFrame::Index(index));
    }

    fn pop(&mut self) {
        self.frames.pop();
    }

    fn materialize(&self) -> String {
        if self.frames.is_empty() {
            return self.root.to_owned();
        }
        let mut out = String::with_capacity(self.root.len() + self.frames.len() * 8);
        out.push_str(self.root);
        for frame in &self.frames {
            match frame {
                PathFrame::Field(key) => {
                    out.push('.');
                    out.push_str(key);
                }
                PathFrame::Index(idx) => {
                    let _ = write!(out, "[{idx}]");
                }
            }
        }
        out
    }
}

/// Computes bounded Levenshtein edit distance, stopping early once distance exceeds `max_distance`.
fn levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m.abs_diff(n) > max_distance {
        return max_distance.saturating_add(1);
    }
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr: Vec<usize> = vec![0; n + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let val = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            curr[j + 1] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

fn format_did_you_mean<'a, I>(target: &str, candidates: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    let unique: BTreeSet<&'a str> = candidates.into_iter().collect();
    let mut matches: Vec<(&'a str, usize)> = Vec::new();
    for candidate in unique {
        if candidate == target {
            continue;
        }
        let distance = levenshtein(target, candidate, MAX_SUGGESTION_DISTANCE);
        if distance <= MAX_SUGGESTION_DISTANCE {
            matches.push((candidate, distance));
        }
    }
    if matches.is_empty() {
        return String::new();
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
    let formatted = matches
        .into_iter()
        .map(|(name, _)| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(" or ");
    format!(" (did you mean {formatted}?)")
}
