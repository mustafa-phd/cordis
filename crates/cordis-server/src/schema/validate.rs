use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

use cordis_core::ValidationIssue;

use super::compile::CompiledSchema;

/// Stack-allocated borrowed path segment; materialized into `Vec<String>` only when
/// recording a [`ValidationIssue`] (zero path allocations on valid payloads).
#[derive(Clone, Copy)]
pub(super) enum PathSegment<'a> {
    Key(&'a str),
    Index(usize),
}

/// Linked stack-allocated validation path node.
#[derive(Clone, Copy)]
pub(super) struct PathNode<'a> {
    parent: Option<&'a PathNode<'a>>,
    segment: PathSegment<'a>,
}

impl<'a> PathNode<'a> {
    #[inline]
    pub(super) const fn root(key: &'a str) -> Self {
        Self {
            parent: None,
            segment: PathSegment::Key(key),
        }
    }

    #[inline]
    pub(super) const fn child_key<'b>(&'b self, key: &'b str) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            segment: PathSegment::Key(key),
        }
    }

    #[inline]
    pub(super) const fn child_index<'b>(&'b self, index: usize) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            segment: PathSegment::Index(index),
        }
    }

    #[cold]
    pub(super) fn to_vec(self) -> Vec<String> {
        let mut depth = 0usize;
        let mut cur = Some(&self);
        while let Some(node) = cur {
            depth += 1;
            cur = node.parent;
        }
        let mut out = Vec::with_capacity(depth);
        let mut cur = Some(&self);
        while let Some(node) = cur {
            out.push(match node.segment {
                PathSegment::Key(s) => s.to_owned(),
                PathSegment::Index(i) => i.to_string(),
            });
            cur = node.parent;
        }
        out.reverse();
        out
    }
}

/// Compact O(1) tracker for required keys (stack bitmask for <= 64 keys, heap fallback otherwise).
pub(super) enum RequiredTracker {
    Inline(u64),
    Heap(Vec<bool>),
}

impl RequiredTracker {
    #[inline]
    pub(super) fn new(len: usize) -> Self {
        if len <= 64 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![false; len])
        }
    }

    #[inline]
    pub(super) fn mark(&mut self, idx: usize) {
        match self {
            Self::Inline(bits) => *bits |= 1u64 << idx,
            Self::Heap(flags) => {
                if let Some(slot) = flags.get_mut(idx) {
                    *slot = true;
                }
            }
        }
    }

    #[inline]
    pub(super) fn is_set(&self, idx: usize) -> bool {
        match self {
            Self::Inline(bits) => (*bits & (1u64 << idx)) != 0,
            Self::Heap(flags) => flags.get(idx).copied().unwrap_or(false),
        }
    }
}

pub(super) struct SchemaSeed<'a> {
    pub(super) schema: &'a CompiledSchema,
    pub(super) path: &'a PathNode<'a>,
    pub(super) issues: &'a mut Vec<ValidationIssue>,
}

impl<'de> DeserializeSeed<'de> for SchemaSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        match self.schema {
            CompiledSchema::Any => {
                let _ = IgnoredAny::deserialize(deserializer)?;
                Ok(())
            }
            _ => deserializer.deserialize_any(self),
        }
    }
}

impl<'a> SchemaSeed<'a> {
    fn unwrap_nullable(&self) -> (&'a CompiledSchema, bool) {
        let mut cur = self.schema;
        let mut nullable = false;
        while let CompiledSchema::Nullable(inner) = cur {
            nullable = true;
            cur = inner;
        }
        (cur, nullable)
    }

    fn record_mismatch(&mut self, got: &str) {
        let (effective, _) = self.unwrap_nullable();
        let expected = match effective {
            CompiledSchema::Any => return,
            CompiledSchema::String { .. } => "string",
            CompiledSchema::Integer { .. } => "integer",
            CompiledSchema::Number { .. } => "number",
            CompiledSchema::Boolean => "boolean",
            CompiledSchema::Array { .. } => "array",
            CompiledSchema::Object { .. } => "object",
            CompiledSchema::Nullable(_) => unreachable!(),
        };
        self.issues.push(ValidationIssue::with_path(
            format!("expected {expected}, got {got}"),
            self.path.to_vec(),
        ));
    }
}

impl<'de> Visitor<'de> for SchemaSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E: serde::de::Error>(mut self) -> Result<(), E> {
        let (effective, nullable) = self.unwrap_nullable();
        if nullable || matches!(effective, CompiledSchema::Any) {
            return Ok(());
        }
        self.record_mismatch("null");
        Ok(())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.visit_unit()
    }

    fn visit_bool<E: serde::de::Error>(mut self, _v: bool) -> Result<(), E> {
        let (effective, _) = self.unwrap_nullable();
        if matches!(effective, CompiledSchema::Boolean | CompiledSchema::Any) {
            return Ok(());
        }
        self.record_mismatch("boolean");
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(mut self, v: i64) -> Result<(), E> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => {}
            CompiledSchema::Integer { minimum, maximum } => {
                validate_int_constraints(v, *minimum, *maximum, self.path, self.issues);
            }
            CompiledSchema::Number { minimum, maximum } => {
                validate_num_constraints(v as f64, *minimum, *maximum, self.path, self.issues);
            }
            _ => self.record_mismatch("number"),
        }
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(mut self, v: u64) -> Result<(), E> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => {}
            CompiledSchema::Integer { minimum, maximum } => {
                if let Ok(i) = i64::try_from(v) {
                    validate_int_constraints(i, *minimum, *maximum, self.path, self.issues);
                } else {
                    self.issues.push(ValidationIssue::with_path(
                        "integer value out of i64 range",
                        self.path.to_vec(),
                    ));
                }
            }
            CompiledSchema::Number { minimum, maximum } => {
                validate_num_constraints(v as f64, *minimum, *maximum, self.path, self.issues);
            }
            _ => self.record_mismatch("number"),
        }
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(mut self, v: f64) -> Result<(), E> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => {}
            CompiledSchema::Number { minimum, maximum } => {
                if v.is_finite() {
                    validate_num_constraints(v, *minimum, *maximum, self.path, self.issues);
                } else {
                    self.issues.push(ValidationIssue::with_path(
                        "expected finite number",
                        self.path.to_vec(),
                    ));
                }
            }
            _ => self.record_mismatch("number"),
        }
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(mut self, v: &str) -> Result<(), E> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => {}
            CompiledSchema::String {
                min_length,
                max_length,
                format,
                enum_values,
            } => {
                validate_string_constraints(
                    v,
                    *min_length,
                    *max_length,
                    format.as_deref(),
                    enum_values.as_ref(),
                    self.path,
                    self.issues,
                );
            }
            _ => self.record_mismatch("string"),
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => while seq.next_element::<IgnoredAny>()?.is_some() {},
            CompiledSchema::Array {
                items,
                min_items,
                max_items,
            } => {
                let mut idx = 0usize;
                loop {
                    let elem_path = self.path.child_index(idx);
                    let next = seq.next_element_seed(SchemaSeed {
                        schema: items,
                        path: &elem_path,
                        issues: self.issues,
                    })?;
                    if next.is_none() {
                        break;
                    }
                    idx += 1;
                }
                if let Some(min) = min_items
                    && idx < *min
                {
                    self.issues.push(ValidationIssue::with_path(
                        format!("expected at least {min} item(s), got {idx}"),
                        self.path.to_vec(),
                    ));
                }
                if let Some(max) = max_items
                    && idx > *max
                {
                    self.issues.push(ValidationIssue::with_path(
                        format!("expected at most {max} item(s), got {idx}"),
                        self.path.to_vec(),
                    ));
                }
            }
            _ => {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                self.record_mismatch("array");
            }
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        let (effective, _) = self.unwrap_nullable();
        match effective {
            CompiledSchema::Any => while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {},
            CompiledSchema::Object {
                properties,
                required,
                required_index,
                additional_properties,
            } => {
                let mut seen_required = RequiredTracker::new(required.len());
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if let Some(&req_idx) = required_index.get(key.as_ref()) {
                        seen_required.mark(req_idx);
                    }
                    if let Some((prop_key, prop_schema)) = properties.get_key_value(key.as_ref()) {
                        let field_path = self.path.child_key(prop_key);
                        map.next_value_seed(SchemaSeed {
                            schema: prop_schema,
                            path: &field_path,
                            issues: self.issues,
                        })?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                        if !additional_properties {
                            self.issues.push(ValidationIssue::with_path(
                                format!("unexpected property '{key}'"),
                                self.path.child_key(key.as_ref()).to_vec(),
                            ));
                        }
                    }
                }
                for (idx, req_key) in required.iter().enumerate() {
                    if !seen_required.is_set(idx) {
                        self.issues.push(ValidationIssue::with_path(
                            format!("missing required property '{req_key}'"),
                            self.path.child_key(req_key).to_vec(),
                        ));
                    }
                }
            }
            _ => {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                self.record_mismatch("object");
            }
        }
        Ok(())
    }
}

pub(super) fn validate_string_constraints(
    s: &str,
    min_length: Option<usize>,
    max_length: Option<usize>,
    format: Option<&str>,
    enum_values: Option<&HashSet<String>>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    let char_len = s.chars().count();
    if let Some(min) = min_length
        && char_len < min
    {
        issues.push(ValidationIssue::with_path(
            format!("string length must be at least {min}, got {char_len}"),
            path.to_vec(),
        ));
    }
    if let Some(max) = max_length
        && char_len > max
    {
        issues.push(ValidationIssue::with_path(
            format!("string length must be at most {max}, got {char_len}"),
            path.to_vec(),
        ));
    }
    if let Some(allowed) = enum_values
        && !allowed.contains(s)
    {
        issues.push(ValidationIssue::with_path(
            format!("value '{s}' is not one of allowed values"),
            path.to_vec(),
        ));
    }
    if let Some(fmt) = format
        && !matches_string_format(fmt, s)
    {
        issues.push(ValidationIssue::with_path(
            format!("string does not match format '{fmt}'"),
            path.to_vec(),
        ));
    }
}

pub(super) fn validate_int_constraints(
    val: i64,
    minimum: Option<i64>,
    maximum: Option<i64>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(min) = minimum
        && val < min
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be >= {min}, got {val}"),
            path.to_vec(),
        ));
    }
    if let Some(max) = maximum
        && val > max
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be <= {max}, got {val}"),
            path.to_vec(),
        ));
    }
}

pub(super) fn validate_num_constraints(
    val: f64,
    minimum: Option<f64>,
    maximum: Option<f64>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(min) = minimum
        && val < min
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be >= {min}, got {val}"),
            path.to_vec(),
        ));
    }
    if let Some(max) = maximum
        && val > max
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be <= {max}, got {val}"),
            path.to_vec(),
        ));
    }
}

/// Zero-regex built-in string format checks. Unknown formats pass through so
/// custom OpenAPI formats (e.g. `"password"`, `"hostname"`) are preserved.
fn matches_string_format(format: &str, value: &str) -> bool {
    match format {
        "uuid" => is_valid_uuid(value),
        "email" => is_valid_email(value),
        "uri" | "url" => is_valid_uri(value),
        "date" => is_valid_date(value),
        "date-time" => is_valid_date_time(value),
        _ => true,
    }
}

fn is_valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_email(s: &str) -> bool {
    if s.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_valid_uri(s: &str) -> bool {
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !rest.is_empty()
}

fn is_valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(month) = s[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u8>() else {
        return false;
    };
    b[0..4].iter().all(u8::is_ascii_digit) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_valid_date_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 19 {
        return false;
    }
    if !is_valid_date(&s[..10]) || !matches!(b[10], b'T' | b't') {
        return false;
    }
    if b[13] != b':' || b[16] != b':' {
        return false;
    }
    let Ok(hour) = s[11..13].parse::<u8>() else {
        return false;
    };
    let Ok(min) = s[14..16].parse::<u8>() else {
        return false;
    };
    let Ok(sec) = s[17..19].parse::<u8>() else {
        return false;
    };
    hour <= 23 && min <= 59 && sec <= 60
}
