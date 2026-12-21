//! Declarative runtime configuration schemas for [`crate::value::ConfigValue`].
//!
//! Validates [`crate::value::ConfigValue`] trees directly with JSON-path diagnostics (e.g.
//! `$.retry.backoffFactor`) and derives [`serde::Serialize`]/[`serde::Deserialize`] for
//! compact binary `postcard` transport across native and WASM boundaries.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

/// Declarative description of an accepted [`crate::value::ConfigValue`] shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    /// Accepts any value.
    Any,
    /// Accepts only [`crate::value::ConfigValue::Null`].
    Null,
    /// Accepts only [`crate::value::ConfigValue::Bool`].
    Boolean,
    /// Accepts [`crate::value::ConfigValue::Int`] or finite [`crate::value::ConfigValue::Float`] with optional bounds.
    Number {
        /// Inclusive minimum.
        #[serde(default)]
        min: Option<f64>,
        /// Inclusive maximum.
        #[serde(default)]
        max: Option<f64>,
        /// Reject fractional values when `true`.
        #[serde(default)]
        integer: bool,
    },
    /// Accepts [`crate::value::ConfigValue::String`] with optional length bounds and enumerated allowed values.
    String {
        /// Minimum length in Unicode scalar values (`chars().count()`).
        #[serde(default)]
        min_len: Option<usize>,
        /// Maximum length in Unicode scalar values (`chars().count()`).
        #[serde(default)]
        max_len: Option<usize>,
        /// Enumerated allowed string values.
        #[serde(default)]
        one_of: Option<Vec<std::string::String>>,
    },
    /// Accepts a homogeneous [`crate::value::ConfigValue::Array`].
    Array {
        /// Schema applied to each array element.
        items: Box<SchemaType>,
        /// Maximum allowed number of items.
        #[serde(default)]
        max_items: Option<usize>,
    },
    /// Accepts a [`crate::value::ConfigValue::Object`] with named fields.
    Object {
        /// Named field schemas.
        #[serde(default)]
        fields: BTreeMap<std::string::String, Field>,
        /// Reject unknown fields when `true` (default: `true`).
        #[serde(default = "default_true")]
        strict: bool,
    },
    /// Accepts a value matching any candidate variant.
    Union {
        /// Candidate schemas tried in order.
        variants: Vec<SchemaType>,
    },
    /// Accepts [`crate::value::ConfigValue::Null`] or a value matching `inner`.
    Optional {
        /// Inner schema validated when the value is not `Null`.
        inner: Box<SchemaType>,
    },
    /// Accepts a [`crate::value::ConfigValue::Object`] whose values all satisfy `values`.
    Map {
        /// Schema applied to every map value.
        values: Box<SchemaType>,
    },
}

fn default_true() -> bool {
    true
}

/// One named member of a [`SchemaType::Object`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// Member schema.
    pub schema: SchemaType,
    /// Whether the member must be present on the object.
    #[serde(default)]
    pub required: bool,
    /// Human-readable documentation for tooling.
    #[serde(default)]
    pub description: Option<String>,
}

/// A validation failure carrying the JSON path that caused it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    /// JSON path such as `$.retry.backoffFactor` or `$.items[0]`.
    pub path: String,
    /// Human-readable validation failure reason.
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SchemaError {}

impl SchemaType {
    /// Starts building a [`SchemaType::Object`] with `strict = true` by default.
    pub fn object() -> ObjectBuilder {
        ObjectBuilder {
            fields: BTreeMap::new(),
            strict: true,
        }
    }

    /// Human-readable schema type name for diagnostics.
    #[inline]
    pub fn name(&self) -> &'static str {
        match self {
            SchemaType::Any => "any",
            SchemaType::Null => "null",
            SchemaType::Boolean => "boolean",
            SchemaType::Number { .. } => "number",
            SchemaType::String { .. } => "string",
            SchemaType::Array { .. } => "array",
            SchemaType::Object { .. } => "object",
            SchemaType::Union { .. } => "union",
            SchemaType::Optional { .. } => "optional",
            SchemaType::Map { .. } => "map",
        }
    }
}

/// Fluent builder for [`SchemaType::Object`].
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    fields: BTreeMap<String, Field>,
    strict: bool,
}

impl ObjectBuilder {
    /// Adds a named field to the object schema.
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: None,
            },
        );
        self
    }

    /// Adds a documented named field to the object schema.
    pub fn documented(
        mut self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: &str,
    ) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: Some(description.to_owned()),
            },
        );
        self
    }

    /// Allows unknown fields on the object (`strict = false`).
    pub fn lenient(mut self) -> Self {
        self.strict = false;
        self
    }

    /// Finishes building the [`SchemaType::Object`].
    pub fn build(self) -> SchemaType {
        SchemaType::Object {
            fields: self.fields,
            strict: self.strict,
        }
    }
}

/// Types that can describe their own [`ConfigValue`] shape.
pub trait Schema {
    /// Returns the [`SchemaType`] describing this type.
    fn schema() -> SchemaType;
}

impl Schema for () {
    fn schema() -> SchemaType {
        SchemaType::Union {
            variants: vec![
                SchemaType::Null,
                SchemaType::Object {
                    fields: BTreeMap::new(),
                    strict: true,
                },
            ],
        }
    }
}

impl Schema for bool {
    fn schema() -> SchemaType {
        SchemaType::Boolean
    }
}

impl Schema for String {
    fn schema() -> SchemaType {
        SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: None,
        }
    }
}

impl Schema for f32 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for f64 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for ConfigValue {
    fn schema() -> SchemaType {
        SchemaType::Any
    }
}

impl<T: Schema> Schema for Option<T> {
    fn schema() -> SchemaType {
        SchemaType::Optional {
            inner: Box::new(T::schema()),
        }
    }
}

impl<T: Schema> Schema for Vec<T> {
    fn schema() -> SchemaType {
        SchemaType::Array {
            items: Box::new(T::schema()),
            max_items: None,
        }
    }
}

impl<T: Schema> Schema for BTreeMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Map {
            values: Box::new(T::schema()),
        }
    }
}

impl<T: Schema> Schema for HashMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Map {
            values: Box::new(T::schema()),
        }
    }
}

macro_rules! int_schema {
    ($($t:ty),* $(,)?) => {$(
        impl Schema for $t {
            fn schema() -> SchemaType {
                SchemaType::Number {
                    min: Some(<$t>::MIN as f64),
                    max: Some(<$t>::MAX as f64),
                    integer: true,
                }
            }
        }
    )*};
}

int_schema!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

const MAX_SUGGESTION_DISTANCE: usize = 2;
const MAX_SCHEMA_DEPTH: usize = 128;

impl SchemaType {
    /// Validates `value` against this schema starting at root path `"$"`, returning the first error.
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
        self.validate_at(value, "$")
    }

    /// Validates `value` against this schema starting at a custom JSON path prefix, returning the first error.
    pub fn validate_at(&self, value: &ConfigValue, path: &str) -> Result<(), SchemaError> {
        let mut errors = Vec::new();
        let mut path_stack = PathStack::new(path);
        self.check_all(value, &mut path_stack, &mut errors, 0, true);
        if let Some(first) = errors.into_iter().next() {
            Err(first)
        } else {
            Ok(())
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
        self.check_all(value, &mut path_stack, &mut errors, 0, false);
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
        depth: usize,
        stop_on_first: bool,
    ) {
        if stop_on_first && !errors.is_empty() {
            return;
        }
        let push_err = |path: &PathStack<'_>, errors: &mut Vec<SchemaError>, message: String| {
            errors.push(SchemaError {
                path: path.materialize(),
                message,
            });
        };
        if depth >= MAX_SCHEMA_DEPTH {
            push_err(
                path,
                errors,
                format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"),
            );
            return;
        }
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
                    if stop_on_first {
                        return;
                    }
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
                    if stop_on_first {
                        return;
                    }
                }
                if let Some(min) = min
                    && n < min
                {
                    push_err(path, errors, format!("{n} is below the minimum {min}"));
                    if stop_on_first {
                        return;
                    }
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
                if min_len.is_some() || max_len.is_some() {
                    let len = if s.is_ascii() {
                        s.len()
                    } else {
                        s.chars().count()
                    };
                    if let Some(min) = min_len
                        && len < *min
                    {
                        push_err(path, errors, format!("string shorter than {min} chars"));
                        if stop_on_first {
                            return;
                        }
                    }
                    if let Some(max) = max_len
                        && len > *max
                    {
                        push_err(path, errors, format!("string longer than {max} chars"));
                        if stop_on_first {
                            return;
                        }
                    }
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
                    if stop_on_first {
                        return;
                    }
                }
                for (i, v) in a.iter().enumerate() {
                    path.push_index(i);
                    items.check_all(v, path, errors, depth + 1, stop_on_first);
                    path.pop();
                    if stop_on_first && !errors.is_empty() {
                        return;
                    }
                }
            }
            (SchemaType::Object { fields, strict }, ConfigValue::Object(entries)) => {
                let mut matched_count = 0usize;
                for (key, field) in fields {
                    match entries.get(key.as_str()) {
                        Some(v) => {
                            matched_count += 1;
                            path.push_field(key.as_str());
                            field
                                .schema
                                .check_all(v, path, errors, depth + 1, stop_on_first);
                            path.pop();
                        }
                        None if field.required => {
                            push_err(path, errors, format!("missing required field \"{key}\""));
                        }
                        None => {}
                    }
                    if stop_on_first && !errors.is_empty() {
                        return;
                    }
                }
                if *strict && matched_count != entries.len() {
                    for (unknown, _) in entries {
                        if !fields.contains_key(unknown) {
                            let hint = format_did_you_mean(
                                unknown,
                                fields.keys().map(std::string::String::as_str),
                            );
                            push_err(path, errors, format!("unknown field \"{unknown}\"{hint}"));
                            if stop_on_first {
                                return;
                            }
                        }
                    }
                }
            }
            (SchemaType::Map { values }, ConfigValue::Object(entries)) => {
                for (key, v) in entries {
                    path.push_field(key.as_str());
                    values.check_all(v, path, errors, depth + 1, stop_on_first);
                    path.pop();
                    if stop_on_first && !errors.is_empty() {
                        return;
                    }
                }
            }
            (SchemaType::Union { variants }, v) => {
                let mut reasons: Vec<String> = Vec::new();
                let mut current_path: Option<String> = None;
                let mut variant_errors: Vec<SchemaError> = Vec::new();
                for variant in variants {
                    variant_errors.clear();
                    variant.check_all(v, path, &mut variant_errors, depth + 1, true);
                    if variant_errors.is_empty() {
                        return;
                    }
                    if reasons.is_empty() {
                        reasons.reserve(variants.len());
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
            (SchemaType::Optional { inner }, v) => {
                inner.check_all(v, path, errors, depth + 1, stop_on_first);
            }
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

const INLINE_PATH_FRAMES: usize = 16;

#[derive(Clone, Copy)]
enum PathFrame<'a> {
    Field(&'a str),
    Index(usize),
}

struct PathStack<'a> {
    root: &'a str,
    inline: [PathFrame<'a>; INLINE_PATH_FRAMES],
    inline_len: usize,
    overflow: Vec<PathFrame<'a>>,
}

impl<'a> PathStack<'a> {
    #[inline]
    fn new(root: &'a str) -> Self {
        Self {
            root,
            inline: [PathFrame::Index(0); INLINE_PATH_FRAMES],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, frame: PathFrame<'a>) {
        if self.inline_len < INLINE_PATH_FRAMES {
            self.inline[self.inline_len] = frame;
            self.inline_len += 1;
        } else {
            self.overflow.push(frame);
        }
    }

    #[inline]
    fn push_field(&mut self, key: &'a str) {
        self.push(PathFrame::Field(key));
    }

    #[inline]
    fn push_index(&mut self, index: usize) {
        self.push(PathFrame::Index(index));
    }

    #[inline]
    fn pop(&mut self) {
        if !self.overflow.is_empty() {
            self.overflow.pop();
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
        }
    }

    fn materialize(&self) -> String {
        let total_len = self.inline_len + self.overflow.len();
        if total_len == 0 {
            return self.root.to_owned();
        }
        let mut out = String::with_capacity(self.root.len() + total_len * 8);
        out.push_str(self.root);
        for frame in self.inline[..self.inline_len]
            .iter()
            .chain(self.overflow.iter())
        {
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

fn format_did_you_mean<'a, I>(target: &str, candidates: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    let matches = cordis_core::diagnostics::find_closest_services(
        target,
        candidates,
        MAX_SUGGESTION_DISTANCE,
    );
    if matches.is_empty() {
        return String::new();
    }
    let cap = 20 + matches.iter().map(|name| name.len() + 6).sum::<usize>();
    let mut out = String::with_capacity(cap);
    out.push_str(" (did you mean ");
    for (idx, name) in matches.iter().enumerate() {
        if idx > 0 {
            out.push_str(" or ");
        }
        out.push('"');
        out.push_str(name);
        out.push('"');
    }
    out.push_str("?)");
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use super::*;
    use crate::value::ConfigValue;
    use crate::{decode_wire, encode_wire};

    #[test]
    fn validates_primitives_and_null() {
        assert!(SchemaType::Any.validate(&ConfigValue::Null).is_ok());
        assert!(SchemaType::Any.validate(&ConfigValue::Opaque(7)).is_ok());

        assert!(SchemaType::Null.validate(&ConfigValue::Null).is_ok());
        let err = SchemaType::Null
            .validate(&ConfigValue::Bool(true))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert_eq!(err.message, "expected null, got boolean");

        assert!(
            SchemaType::Boolean
                .validate(&ConfigValue::Bool(false))
                .is_ok()
        );
        let err = SchemaType::Boolean
            .validate(&ConfigValue::String("true".into()))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert_eq!(err.message, "expected boolean, got string");
    }

    #[test]
    fn validates_number_bounds_integer_and_finite() {
        let int_schema = SchemaType::Number {
            min: Some(0.0),
            max: Some(100.0),
            integer: true,
        };
        assert!(int_schema.validate(&ConfigValue::Int(0)).is_ok());
        assert!(int_schema.validate(&ConfigValue::Int(100)).is_ok());
        assert!(int_schema.validate(&ConfigValue::Float(42.0)).is_ok());

        let err = int_schema.validate(&ConfigValue::Int(-1)).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("below the minimum"));

        let err = int_schema.validate(&ConfigValue::Int(101)).unwrap_err();
        assert!(err.message.contains("above the maximum"));

        let err = int_schema.validate(&ConfigValue::Float(1.5)).unwrap_err();
        assert!(err.message.contains("expected integer"));

        let err = int_schema
            .validate(&ConfigValue::Float(f64::NAN))
            .unwrap_err();
        assert!(err.message.contains("finite"));

        let err = int_schema
            .validate(&ConfigValue::Float(f64::INFINITY))
            .unwrap_err();
        assert!(err.message.contains("finite"));
    }

    #[test]
    fn validates_string_constraints() {
        let s_schema = SchemaType::String {
            min_len: Some(2),
            max_len: Some(5),
            one_of: Some(vec!["dev".into(), "prod".into()]),
        };
        assert!(
            s_schema
                .validate(&ConfigValue::String("dev".into()))
                .is_ok()
        );
        assert!(
            s_schema
                .validate(&ConfigValue::String("prod".into()))
                .is_ok()
        );

        let err = s_schema
            .validate(&ConfigValue::String("a".into()))
            .unwrap_err();
        assert!(err.message.contains("shorter than 2"));

        let err = s_schema
            .validate(&ConfigValue::String("staging".into()))
            .unwrap_err();
        assert!(err.message.contains("longer than 5"));

        let err = s_schema
            .validate(&ConfigValue::String("test".into()))
            .unwrap_err();
        assert!(err.message.contains("must be one of"));
    }

    #[test]
    fn validates_array_and_element_paths() {
        let arr_schema = SchemaType::Array {
            items: Box::new(SchemaType::String {
                min_len: Some(1),
                max_len: None,
                one_of: None,
            }),
            max_items: Some(2),
        };
        assert!(
            arr_schema
                .validate(&ConfigValue::Array(vec![
                    ConfigValue::String("a".into()),
                    ConfigValue::String("b".into()),
                ]))
                .is_ok()
        );

        let err = arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::Int(123),
            ]))
            .unwrap_err();
        assert_eq!(err.path, "$[1]");
        assert_eq!(err.message, "expected string, got number");

        let err = arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::String("b".into()),
                ConfigValue::String("c".into()),
            ]))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("more than 2 items"));
    }

    #[test]
    fn validates_nested_object_strict_and_lenient_paths() {
        let retry_schema = SchemaType::object()
            .documented(
                "backoffFactor",
                SchemaType::Number {
                    min: Some(1.0),
                    max: None,
                    integer: false,
                },
                false,
                "Exponential backoff multiplier",
            )
            .build();
        let root_schema = SchemaType::object()
            .field("timeout", u64::schema(), true)
            .field(
                "retry",
                SchemaType::Optional {
                    inner: Box::new(retry_schema),
                },
                false,
            )
            .build();

        let valid = ConfigValue::object(vec![
            ("timeout".into(), ConfigValue::Int(3000)),
            (
                "retry".into(),
                ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(2.0))]),
            ),
        ]);
        assert!(root_schema.validate(&valid).is_ok());

        // Null optional passes
        let null_retry = ConfigValue::object(vec![
            ("timeout".into(), ConfigValue::Int(100)),
            ("retry".into(), ConfigValue::Null),
        ]);
        assert!(root_schema.validate(&null_retry).is_ok());

        // Deep path diagnostic
        let bad_backoff = ConfigValue::object(vec![
            ("timeout".into(), ConfigValue::Int(3000)),
            (
                "retry".into(),
                ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(0.5))]),
            ),
        ]);
        let err = root_schema.validate(&bad_backoff).unwrap_err();
        assert_eq!(err.path, "$.retry.backoffFactor");
        assert_eq!(
            err.to_string(),
            "$.retry.backoffFactor: 0.5 is below the minimum 1"
        );

        // Missing required field
        let missing_req = ConfigValue::object(vec![]);
        let err = root_schema.validate(&missing_req).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("missing required field \"timeout\""));

        // Unknown field rejected in strict mode
        let unknown_field = ConfigValue::object(vec![
            ("timeout".into(), ConfigValue::Int(100)),
            ("extra".into(), ConfigValue::Bool(true)),
        ]);
        let err = root_schema.validate(&unknown_field).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("unknown field \"extra\""));

        // Unknown field accepted in lenient mode
        let lenient = SchemaType::object()
            .field("timeout", u64::schema(), false)
            .lenient()
            .build();
        assert!(lenient.validate(&unknown_field).is_ok());
    }

    #[test]
    fn validates_union_and_optional() {
        let union = SchemaType::Union {
            variants: vec![
                SchemaType::Boolean,
                SchemaType::String {
                    min_len: None,
                    max_len: None,
                    one_of: None,
                },
            ],
        };
        assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
        assert!(union.validate(&ConfigValue::String("auto".into())).is_ok());
        let err = union.validate(&ConfigValue::Int(42)).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.starts_with("no union variant matched a number"));
        assert!(err.message.contains("expected boolean, got number"));
        assert!(err.message.contains("expected string, got number"));

        let opt = Option::<bool>::schema();
        assert!(opt.validate(&ConfigValue::Null).is_ok());
        assert!(opt.validate(&ConfigValue::Bool(false)).is_ok());
        assert!(opt.validate(&ConfigValue::Int(1)).is_err());
    }

    #[test]
    fn schema_type_round_trips_through_postcard() {
        let schema = SchemaType::object()
            .documented(
                "mode",
                SchemaType::String {
                    min_len: Some(1),
                    max_len: Some(16),
                    one_of: Some(vec!["dev".into(), "prod".into()]),
                },
                true,
                "Runtime mode",
            )
            .field(
                "retry",
                SchemaType::Optional {
                    inner: Box::new(
                        SchemaType::object()
                            .field("maxRetries", u32::schema(), false)
                            .field(
                                "backoffFactor",
                                SchemaType::Number {
                                    min: Some(1.0),
                                    max: None,
                                    integer: false,
                                },
                                false,
                            )
                            .field(
                                "tags",
                                SchemaType::Array {
                                    items: Box::new(String::schema()),
                                    max_items: Some(8),
                                },
                                false,
                            )
                            .lenient()
                            .build(),
                    ),
                },
                false,
            )
            .field(
                "flag",
                SchemaType::Union {
                    variants: vec![SchemaType::Null, SchemaType::Boolean, SchemaType::Any],
                },
                false,
            )
            .field("headers", BTreeMap::<String, String>::schema(), false)
            .build();

        let bytes = encode_wire(&schema).expect("encode schema with postcard");
        let decoded: SchemaType = decode_wire(&bytes).expect("decode schema with postcard");
        assert_eq!(decoded, schema);
    }

    #[test]
    fn validate_all_collects_multiple_errors_across_objects_arrays_and_maps() {
        let schema = SchemaType::object()
            .field("host", String::schema(), true)
            .field("port", u16::schema(), true)
            .field(
                "tags",
                SchemaType::Array {
                    items: Box::new(String::schema()),
                    max_items: Some(2),
                },
                false,
            )
            .field("headers", HashMap::<String, String>::schema(), false)
            .build();

        let invalid = ConfigValue::object(vec![
            ("port".into(), ConfigValue::Int(-5)),
            (
                "tags".into(),
                ConfigValue::Array(vec![
                    ConfigValue::String("ok".into()),
                    ConfigValue::Int(1),
                    ConfigValue::Bool(false),
                ]),
            ),
            (
                "headers".into(),
                ConfigValue::object(vec![
                    ("X-Ok".into(), ConfigValue::String("yes".into())),
                    ("X-Bad".into(), ConfigValue::Int(42)),
                ]),
            ),
            ("hosst".into(), ConfigValue::String("typo".into())),
            ("unknown_key".into(), ConfigValue::Bool(true)),
        ]);

        let errs = schema.validate_all(&invalid).unwrap_err();
        assert!(errs.len() >= 6, "expected all errors, got: {errs:?}");
        assert!(
            errs.iter()
                .any(|e| e.path == "$" && e.message.contains("missing required field \"host\""))
        );
        assert!(
            errs.iter()
                .any(|e| e.path == "$.port" && e.message.contains("below the minimum"))
        );
        assert!(
            errs.iter()
                .any(|e| e.path == "$.tags" && e.message.contains("more than 2 items"))
        );
        assert!(errs.iter().any(|e| e.path == "$.tags[1]"));
        assert!(errs.iter().any(|e| e.path == "$.tags[2]"));
        assert!(
            errs.iter()
                .any(|e| e.path == "$.headers.X-Bad" && e.message == "expected string, got number")
        );
        assert!(errs.iter().any(|e| e.path == "$"
            && e.message.contains("unknown field \"hosst\"")
            && e.message.contains("did you mean \"host\"?")));
        assert!(
            errs.iter()
                .any(|e| e.path == "$" && e.message == "unknown field \"unknown_key\"")
        );

        // validate() remains backward-compatible and returns the first collected error.
        let first = schema.validate(&invalid).unwrap_err();
        assert_eq!(first, errs[0]);
    }

    #[test]
    fn suggests_did_you_mean_for_one_of_and_strict_fields() {
        let env_schema = SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: Some(vec!["development".into(), "production".into()]),
        };
        let err = env_schema
            .validate(&ConfigValue::String("producton".into()))
            .unwrap_err();
        assert!(err.message.contains("did you mean \"production\"?"));

        let far = env_schema
            .validate(&ConfigValue::String("zzzzzz".into()))
            .unwrap_err();
        assert!(!far.message.contains("did you mean"));
    }

    #[test]
    fn validates_btreemap_and_hashmap_values_with_map_schema() {
        let port_map = BTreeMap::<String, u16>::schema();
        assert!(matches!(port_map, SchemaType::Map { .. }));
        assert!(
            port_map
                .validate(&ConfigValue::object(vec![
                    ("http".into(), ConfigValue::Int(80)),
                    ("https".into(), ConfigValue::Int(443)),
                ]))
                .is_ok()
        );

        let errs = port_map
            .validate_all(&ConfigValue::object(vec![
                ("http".into(), ConfigValue::Int(80)),
                ("bad_str".into(), ConfigValue::String("8080".into())),
                ("too_big".into(), ConfigValue::Int(70000)),
            ]))
            .unwrap_err();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].path, "$.bad_str");
        assert_eq!(errs[0].message, "expected number, got string");
        assert_eq!(errs[1].path, "$.too_big");
        assert!(errs[1].message.contains("above the maximum"));

        let str_map = HashMap::<String, String>::schema();
        let err = str_map
            .validate(&ConfigValue::object(vec![(
                "Authorization".into(),
                ConfigValue::Bool(true),
            )]))
            .unwrap_err();
        assert_eq!(err.path, "$.Authorization");
        assert_eq!(err.message, "expected string, got boolean");

        let non_obj = str_map.validate(&ConfigValue::Array(vec![])).unwrap_err();
        assert_eq!(non_obj.path, "$");
        assert_eq!(non_obj.message, "expected map, got array");
    }

    #[test]
    fn union_reports_per_variant_failure_reasons() {
        let union = SchemaType::Union {
            variants: vec![
                SchemaType::object()
                    .field("url", String::schema(), true)
                    .build(),
                SchemaType::Number {
                    min: Some(1.0),
                    max: None,
                    integer: true,
                },
            ],
        };
        let err = union
            .validate(&ConfigValue::object(vec![(
                "url".into(),
                ConfigValue::Int(7),
            )]))
            .unwrap_err();
        assert!(err.message.contains("$.url: expected string, got number"));
        assert!(err.message.contains("expected number, got object"));
    }

    #[test]
    fn enforces_max_schema_depth_without_stack_overflow() {
        let mut schema = SchemaType::Boolean;
        let mut value = ConfigValue::Bool(true);
        for _ in 0..=MAX_SCHEMA_DEPTH {
            schema = SchemaType::Array {
                items: Box::new(schema),
                max_items: None,
            };
            value = ConfigValue::Array(vec![value]);
        }
        let err = schema.validate(&value).unwrap_err();
        assert!(
            err.message.contains("nesting depth exceeded"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn handles_huge_unknown_field_without_excessive_alloc() {
        let schema = SchemaType::object()
            .field("host", String::schema(), false)
            .build();
        let huge_key = "x".repeat(65_536);
        let value = ConfigValue::object(vec![(huge_key.clone(), ConfigValue::Int(1))]);
        let err = schema.validate(&value).unwrap_err();
        assert!(err.message.contains("unknown field"));
        assert!(!err.message.contains("did you mean"));
    }

    #[test]
    fn format_did_you_mean_sorts_deduplicates_and_handles_boundaries_and_non_ascii() {
        // Sorts by ascending edit distance then lexicographically, deduplicating and skipping self.
        assert_eq!(
            format_did_you_mean("cat", ["cat", "bar", "car", "bat", "car", "cart", "zzzzzz"]),
            " (did you mean \"bat\" or \"car\" or \"cart\" or \"bar\"?)"
        );

        // Early-exit boundary at MAX_SUGGESTION_DISTANCE = 2 (distance 2 included, distance 3 excluded).
        assert_eq!(
            format_did_you_mean("abcxy", ["abcde"]),
            " (did you mean \"abcde\"?)"
        );
        assert_eq!(format_did_you_mean("abxyz", ["abcde"]), "");

        // Non-ASCII inputs.
        assert_eq!(
            format_did_you_mean("café", ["cafe", "tea"]),
            " (did you mean \"cafe\"?)"
        );
        assert_eq!(
            format_did_you_mean("日本語", ["日本", "英語"]),
            " (did you mean \"日本\" or \"英語\"?)"
        );
    }

    #[test]
    fn path_stack_overflows_inline_buffer_and_materializes_deep_path() {
        let depth = INLINE_PATH_FRAMES + 5;
        let mut schema = SchemaType::Boolean;
        let mut valid = ConfigValue::Bool(true);
        let mut invalid = ConfigValue::Int(42);
        for level in (0..depth).rev() {
            if level % 2 == 0 {
                schema = SchemaType::object().field("n", schema, true).build();
                valid = ConfigValue::object(vec![("n".into(), valid)]);
                invalid = ConfigValue::object(vec![("n".into(), invalid)]);
            } else {
                schema = SchemaType::Array {
                    items: Box::new(schema),
                    max_items: None,
                };
                valid = ConfigValue::Array(vec![valid]);
                invalid = ConfigValue::Array(vec![invalid]);
            }
        }
        assert!(schema.validate(&valid).is_ok());
        let err = schema.validate(&invalid).unwrap_err();
        let mut expected_path = "$".to_string();
        for level in 0..depth {
            if level % 2 == 0 {
                expected_path.push_str(".n");
            } else {
                expected_path.push_str("[0]");
            }
        }
        assert_eq!(err.path, expected_path);
        assert_eq!(err.message, "expected boolean, got number");
    }
}
