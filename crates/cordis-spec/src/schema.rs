//! Declarative runtime configuration schemas for [`crate::value::ConfigValue`].
//!
//! Validates [`crate::value::ConfigValue`] trees directly with JSON-path diagnostics (e.g.
//! `$.retry.backoffFactor`) and derives [`serde::Serialize`]/[`serde::Deserialize`] for
//! compact binary `postcard` transport across native and WASM boundaries.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::value::{ConfigObject, ConfigValue};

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
    /// Default value materialized when the field is absent.
    #[serde(default)]
    pub default: Option<ConfigValue>,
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
                default: None,
            },
        );
        self
    }

    /// Adds a named field with a default value to the object schema.
    pub fn field_with_default(
        mut self,
        name: &str,
        schema: SchemaType,
        required: bool,
        default: ConfigValue,
    ) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: None,
                default: Some(default),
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
                default: None,
            },
        );
        self
    }

    /// Adds a documented named field with a default value to the object schema.
    pub fn documented_with_default(
        mut self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: &str,
        default: ConfigValue,
    ) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: Some(description.to_owned()),
                default: Some(default),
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
#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
#[doc(hidden)]
pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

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

    /// Returns a cloned [`ConfigValue`] with missing object field defaults materialized.
    pub fn apply_defaults(&self, value: &ConfigValue) -> ConfigValue {
        let mut out = value.clone();
        self.apply_defaults_in_place(&mut out);
        out
    }

    /// Materializes missing object field defaults into `value` in a single O(N) pass
    /// bounded by `MAX_SCHEMA_DEPTH`, without overwriting present keys (including
    /// explicit [`ConfigValue::Null`] values).
    pub fn apply_defaults_in_place(&self, value: &mut ConfigValue) {
        self.apply_defaults_inner(value, 0);
    }

    fn apply_defaults_inner(&self, value: &mut ConfigValue, depth: usize) {
        if depth >= MAX_SCHEMA_DEPTH {
            return;
        }
        match (self, value) {
            (SchemaType::Object { fields, .. }, ConfigValue::Object(entries)) => {
                for (key, field) in fields {
                    if let Some(existing) = entries.get_mut(key.as_str()) {
                        field.schema.apply_defaults_inner(existing, depth + 1);
                    } else if let Some(default_value) = &field.default {
                        let mut materialized = default_value.clone();
                        field
                            .schema
                            .apply_defaults_inner(&mut materialized, depth + 1);
                        entries.insert(key.clone(), materialized);
                    }
                }
            }
            (SchemaType::Array { items, .. }, ConfigValue::Array(elements)) => {
                for element in elements.iter_mut() {
                    items.apply_defaults_inner(element, depth + 1);
                }
            }
            (SchemaType::Map { values }, ConfigValue::Object(entries)) => {
                if !entries.is_empty() {
                    let mut raw = std::mem::take(entries).into_entries();
                    for (_, entry_value) in &mut raw {
                        values.apply_defaults_inner(entry_value, depth + 1);
                    }
                    *entries = ConfigObject::from_entries(raw);
                }
            }
            (SchemaType::Optional { .. }, ConfigValue::Null) => {}
            (SchemaType::Optional { inner }, v) => {
                inner.apply_defaults_inner(v, depth + 1);
            }
            _ => {}
        }
    }

    /// Exports this schema as a JSON Schema Draft 2020-12 [`ConfigValue`] document.
    pub fn to_json_schema(&self) -> ConfigValue {
        let mut entries = vec![(
            "$schema".to_owned(),
            ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.to_owned()),
        )];
        self.write_json_schema_entries(0, &mut entries);
        ConfigValue::object(entries)
    }

    /// Exports this schema as a pretty-printed JSON Schema Draft 2020-12 string.
    pub fn to_json_schema_string(&self) -> String {
        crate::json::dump_json(&self.to_json_schema())
    }

    fn to_json_schema_node(&self, depth: usize) -> ConfigValue {
        let mut entries = Vec::new();
        self.write_json_schema_entries(depth, &mut entries);
        ConfigValue::object(entries)
    }

    fn write_json_schema_entries(&self, depth: usize, entries: &mut Vec<(String, ConfigValue)>) {
        if depth >= MAX_SCHEMA_DEPTH {
            return;
        }
        match self {
            SchemaType::Any => {}
            SchemaType::Null => {
                entries.push(("type".to_owned(), ConfigValue::String("null".to_owned())));
            }
            SchemaType::Boolean => {
                entries.push(("type".to_owned(), ConfigValue::String("boolean".to_owned())));
            }
            SchemaType::Number { min, max, integer } => {
                let kind = if *integer { "integer" } else { "number" };
                entries.push(("type".to_owned(), ConfigValue::String(kind.to_owned())));
                if let Some(min) = min
                    && min.is_finite()
                {
                    entries.push(("minimum".to_owned(), ConfigValue::Float(*min)));
                }
                if let Some(max) = max
                    && max.is_finite()
                {
                    entries.push(("maximum".to_owned(), ConfigValue::Float(*max)));
                }
            }
            SchemaType::String {
                min_len,
                max_len,
                one_of,
            } => {
                entries.push(("type".to_owned(), ConfigValue::String("string".to_owned())));
                if let Some(min_len) = min_len {
                    entries.push((
                        "minLength".to_owned(),
                        ConfigValue::Int(i64::try_from(*min_len).unwrap_or(i64::MAX)),
                    ));
                }
                if let Some(max_len) = max_len {
                    entries.push((
                        "maxLength".to_owned(),
                        ConfigValue::Int(i64::try_from(*max_len).unwrap_or(i64::MAX)),
                    ));
                }
                if let Some(allowed) = one_of {
                    entries.push((
                        "enum".to_owned(),
                        ConfigValue::Array(
                            allowed.iter().cloned().map(ConfigValue::String).collect(),
                        ),
                    ));
                }
            }
            SchemaType::Array { items, max_items } => {
                entries.push(("type".to_owned(), ConfigValue::String("array".to_owned())));
                entries.push(("items".to_owned(), items.to_json_schema_node(depth + 1)));
                if let Some(max_items) = max_items {
                    entries.push((
                        "maxItems".to_owned(),
                        ConfigValue::Int(i64::try_from(*max_items).unwrap_or(i64::MAX)),
                    ));
                }
            }
            SchemaType::Object { fields, strict } => {
                entries.push(("type".to_owned(), ConfigValue::String("object".to_owned())));
                let mut properties = Vec::with_capacity(fields.len());
                let mut required = Vec::new();
                for (name, field) in fields {
                    let mut field_entries = Vec::new();
                    field
                        .schema
                        .write_json_schema_entries(depth + 1, &mut field_entries);
                    if let Some(description) = &field.description {
                        field_entries.push((
                            "description".to_owned(),
                            ConfigValue::String(description.clone()),
                        ));
                    }
                    if let Some(default) = &field.default {
                        field_entries.push(("default".to_owned(), default.clone()));
                    }
                    properties.push((name.clone(), ConfigValue::object(field_entries)));
                    if field.required {
                        required.push(ConfigValue::String(name.clone()));
                    }
                }
                entries.push(("properties".to_owned(), ConfigValue::object(properties)));
                if !required.is_empty() {
                    entries.push(("required".to_owned(), ConfigValue::Array(required)));
                }
                entries.push((
                    "additionalProperties".to_owned(),
                    ConfigValue::Bool(!*strict),
                ));
            }
            SchemaType::Map { values } => {
                entries.push(("type".to_owned(), ConfigValue::String("object".to_owned())));
                entries.push((
                    "additionalProperties".to_owned(),
                    values.to_json_schema_node(depth + 1),
                ));
            }
            SchemaType::Optional { inner } => {
                let null_schema = ConfigValue::object(vec![(
                    "type".to_owned(),
                    ConfigValue::String("null".to_owned()),
                )]);
                entries.push((
                    "anyOf".to_owned(),
                    ConfigValue::Array(vec![inner.to_json_schema_node(depth + 1), null_schema]),
                ));
            }
            SchemaType::Union { variants } => {
                let any_of = variants
                    .iter()
                    .map(|variant| variant.to_json_schema_node(depth + 1))
                    .collect();
                entries.push(("anyOf".to_owned(), ConfigValue::Array(any_of)));
            }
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

#[doc(hidden)]
pub const INLINE_PATH_FRAMES: usize = 16;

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

#[doc(hidden)]
pub fn format_did_you_mean<'a, I>(target: &str, candidates: I) -> String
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
