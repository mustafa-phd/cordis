//! Declarative runtime configuration schemas for [`crate::value::ConfigValue`].

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

/// Declarative description of an accepted [`ConfigValue`] shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    Any,
    Null,
    Boolean,
    Number {
        #[serde(default)]
        min: Option<f64>,
        #[serde(default)]
        max: Option<f64>,
        #[serde(default)]
        integer: bool,
    },
    String {
        #[serde(default)]
        min_len: Option<usize>,
        #[serde(default)]
        max_len: Option<usize>,
        #[serde(default)]
        one_of: Option<Vec<std::string::String>>,
    },
    Array {
        items: Box<SchemaType>,
        #[serde(default)]
        max_items: Option<usize>,
    },
    Object {
        #[serde(default)]
        fields: BTreeMap<std::string::String, Field>,
        #[serde(default = "default_true")]
        strict: bool,
    },
    Union {
        variants: Vec<SchemaType>,
    },
    Optional {
        inner: Box<SchemaType>,
    },
    Map {
        values: Box<SchemaType>,
    },
}

fn default_true() -> bool {
    true
}

/// One named member of a [`SchemaType::Object`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub schema: SchemaType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub default: Option<ConfigValue>,
}

/// A validation failure carrying the JSON path that caused it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    pub path: String,
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SchemaError {}

/// Fluent builder for [`SchemaType::Object`].
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    fields: BTreeMap<String, Field>,
    strict: bool,
}

impl ObjectBuilder {
    fn add(
        mut self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: Option<&str>,
        default: Option<ConfigValue>,
    ) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: description.map(str::to_owned),
                default,
            },
        );
        self
    }

    pub fn field(self, name: &str, schema: SchemaType, required: bool) -> Self {
        self.add(name, schema, required, None, None)
    }

    pub fn field_with_default(
        self,
        name: &str,
        schema: SchemaType,
        required: bool,
        default: ConfigValue,
    ) -> Self {
        self.add(name, schema, required, None, Some(default))
    }

    pub fn documented(
        self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: &str,
    ) -> Self {
        self.add(name, schema, required, Some(description), None)
    }

    pub fn documented_with_default(
        self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: &str,
        default: ConfigValue,
    ) -> Self {
        self.add(name, schema, required, Some(description), Some(default))
    }

    pub fn lenient(mut self) -> Self {
        self.strict = false;
        self
    }

    pub fn build(self) -> SchemaType {
        SchemaType::Object {
            fields: self.fields,
            strict: self.strict,
        }
    }
}

/// Types that can describe their own [`ConfigValue`] shape.
pub trait Schema {
    fn schema() -> SchemaType;
}

macro_rules! impl_schema {
    ($($t:ty => $expr:expr);* $(;)?) => {$(
        impl Schema for $t {
            fn schema() -> SchemaType { $expr }
        }
    )*};
}

impl_schema! {
    () => SchemaType::Union {
        variants: vec![
            SchemaType::Null,
            SchemaType::Object { fields: BTreeMap::new(), strict: true },
        ],
    };
    bool => SchemaType::Boolean;
    String => SchemaType::String { min_len: None, max_len: None, one_of: None };
    ConfigValue => SchemaType::Any;
    f32 => SchemaType::Number { min: None, max: None, integer: false };
    f64 => SchemaType::Number { min: None, max: None, integer: false };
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

macro_rules! impl_map_schema {
    ($($m:ident),*) => {$(
        impl<T: Schema> Schema for $m<String, T> {
            fn schema() -> SchemaType {
                SchemaType::Map { values: Box::new(T::schema()) }
            }
        }
    )*};
}
impl_map_schema!(BTreeMap, HashMap);

macro_rules! impl_int_schema {
    ($($t:ty),*) => {$(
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
impl_int_schema!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

const MAX_SUGGESTION_DISTANCE: usize = 2;
#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
#[doc(hidden)]
pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
#[doc(hidden)]
pub const INLINE_PATH_FRAMES: usize = 16;

fn str_val(s: &str) -> ConfigValue {
    ConfigValue::String(s.to_owned())
}

fn int_val(n: usize) -> ConfigValue {
    ConfigValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

impl SchemaType {
    pub fn object() -> ObjectBuilder {
        ObjectBuilder {
            fields: BTreeMap::new(),
            strict: true,
        }
    }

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

    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
        self.validate_at(value, "$")
    }

    pub fn validate_at(&self, value: &ConfigValue, path: &str) -> Result<(), SchemaError> {
        let mut errors = Vec::new();
        self.check_all(value, &mut PathStack::new(path), &mut errors, 0, true);
        errors.into_iter().next().map_or(Ok(()), Err)
    }

    pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
        self.validate_all_at(value, "$")
    }

    pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
        let mut errors = Vec::new();
        self.check_all(value, &mut PathStack::new(path), &mut errors, 0, false);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub fn apply_defaults(&self, value: &ConfigValue) -> ConfigValue {
        let mut out = value.clone();
        self.apply_defaults_in_place(&mut out);
        out
    }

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
                for element in elements {
                    items.apply_defaults_inner(element, depth + 1);
                }
            }
            (SchemaType::Map { values }, ConfigValue::Object(entries)) => {
                for entry_value in entries.values_mut() {
                    values.apply_defaults_inner(entry_value, depth + 1);
                }
            }
            (SchemaType::Optional { inner }, v) if !matches!(v, ConfigValue::Null) => {
                inner.apply_defaults_inner(v, depth + 1);
            }
            _ => {}
        }
    }

    pub fn to_json_schema(&self) -> ConfigValue {
        let mut entries = vec![("$schema".to_owned(), str_val(JSON_SCHEMA_DRAFT_2020_12))];
        self.write_json_schema_entries(0, &mut entries);
        ConfigValue::object(entries)
    }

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
        let mut push = |k: &str, v: ConfigValue| entries.push((k.to_owned(), v));
        match self {
            SchemaType::Any => {}
            SchemaType::Null => push("type", str_val("null")),
            SchemaType::Boolean => push("type", str_val("boolean")),
            SchemaType::Number { min, max, integer } => {
                push("type", str_val(if *integer { "integer" } else { "number" }));
                if let Some(m) = min.filter(|v| v.is_finite()) {
                    push("minimum", ConfigValue::Float(m));
                }
                if let Some(m) = max.filter(|v| v.is_finite()) {
                    push("maximum", ConfigValue::Float(m));
                }
            }
            SchemaType::String {
                min_len,
                max_len,
                one_of,
            } => {
                push("type", str_val("string"));
                if let Some(n) = min_len {
                    push("minLength", int_val(*n));
                }
                if let Some(n) = max_len {
                    push("maxLength", int_val(*n));
                }
                if let Some(allowed) = one_of {
                    push(
                        "enum",
                        ConfigValue::Array(
                            allowed.iter().cloned().map(ConfigValue::String).collect(),
                        ),
                    );
                }
            }
            SchemaType::Array { items, max_items } => {
                push("type", str_val("array"));
                push("items", items.to_json_schema_node(depth + 1));
                if let Some(n) = max_items {
                    push("maxItems", int_val(*n));
                }
            }
            SchemaType::Object { fields, strict } => {
                push("type", str_val("object"));
                let mut properties = Vec::with_capacity(fields.len());
                let mut required = Vec::new();
                for (name, field) in fields {
                    let mut fe = Vec::new();
                    field.schema.write_json_schema_entries(depth + 1, &mut fe);
                    if let Some(desc) = &field.description {
                        fe.push(("description".to_owned(), ConfigValue::String(desc.clone())));
                    }
                    if let Some(def) = &field.default {
                        fe.push(("default".to_owned(), def.clone()));
                    }
                    properties.push((name.clone(), ConfigValue::object(fe)));
                    if field.required {
                        required.push(ConfigValue::String(name.clone()));
                    }
                }
                push("properties", ConfigValue::object(properties));
                if !required.is_empty() {
                    push("required", ConfigValue::Array(required));
                }
                push("additionalProperties", ConfigValue::Bool(!*strict));
            }
            SchemaType::Map { values } => {
                push("type", str_val("object"));
                push(
                    "additionalProperties",
                    values.to_json_schema_node(depth + 1),
                );
            }
            SchemaType::Optional { inner } => {
                let null_schema = ConfigValue::object(vec![("type".to_owned(), str_val("null"))]);
                push(
                    "anyOf",
                    ConfigValue::Array(vec![inner.to_json_schema_node(depth + 1), null_schema]),
                );
            }
            SchemaType::Union { variants } => {
                let any_of = variants
                    .iter()
                    .map(|v| v.to_json_schema_node(depth + 1))
                    .collect();
                push("anyOf", ConfigValue::Array(any_of));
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
            (SchemaType::Any, _)
            | (SchemaType::Null, ConfigValue::Null)
            | (SchemaType::Boolean, ConfigValue::Bool(_))
            | (SchemaType::Optional { .. }, ConfigValue::Null) => {}
            (
                SchemaType::Number { min, max, integer },
                ConfigValue::Int(_) | ConfigValue::Float(_),
            ) => {
                let (n, label) = match value {
                    ConfigValue::Int(i) => (*i as f64, i.to_string()),
                    ConfigValue::Float(f) => {
                        if !f.is_finite() {
                            push_err(path, errors, format!("expected finite number, got {f}"));
                            return;
                        }
                        if *integer && f.fract() != 0.0 {
                            push_err(path, errors, format!("expected integer, got {f}"));
                            if stop_on_first {
                                return;
                            }
                        }
                        (*f, f.to_string())
                    }
                    _ => unreachable!(),
                };
                if let Some(min) = min
                    && n < *min
                {
                    push_err(path, errors, format!("{label} is below the minimum {min}"));
                    if stop_on_first {
                        return;
                    }
                }
                if let Some(max) = max
                    && n > *max
                {
                    push_err(path, errors, format!("{label} is above the maximum {max}"));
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
                    let hint = format_did_you_mean(s, allowed.iter().map(String::as_str));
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
                    path.push(PathFrame::Index(i));
                    items.check_all(v, path, errors, depth + 1, stop_on_first);
                    path.pop();
                    if stop_on_first && !errors.is_empty() {
                        return;
                    }
                }
            }
            (SchemaType::Object { fields, strict }, ConfigValue::Object(entries)) => {
                let mut matched = 0usize;
                for (key, field) in fields {
                    match entries.get(key.as_str()) {
                        Some(v) => {
                            matched += 1;
                            path.push(PathFrame::Field(key.as_str()));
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
                if *strict && matched != entries.len() {
                    for (unknown, _) in entries {
                        if !fields.contains_key(unknown) {
                            let hint =
                                format_did_you_mean(unknown, fields.keys().map(String::as_str));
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
                    path.push(PathFrame::Field(key.as_str()));
                    values.check_all(v, path, errors, depth + 1, stop_on_first);
                    path.pop();
                    if stop_on_first && !errors.is_empty() {
                        return;
                    }
                }
            }
            (SchemaType::Union { variants }, v) => {
                let mut reasons = Vec::new();
                let mut cur_path = None;
                let mut variant_errors = Vec::new();
                for variant in variants {
                    variant_errors.clear();
                    variant.check_all(v, path, &mut variant_errors, depth + 1, true);
                    if variant_errors.is_empty() {
                        return;
                    }
                    let first = &variant_errors[0];
                    let cur = cur_path.get_or_insert_with(|| path.materialize());
                    if first.path == *cur {
                        reasons.push(first.message.clone());
                    } else {
                        reasons.push(format!("{}: {}", first.path, first.message));
                    }
                }
                let msg = if reasons.is_empty() {
                    format!("no union variant matched a {}", v.kind())
                } else {
                    format!(
                        "no union variant matched a {} ({})",
                        v.kind(),
                        reasons.join("; ")
                    )
                };
                push_err(path, errors, msg);
            }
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
    fn pop(&mut self) {
        if self.overflow.pop().is_none() && self.inline_len > 0 {
            self.inline_len -= 1;
        }
    }

    fn materialize(&self) -> String {
        let total = self.inline_len + self.overflow.len();
        if total == 0 {
            return self.root.to_owned();
        }
        let mut out = String::with_capacity(self.root.len() + total * 8);
        out.push_str(self.root);
        for frame in self.inline[..self.inline_len].iter().chain(&self.overflow) {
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
    let mut out = String::from(" (did you mean ");
    for (idx, name) in matches.iter().enumerate() {
        if idx > 0 {
            out.push_str(" or ");
        }
        let _ = write!(out, "\"{name}\"");
    }
    out.push_str("?)");
    out
}
