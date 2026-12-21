//! Zero-dependency, zero-regex route request/response schema definitions and
//! pre-handler validation with scalar coercion for `cordis-server`.
//!
//! All schema descriptor types (`SchemaType`, `ResponseSchema`, `RouteSchema`)
//! are `wasm32-unknown-unknown` compatible and serialize cleanly with both binary
//! `postcard` and JSON.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use cordis_core::{ValidationError, ValidationIssue};

use crate::body::{Headers, Request};
use crate::route::RouteParams;

/// Portable JSON-Schema / OpenAPI 3.1 compatible schema type descriptor.
///
/// Serializable with both binary `postcard` and JSON (no `skip_serializing_if`
/// attributes so positional `postcard` encoding/decoding round-trips reliably).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    /// UTF-8 string value with optional length, format, and enum constraints.
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        format: Option<String>,
        enum_values: Option<Vec<String>>,
    },
    /// 64-bit signed integer with optional inclusive bounds.
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    /// Finite IEEE-754 floating-point number with optional inclusive bounds.
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    /// Boolean value (`true` or `false`).
    Boolean,
    /// Homogeneous array with optional length bounds.
    Array {
        items: Box<SchemaType>,
        min_items: Option<usize>,
        max_items: Option<usize>,
    },
    /// Key-value object with named property schemas, required keys, and
    /// `additional_properties` control.
    Object {
        properties: BTreeMap<String, SchemaType>,
        required: Vec<String>,
        additional_properties: bool,
    },
    /// Nullable wrapper accepting either `null` or the inner schema.
    Nullable(Box<SchemaType>),
    /// Unconstrained JSON value.
    Any,
}

impl SchemaType {
    /// Creates an unconstrained string schema.
    pub fn string() -> Self {
        Self::String {
            min_length: None,
            max_length: None,
            format: None,
            enum_values: None,
        }
    }

    /// Creates an unconstrained integer schema.
    pub fn integer() -> Self {
        Self::Integer {
            minimum: None,
            maximum: None,
        }
    }

    /// Creates an unconstrained floating-point number schema.
    pub fn number() -> Self {
        Self::Number {
            minimum: None,
            maximum: None,
        }
    }

    /// Creates a boolean schema.
    pub fn boolean() -> Self {
        Self::Boolean
    }

    /// Creates an array schema with the given element schema.
    pub fn array(items: SchemaType) -> Self {
        Self::Array {
            items: Box::new(items),
            min_items: None,
            max_items: None,
        }
    }

    /// Creates an empty object schema with `additional_properties = true`.
    pub fn object() -> Self {
        Self::Object {
            properties: BTreeMap::new(),
            required: Vec::new(),
            additional_properties: true,
        }
    }

    /// Wraps `inner` as a nullable schema.
    pub fn nullable(inner: SchemaType) -> Self {
        Self::Nullable(Box::new(inner))
    }

    /// Creates an unconstrained `any` schema.
    pub fn any() -> Self {
        Self::Any
    }

    /// Sets `min_length` when `self` is [`SchemaType::String`].
    pub fn with_min_length(mut self, min: usize) -> Self {
        if let Self::String {
            ref mut min_length, ..
        } = self
        {
            *min_length = Some(min);
        }
        self
    }

    /// Sets `max_length` when `self` is [`SchemaType::String`].
    pub fn with_max_length(mut self, max: usize) -> Self {
        if let Self::String {
            ref mut max_length, ..
        } = self
        {
            *max_length = Some(max);
        }
        self
    }

    /// Sets `format` (e.g. `"uuid"`, `"email"`, `"uri"`, `"date"`, `"date-time"`)
    /// when `self` is [`SchemaType::String`].
    pub fn with_format(mut self, fmt: impl Into<String>) -> Self {
        if let Self::String { ref mut format, .. } = self {
            *format = Some(fmt.into());
        }
        self
    }

    /// Sets allowed string enum values when `self` is [`SchemaType::String`].
    pub fn with_enum<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if let Self::String {
            ref mut enum_values,
            ..
        } = self
        {
            *enum_values = Some(values.into_iter().map(Into::into).collect());
        }
        self
    }

    /// Sets inclusive `minimum` when `self` is [`SchemaType::Integer`].
    pub fn with_min_int(mut self, min: i64) -> Self {
        if let Self::Integer {
            ref mut minimum, ..
        } = self
        {
            *minimum = Some(min);
        }
        self
    }

    /// Sets inclusive `maximum` when `self` is [`SchemaType::Integer`].
    pub fn with_max_int(mut self, max: i64) -> Self {
        if let Self::Integer {
            ref mut maximum, ..
        } = self
        {
            *maximum = Some(max);
        }
        self
    }

    /// Sets inclusive `minimum` when `self` is [`SchemaType::Number`].
    pub fn with_min_number(mut self, min: f64) -> Self {
        if let Self::Number {
            ref mut minimum, ..
        } = self
        {
            *minimum = Some(min);
        }
        self
    }

    /// Sets inclusive `maximum` when `self` is [`SchemaType::Number`].
    pub fn with_max_number(mut self, max: f64) -> Self {
        if let Self::Number {
            ref mut maximum, ..
        } = self
        {
            *maximum = Some(max);
        }
        self
    }

    /// Sets `min_items` when `self` is [`SchemaType::Array`].
    pub fn with_min_items(mut self, min: usize) -> Self {
        if let Self::Array {
            ref mut min_items, ..
        } = self
        {
            *min_items = Some(min);
        }
        self
    }

    /// Sets `max_items` when `self` is [`SchemaType::Array`].
    pub fn with_max_items(mut self, max: usize) -> Self {
        if let Self::Array {
            ref mut max_items, ..
        } = self
        {
            *max_items = Some(max);
        }
        self
    }

    /// Inserts an optional property when `self` is [`SchemaType::Object`].
    pub fn property(mut self, name: impl Into<String>, schema: SchemaType) -> Self {
        if let Self::Object {
            ref mut properties, ..
        } = self
        {
            properties.insert(name.into(), schema);
        }
        self
    }

    /// Inserts a required property when `self` is [`SchemaType::Object`].
    pub fn required_property(mut self, name: impl Into<String>, schema: SchemaType) -> Self {
        if let Self::Object {
            ref mut properties,
            ref mut required,
            ..
        } = self
        {
            let key = name.into();
            if !required.iter().any(|r| r == &key) {
                required.push(key.clone());
            }
            properties.insert(key, schema);
        }
        self
    }

    /// Sets `additional_properties` when `self` is [`SchemaType::Object`].
    pub fn with_additional_properties(mut self, allow: bool) -> Self {
        if let Self::Object {
            ref mut additional_properties,
            ..
        } = self
        {
            *additional_properties = allow;
        }
        self
    }
}

/// Response schema descriptor for a specific HTTP status code in OpenAPI 3.1 output.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseSchema {
    pub description: String,
    pub content_type: Option<String>,
    pub schema: Option<SchemaType>,
}

impl ResponseSchema {
    /// Creates a response schema with a human-readable description.
    pub fn new(description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
            content_type: None,
            schema: None,
        }
    }

    /// Creates a JSON (`application/json`) response schema.
    pub fn json(description: impl Into<String>, schema: SchemaType) -> Self {
        Self {
            description: description.into(),
            content_type: Some("application/json".to_owned()),
            schema: Some(schema),
        }
    }

    /// Sets the response media type (defaults to `"application/json"` when `schema` is `Some`).
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Sets the response payload [`SchemaType`].
    pub fn with_schema(mut self, schema: SchemaType) -> Self {
        self.schema = Some(schema);
        self
    }
}

/// Declarative per-route request/response schema and OpenAPI 3.1 metadata.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteSchema {
    pub params: Option<SchemaType>,
    pub query: Option<SchemaType>,
    pub headers: Option<SchemaType>,
    pub body: Option<SchemaType>,
    pub responses: BTreeMap<u16, ResponseSchema>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub operation_id: Option<String>,
    pub tags: Vec<String>,
    pub hidden: bool,
}

impl RouteSchema {
    /// Creates an empty [`RouteSchema`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the path parameter schema.
    pub fn with_params(mut self, schema: SchemaType) -> Self {
        self.params = Some(schema);
        self
    }

    /// Sets the query string parameter schema.
    pub fn with_query(mut self, schema: SchemaType) -> Self {
        self.query = Some(schema);
        self
    }

    /// Sets the request header schema.
    pub fn with_headers(mut self, schema: SchemaType) -> Self {
        self.headers = Some(schema);
        self
    }

    /// Sets the JSON request body schema.
    pub fn with_body(mut self, schema: SchemaType) -> Self {
        self.body = Some(schema);
        self
    }

    /// Adds a documented response schema for HTTP `status`.
    pub fn with_response(mut self, status: u16, response: ResponseSchema) -> Self {
        self.responses.insert(status, response);
        self
    }

    /// Sets the OpenAPI operation summary.
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Sets the OpenAPI operation description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the OpenAPI `operationId`.
    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    /// Appends a single OpenAPI tag.
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    /// Replaces the OpenAPI tag list.
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// Marks whether this route is hidden from generated OpenAPI documents.
    pub fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    /// Compiles this [`RouteSchema`] into a [`CompiledRouteSchema`] for fast request validation.
    pub fn compile(&self) -> CompiledRouteSchema {
        CompiledRouteSchema::compile(self)
    }

    /// Serializes this schema to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RouteSchema`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Precompiled route schema attached to `HttpRoute` for fast O(1) presence checks
/// and zero-regex validation/coercion.
#[derive(Debug, Clone)]
pub struct CompiledRouteSchema {
    params: Option<SchemaType>,
    query: Option<SchemaType>,
    headers: Option<CompiledHeaderSchema>,
    body: Option<SchemaType>,
}

#[derive(Debug, Clone)]
struct CompiledHeaderSchema {
    /// `(original_name, lowercase_name, schema)`
    properties: Vec<(String, String, SchemaType)>,
    /// `(original_name, lowercase_name)`
    required: Vec<(String, String)>,
}

impl CompiledRouteSchema {
    /// Precompiles a [`RouteSchema`].
    pub fn compile(schema: &RouteSchema) -> Self {
        let headers = schema.headers.as_ref().and_then(|hdr_schema| {
            if let SchemaType::Object {
                properties,
                required,
                ..
            } = hdr_schema
            {
                let compiled_props = properties
                    .iter()
                    .map(|(k, v)| (k.clone(), k.to_ascii_lowercase(), v.clone()))
                    .collect();
                let compiled_req = required
                    .iter()
                    .map(|k| (k.clone(), k.to_ascii_lowercase()))
                    .collect();
                Some(CompiledHeaderSchema {
                    properties: compiled_props,
                    required: compiled_req,
                })
            } else {
                None
            }
        });
        Self {
            params: schema.params.clone(),
            query: schema.query.clone(),
            headers,
            body: schema.body.clone(),
        }
    }

    /// Returns `true` if no request-side validation schemas (`params`, `query`, `headers`, `body`)
    /// are configured.
    pub fn is_empty(&self) -> bool {
        self.params.is_none()
            && self.query.is_none()
            && self.headers.is_none()
            && self.body.is_none()
    }

    /// Returns `true` if a JSON `body` schema is configured.
    pub fn has_body_schema(&self) -> bool {
        self.body.is_some()
    }

    /// Validates `params`, `query`, and `headers` (with scalar coercion), appending any
    /// [`ValidationIssue`]s to `issues`.
    pub fn validate_non_body_into(&self, req: &Request, issues: &mut Vec<ValidationIssue>) {
        if let Some(ref params_schema) = self.params {
            validate_params_schema(params_schema, req.params(), issues);
        }
        if let Some(ref query_schema) = self.query {
            validate_query_schema(query_schema, req.query(), issues);
        }
        if let Some(ref hdr_schema) = self.headers {
            req.with_headers(|h| validate_headers_schema(hdr_schema, h, issues));
        }
    }

    /// Validates `params`, `query`, and `headers`, returning a [`ValidationError`] if any failed.
    pub fn validate_non_body(&self, req: &Request) -> Result<(), ValidationError> {
        let mut issues = Vec::new();
        self.validate_non_body_into(req, &mut issues);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::with_prefix(
                issues,
                "request validation failed",
            ))
        }
    }

    /// Validates a parsed JSON body value against the configured `body` schema, appending
    /// any [`ValidationIssue`]s to `issues`.
    pub fn validate_body_value_into(
        &self,
        value: &serde_json::Value,
        issues: &mut Vec<ValidationIssue>,
    ) {
        if let Some(ref body_schema) = self.body {
            let mut path = vec!["body".to_owned()];
            validate_json_value(body_schema, value, &mut path, issues);
        }
    }

    /// Validates a parsed JSON body value, returning a [`ValidationError`] on mismatch.
    pub fn validate_body_value(&self, value: &serde_json::Value) -> Result<(), ValidationError> {
        let mut issues = Vec::new();
        self.validate_body_value_into(value, &mut issues);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::with_prefix(
                issues,
                "request validation failed",
            ))
        }
    }
}

fn validate_params_schema(
    schema: &SchemaType,
    params: &RouteParams,
    issues: &mut Vec<ValidationIssue>,
) {
    let SchemaType::Object {
        properties,
        required,
        additional_properties,
    } = schema
    else {
        return;
    };

    for req_key in required {
        if !params.named.contains_key(req_key) {
            issues.push(ValidationIssue::with_path(
                format!("missing required path parameter '{req_key}'"),
                vec!["params".to_owned(), req_key.clone()],
            ));
        }
    }

    for (key, prop_schema) in properties {
        if let Some(raw_val) = params.get(key) {
            let mut path = vec!["params".to_owned(), key.clone()];
            validate_coerced_scalar(prop_schema, raw_val, &mut path, issues);
        }
    }

    if !additional_properties {
        for key in params.named.keys() {
            if !properties.contains_key(key) {
                issues.push(ValidationIssue::with_path(
                    format!("unexpected path parameter '{key}'"),
                    vec!["params".to_owned(), key.clone()],
                ));
            }
        }
    }
}

fn validate_query_schema(
    schema: &SchemaType,
    query: &[(String, String)],
    issues: &mut Vec<ValidationIssue>,
) {
    let SchemaType::Object {
        properties,
        required,
        additional_properties,
    } = schema
    else {
        return;
    };

    for req_key in required {
        if !query.iter().any(|(k, _)| k == req_key) {
            issues.push(ValidationIssue::with_path(
                format!("missing required query parameter '{req_key}'"),
                vec!["query".to_owned(), req_key.clone()],
            ));
        }
    }

    for (key, prop_schema) in properties {
        let matching: Vec<&str> = query
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect();
        if matching.is_empty() {
            continue;
        }
        let mut path = vec!["query".to_owned(), key.clone()];
        match prop_schema {
            SchemaType::Array {
                items,
                min_items,
                max_items,
            } => {
                if let Some(min) = min_items {
                    if matching.len() < *min {
                        issues.push(ValidationIssue::with_path(
                            format!("expected at least {min} item(s), got {}", matching.len()),
                            path.clone(),
                        ));
                    }
                }
                if let Some(max) = max_items {
                    if matching.len() > *max {
                        issues.push(ValidationIssue::with_path(
                            format!("expected at most {max} item(s), got {}", matching.len()),
                            path.clone(),
                        ));
                    }
                }
                for (idx, val) in matching.iter().enumerate() {
                    path.push(idx.to_string());
                    validate_coerced_scalar(items, val, &mut path, issues);
                    path.pop();
                }
            }
            other => {
                validate_coerced_scalar(other, matching[0], &mut path, issues);
            }
        }
    }

    if !additional_properties {
        for (key, _) in query {
            if !properties.contains_key(key) {
                issues.push(ValidationIssue::with_path(
                    format!("unexpected query parameter '{key}'"),
                    vec!["query".to_owned(), key.clone()],
                ));
            }
        }
    }
}

fn validate_headers_schema(
    schema: &CompiledHeaderSchema,
    headers: &Headers,
    issues: &mut Vec<ValidationIssue>,
) {
    for (orig_name, lower_name) in &schema.required {
        if !headers.has(lower_name) {
            issues.push(ValidationIssue::with_path(
                format!("missing required header '{orig_name}'"),
                vec!["headers".to_owned(), orig_name.clone()],
            ));
        }
    }

    for (orig_name, lower_name, prop_schema) in &schema.properties {
        if let Some(raw_val) = headers.get_cow(lower_name) {
            let mut path = vec!["headers".to_owned(), orig_name.clone()];
            validate_coerced_scalar(prop_schema, raw_val.as_ref(), &mut path, issues);
        }
    }
}

/// Validates and coerces a raw string value from `params`, `query`, or `headers`
/// without using regex.
fn validate_coerced_scalar(
    schema: &SchemaType,
    raw: &str,
    path: &mut Vec<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    match schema {
        SchemaType::Any => {}
        SchemaType::Nullable(inner) => {
            if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
                return;
            }
            validate_coerced_scalar(inner, raw, path, issues);
        }
        SchemaType::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => {
            validate_string_constraints(
                raw,
                *min_length,
                *max_length,
                format.as_deref(),
                enum_values.as_deref(),
                path,
                issues,
            );
        }
        SchemaType::Integer { minimum, maximum } => match raw.trim().parse::<i64>() {
            Ok(val) => validate_int_constraints(val, *minimum, *maximum, path, issues),
            Err(_) => issues.push(ValidationIssue::with_path(
                format!("expected integer, got '{raw}'"),
                path.clone(),
            )),
        },
        SchemaType::Number { minimum, maximum } => match raw.trim().parse::<f64>() {
            Ok(val) if val.is_finite() => {
                validate_num_constraints(val, *minimum, *maximum, path, issues);
            }
            _ => issues.push(ValidationIssue::with_path(
                format!("expected finite number, got '{raw}'"),
                path.clone(),
            )),
        },
        SchemaType::Boolean => {
            let trimmed = raw.trim();
            if !(trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "1"
                || trimmed == "0")
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected boolean, got '{raw}'"),
                    path.clone(),
                ));
            }
        }
        SchemaType::Array {
            items,
            min_items,
            max_items,
        } => {
            let parts: Vec<&str> = if raw.is_empty() {
                Vec::new()
            } else {
                raw.split(',').map(str::trim).collect()
            };
            if let Some(min) = min_items {
                if parts.len() < *min {
                    issues.push(ValidationIssue::with_path(
                        format!("expected at least {min} item(s), got {}", parts.len()),
                        path.clone(),
                    ));
                }
            }
            if let Some(max) = max_items {
                if parts.len() > *max {
                    issues.push(ValidationIssue::with_path(
                        format!("expected at most {max} item(s), got {}", parts.len()),
                        path.clone(),
                    ));
                }
            }
            for (idx, part) in parts.iter().enumerate() {
                path.push(idx.to_string());
                validate_coerced_scalar(items, part, path, issues);
                path.pop();
            }
        }
        SchemaType::Object { .. } => {
            issues.push(ValidationIssue::with_path(
                "expected scalar value, got object schema",
                path.clone(),
            ));
        }
    }
}

fn validate_json_value(
    schema: &SchemaType,
    value: &serde_json::Value,
    path: &mut Vec<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    match schema {
        SchemaType::Any => {}
        SchemaType::Nullable(inner) => {
            if value.is_null() {
                return;
            }
            validate_json_value(inner, value, path, issues);
        }
        SchemaType::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => {
            if let Some(s) = value.as_str() {
                validate_string_constraints(
                    s,
                    *min_length,
                    *max_length,
                    format.as_deref(),
                    enum_values.as_deref(),
                    path,
                    issues,
                );
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected string, got {}", json_type_name(value)),
                    path.clone(),
                ));
            }
        }
        SchemaType::Integer { minimum, maximum } => {
            if let Some(i) = value.as_i64() {
                validate_int_constraints(i, *minimum, *maximum, path, issues);
            } else if let Some(u) = value.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    validate_int_constraints(i, *minimum, *maximum, path, issues);
                } else {
                    issues.push(ValidationIssue::with_path(
                        "integer value out of i64 range",
                        path.clone(),
                    ));
                }
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected integer, got {}", json_type_name(value)),
                    path.clone(),
                ));
            }
        }
        SchemaType::Number { minimum, maximum } => {
            if let Some(n) = value.as_f64() {
                if n.is_finite() {
                    validate_num_constraints(n, *minimum, *maximum, path, issues);
                } else {
                    issues.push(ValidationIssue::with_path(
                        "expected finite number",
                        path.clone(),
                    ));
                }
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected number, got {}", json_type_name(value)),
                    path.clone(),
                ));
            }
        }
        SchemaType::Boolean => {
            if !value.is_boolean() {
                issues.push(ValidationIssue::with_path(
                    format!("expected boolean, got {}", json_type_name(value)),
                    path.clone(),
                ));
            }
        }
        SchemaType::Array {
            items,
            min_items,
            max_items,
        } => {
            let Some(arr) = value.as_array() else {
                issues.push(ValidationIssue::with_path(
                    format!("expected array, got {}", json_type_name(value)),
                    path.clone(),
                ));
                return;
            };
            if let Some(min) = min_items {
                if arr.len() < *min {
                    issues.push(ValidationIssue::with_path(
                        format!("expected at least {min} item(s), got {}", arr.len()),
                        path.clone(),
                    ));
                }
            }
            if let Some(max) = max_items {
                if arr.len() > *max {
                    issues.push(ValidationIssue::with_path(
                        format!("expected at most {max} item(s), got {}", arr.len()),
                        path.clone(),
                    ));
                }
            }
            for (idx, item) in arr.iter().enumerate() {
                path.push(idx.to_string());
                validate_json_value(items, item, path, issues);
                path.pop();
            }
        }
        SchemaType::Object {
            properties,
            required,
            additional_properties,
        } => {
            let Some(obj) = value.as_object() else {
                issues.push(ValidationIssue::with_path(
                    format!("expected object, got {}", json_type_name(value)),
                    path.clone(),
                ));
                return;
            };
            for req_key in required {
                if !obj.contains_key(req_key) {
                    let mut field_path = path.clone();
                    field_path.push(req_key.clone());
                    issues.push(ValidationIssue::with_path(
                        format!("missing required property '{req_key}'"),
                        field_path,
                    ));
                }
            }
            for (key, prop_schema) in properties {
                if let Some(val) = obj.get(key) {
                    path.push(key.clone());
                    validate_json_value(prop_schema, val, path, issues);
                    path.pop();
                }
            }
            if !additional_properties {
                for key in obj.keys() {
                    if !properties.contains_key(key) {
                        let mut field_path = path.clone();
                        field_path.push(key.clone());
                        issues.push(ValidationIssue::with_path(
                            format!("unexpected property '{key}'"),
                            field_path,
                        ));
                    }
                }
            }
        }
    }
}

fn validate_string_constraints(
    s: &str,
    min_length: Option<usize>,
    max_length: Option<usize>,
    format: Option<&str>,
    enum_values: Option<&[String]>,
    path: &[String],
    issues: &mut Vec<ValidationIssue>,
) {
    let char_len = s.chars().count();
    if let Some(min) = min_length {
        if char_len < min {
            issues.push(ValidationIssue::with_path(
                format!("string length must be at least {min}, got {char_len}"),
                path.to_vec(),
            ));
        }
    }
    if let Some(max) = max_length {
        if char_len > max {
            issues.push(ValidationIssue::with_path(
                format!("string length must be at most {max}, got {char_len}"),
                path.to_vec(),
            ));
        }
    }
    if let Some(allowed) = enum_values {
        if !allowed.iter().any(|v| v == s) {
            issues.push(ValidationIssue::with_path(
                format!("value '{s}' is not one of allowed values"),
                path.to_vec(),
            ));
        }
    }
    if let Some(fmt) = format {
        if !matches_string_format(fmt, s) {
            issues.push(ValidationIssue::with_path(
                format!("string does not match format '{fmt}'"),
                path.to_vec(),
            ));
        }
    }
}

fn validate_int_constraints(
    val: i64,
    minimum: Option<i64>,
    maximum: Option<i64>,
    path: &[String],
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(min) = minimum {
        if val < min {
            issues.push(ValidationIssue::with_path(
                format!("value must be >= {min}, got {val}"),
                path.to_vec(),
            ));
        }
    }
    if let Some(max) = maximum {
        if val > max {
            issues.push(ValidationIssue::with_path(
                format!("value must be <= {max}, got {val}"),
                path.to_vec(),
            ));
        }
    }
}

fn validate_num_constraints(
    val: f64,
    minimum: Option<f64>,
    maximum: Option<f64>,
    path: &[String],
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(min) = minimum {
        if val < min {
            issues.push(ValidationIssue::with_path(
                format!("value must be >= {min}, got {val}"),
                path.to_vec(),
            ));
        }
    }
    if let Some(max) = maximum {
        if val > max {
            issues.push(ValidationIssue::with_path(
                format!("value must be <= {max}, got {val}"),
                path.to_vec(),
            ));
        }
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

const fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::BodyLimit;

    #[test]
    fn route_schema_postcard_round_trip() {
        let schema = RouteSchema::new()
            .with_summary("Create user")
            .with_description("Creates a new user account")
            .with_operation_id("createUser")
            .with_tag("users")
            .with_params(
                SchemaType::object()
                    .required_property("org_id", SchemaType::string().with_format("uuid")),
            )
            .with_query(
                SchemaType::object()
                    .property("dry_run", SchemaType::boolean())
                    .property(
                        "limit",
                        SchemaType::integer().with_min_int(1).with_max_int(100),
                    ),
            )
            .with_headers(
                SchemaType::object()
                    .required_property("x-api-key", SchemaType::string().with_min_length(4)),
            )
            .with_body(
                SchemaType::object()
                    .required_property("email", SchemaType::string().with_format("email"))
                    .property("nickname", SchemaType::nullable(SchemaType::string()))
                    .property("scores", SchemaType::array(SchemaType::number()))
                    .with_additional_properties(false),
            )
            .with_response(
                201,
                ResponseSchema::json(
                    "Created",
                    SchemaType::object().required_property("id", SchemaType::string()),
                ),
            );

        let bytes = schema.to_postcard().expect("postcard encode");
        let decoded = RouteSchema::from_postcard(&bytes).expect("postcard decode");
        assert_eq!(decoded, schema);
    }

    #[test]
    fn validates_and_coerces_params_query_headers_without_regex() {
        let schema = RouteSchema::new()
            .with_params(
                SchemaType::object().required_property("id", SchemaType::integer().with_min_int(1)),
            )
            .with_query(
                SchemaType::object()
                    .required_property("active", SchemaType::boolean())
                    .property(
                        "tag",
                        SchemaType::array(SchemaType::string().with_min_length(2)),
                    ),
            )
            .with_headers(
                SchemaType::object()
                    .required_property("X-Tenant-Id", SchemaType::string().with_format("uuid")),
            );
        let compiled = schema.compile();

        let mut hdrs = Headers::new();
        hdrs.set("x-tenant-id", "550e8400-e29b-41d4-a716-446655440000");
        let mut params = RouteParams::default();
        params.named.insert("id".to_owned(), "42".to_owned());

        let req = Request::new(
            "GET",
            "/users/42?active=true&tag=ab&tag=cd",
            hdrs,
            None,
            BodyLimit::default(),
        )
        .with_match(params, None);
        assert!(compiled.validate_non_body(&req).is_ok());

        // Invalid param + missing header + bad boolean query
        let mut bad_params = RouteParams::default();
        bad_params
            .named
            .insert("id".to_owned(), "not-a-number".to_owned());
        let bad_req = Request::new(
            "GET",
            "/users/not-a-number?active=maybe",
            Headers::new(),
            None,
            BodyLimit::default(),
        )
        .with_match(bad_params, None);
        let err = compiled.validate_non_body(&bad_req).unwrap_err();
        assert_eq!(err.issues.len(), 3);
    }

    #[test]
    fn validates_json_body_constraints() {
        let schema = RouteSchema::new().with_body(
            SchemaType::object()
                .required_property("role", SchemaType::string().with_enum(["admin", "member"]))
                .property(
                    "age",
                    SchemaType::integer().with_min_int(0).with_max_int(150),
                )
                .property("bio", SchemaType::nullable(SchemaType::string()))
                .with_additional_properties(false),
        );
        let compiled = schema.compile();

        let valid = serde_json::json!({ "role": "admin", "age": 30, "bio": null });
        assert!(compiled.validate_body_value(&valid).is_ok());

        let invalid = serde_json::json!({ "role": "guest", "age": -5, "extra": true });
        let err = compiled.validate_body_value(&invalid).unwrap_err();
        assert_eq!(err.issues.len(), 3);
    }
}
