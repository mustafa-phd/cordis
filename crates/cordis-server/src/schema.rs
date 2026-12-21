//! Zero-dependency, zero-regex route request/response schema definitions and
//! pre-handler validation with scalar coercion for `cordis-server`.
//!
//! All schema descriptor types (`SchemaType`, `ResponseSchema`, `RouteSchema`)
//! are `wasm32-unknown-unknown` compatible and serialize cleanly with both binary
//! `postcard` and JSON.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use cordis_core::{ValidationError, ValidationIssue};

use crate::body::{Headers, Request};
use crate::error::{HttpError, ServerError};
use crate::http_util::JsonValue;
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

/// Precompiled internal schema representation with O(1) string enum `HashSet`
/// and O(1) required-property index maps.
#[derive(Debug, Clone)]
enum CompiledSchema {
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        format: Option<String>,
        enum_values: Option<HashSet<String>>,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    Boolean,
    Array {
        items: Box<CompiledSchema>,
        min_items: Option<usize>,
        max_items: Option<usize>,
    },
    Object {
        properties: BTreeMap<String, CompiledSchema>,
        required: Vec<String>,
        required_index: HashMap<String, usize>,
        additional_properties: bool,
    },
    Nullable(Box<CompiledSchema>),
    Any,
}

impl CompiledSchema {
    fn compile(schema: &SchemaType) -> Self {
        match schema {
            SchemaType::String {
                min_length,
                max_length,
                format,
                enum_values,
            } => Self::String {
                min_length: *min_length,
                max_length: *max_length,
                format: format.clone(),
                enum_values: enum_values
                    .as_ref()
                    .map(|vals| vals.iter().cloned().collect()),
            },
            SchemaType::Integer { minimum, maximum } => Self::Integer {
                minimum: *minimum,
                maximum: *maximum,
            },
            SchemaType::Number { minimum, maximum } => Self::Number {
                minimum: *minimum,
                maximum: *maximum,
            },
            SchemaType::Boolean => Self::Boolean,
            SchemaType::Array {
                items,
                min_items,
                max_items,
            } => Self::Array {
                items: Box::new(Self::compile(items)),
                min_items: *min_items,
                max_items: *max_items,
            },
            SchemaType::Object {
                properties,
                required,
                additional_properties,
            } => {
                let compiled_props = properties
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::compile(v)))
                    .collect();
                let required_index = required
                    .iter()
                    .enumerate()
                    .map(|(idx, key)| (key.clone(), idx))
                    .collect();
                Self::Object {
                    properties: compiled_props,
                    required: required.clone(),
                    required_index,
                    additional_properties: *additional_properties,
                }
            }
            SchemaType::Nullable(inner) => Self::Nullable(Box::new(Self::compile(inner))),
            SchemaType::Any => Self::Any,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledQueryProp {
    name: String,
    schema: CompiledSchema,
}

#[derive(Debug, Clone)]
struct CompiledQuerySchema {
    properties: Vec<CompiledQueryProp>,
    prop_index: HashMap<String, usize>,
    required: Vec<String>,
    required_index: HashMap<String, usize>,
    additional_properties: bool,
}

impl CompiledQuerySchema {
    fn compile(schema: &SchemaType) -> Option<Self> {
        let SchemaType::Object {
            properties,
            required,
            additional_properties,
        } = schema
        else {
            return None;
        };
        let mut compiled_props = Vec::with_capacity(properties.len());
        let mut prop_index = HashMap::with_capacity(properties.len());
        for (k, v) in properties {
            let idx = compiled_props.len();
            prop_index.insert(k.clone(), idx);
            compiled_props.push(CompiledQueryProp {
                name: k.clone(),
                schema: CompiledSchema::compile(v),
            });
        }
        let required_index = required
            .iter()
            .enumerate()
            .map(|(idx, key)| (key.clone(), idx))
            .collect();
        Some(Self {
            properties: compiled_props,
            prop_index,
            required: required.clone(),
            required_index,
            additional_properties: *additional_properties,
        })
    }
}

/// Precompiled route schema attached to `HttpRoute` for fast O(1) presence checks
/// and zero-regex validation/coercion.
#[derive(Debug, Clone)]
pub struct CompiledRouteSchema {
    params: Option<CompiledSchema>,
    query: Option<CompiledQuerySchema>,
    headers: Option<CompiledHeaderSchema>,
    body: Option<CompiledSchema>,
}

#[derive(Debug, Clone)]
struct CompiledHeaderSchema {
    /// `(original_name, lowercase_name, schema)`
    properties: Vec<(String, String, CompiledSchema)>,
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
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            k.to_ascii_lowercase(),
                            CompiledSchema::compile(v),
                        )
                    })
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
            params: schema.params.as_ref().map(CompiledSchema::compile),
            query: schema.query.as_ref().and_then(CompiledQuerySchema::compile),
            headers,
            body: schema.body.as_ref().map(CompiledSchema::compile),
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

    /// Validates raw JSON UTF-8 body bytes in a single streaming `DeserializeSeed` pass
    /// without allocating a JSON DOM tree, appending any [`ValidationIssue`]s to `issues`.
    ///
    /// Returns `Err(message)` if `bytes` is not syntactically valid UTF-8 JSON.
    pub fn validate_body_bytes_into(
        &self,
        bytes: &[u8],
        issues: &mut Vec<ValidationIssue>,
    ) -> Result<(), String> {
        let Some(ref body_schema) = self.body else {
            return Ok(());
        };
        let path = PathNode::root("body");
        crate::http_util::from_json_slice_seed(
            bytes,
            SchemaSeed {
                schema: body_schema,
                path: &path,
                issues,
            },
        )
    }

    /// Validates raw JSON UTF-8 body bytes in a single streaming `DeserializeSeed` pass,
    /// returning `400 INVALID_JSON` on malformed JSON or `422` [`ValidationError`] on mismatch.
    pub fn validate_body_bytes(&self, bytes: &[u8]) -> Result<(), ServerError> {
        let mut issues = Vec::new();
        self.validate_body_bytes_into(bytes, &mut issues)
            .map_err(|_| HttpError::invalid_json())?;
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ServerError::Validation(ValidationError::with_prefix(
                issues,
                "request validation failed",
            )))
        }
    }

    /// Validates a parsed JSON body value against the configured `body` schema, appending
    /// any [`ValidationIssue`]s to `issues`.
    pub fn validate_body_value_into(&self, value: &JsonValue, issues: &mut Vec<ValidationIssue>) {
        if let Some(ref body_schema) = self.body {
            let path = PathNode::root("body");
            validate_json_value(body_schema, value, &path, issues);
        }
    }

    /// Validates a parsed JSON body value, returning a [`ValidationError`] on mismatch.
    pub fn validate_body_value(&self, value: &JsonValue) -> Result<(), ValidationError> {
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

/// Stack-allocated borrowed path segment; materialized into `Vec<String>` only when
/// recording a [`ValidationIssue`] (zero path allocations on valid payloads).
#[derive(Clone, Copy)]
enum PathSegment<'a> {
    Key(&'a str),
    Index(usize),
}

/// Linked stack-allocated validation path node.
#[derive(Clone, Copy)]
struct PathNode<'a> {
    parent: Option<&'a PathNode<'a>>,
    segment: PathSegment<'a>,
}

impl<'a> PathNode<'a> {
    #[inline]
    const fn root(key: &'a str) -> Self {
        Self {
            parent: None,
            segment: PathSegment::Key(key),
        }
    }

    #[inline]
    const fn child_key<'b>(&'b self, key: &'b str) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            segment: PathSegment::Key(key),
        }
    }

    #[inline]
    const fn child_index<'b>(&'b self, index: usize) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            segment: PathSegment::Index(index),
        }
    }

    #[cold]
    fn to_vec(self) -> Vec<String> {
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
enum RequiredTracker {
    Inline(u64),
    Heap(Vec<bool>),
}

impl RequiredTracker {
    #[inline]
    fn new(len: usize) -> Self {
        if len <= 64 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![false; len])
        }
    }

    #[inline]
    fn mark(&mut self, idx: usize) {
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
    fn is_set(&self, idx: usize) -> bool {
        match self {
            Self::Inline(bits) => (*bits & (1u64 << idx)) != 0,
            Self::Heap(flags) => flags.get(idx).copied().unwrap_or(false),
        }
    }
}

fn validate_params_schema(
    schema: &CompiledSchema,
    params: &RouteParams,
    issues: &mut Vec<ValidationIssue>,
) {
    let CompiledSchema::Object {
        properties,
        required,
        additional_properties,
        ..
    } = schema
    else {
        return;
    };

    let root = PathNode::root("params");
    for req_key in required {
        if !params.named.contains_key(req_key) {
            issues.push(ValidationIssue::with_path(
                format!("missing required path parameter '{req_key}'"),
                root.child_key(req_key).to_vec(),
            ));
        }
    }

    for (key, prop_schema) in properties {
        if let Some(raw_val) = params.get(key) {
            let path = root.child_key(key);
            validate_coerced_scalar(prop_schema, raw_val, &path, issues);
        }
    }

    if !additional_properties {
        for key in params.named.keys() {
            if !properties.contains_key(key) {
                issues.push(ValidationIssue::with_path(
                    format!("unexpected path parameter '{key}'"),
                    root.child_key(key).to_vec(),
                ));
            }
        }
    }
}

fn validate_query_schema(
    schema: &CompiledQuerySchema,
    query: &[(String, String)],
    issues: &mut Vec<ValidationIssue>,
) {
    let mut seen_required = RequiredTracker::new(schema.required.len());
    let prop_len = schema.properties.len();
    let mut stack_counts = [0usize; 16];
    let mut heap_counts = if prop_len > stack_counts.len() {
        vec![0usize; prop_len]
    } else {
        Vec::new()
    };
    let counts: &mut [usize] = if prop_len <= stack_counts.len() {
        &mut stack_counts[..prop_len]
    } else {
        &mut heap_counts
    };

    let root = PathNode::root("query");

    for (key, val) in query {
        if let Some(&req_idx) = schema.required_index.get(key.as_str()) {
            seen_required.mark(req_idx);
        }
        if let Some(&prop_idx) = schema.prop_index.get(key.as_str()) {
            let occurrence = counts[prop_idx];
            counts[prop_idx] = occurrence + 1;
            let prop = &schema.properties[prop_idx];
            match &prop.schema {
                CompiledSchema::Array { items, .. } => {
                    let prop_path = root.child_key(&prop.name);
                    let elem_path = prop_path.child_index(occurrence);
                    validate_coerced_scalar(items, val, &elem_path, issues);
                }
                other => {
                    if occurrence == 0 {
                        let prop_path = root.child_key(&prop.name);
                        validate_coerced_scalar(other, val, &prop_path, issues);
                    }
                }
            }
        } else if !schema.additional_properties {
            issues.push(ValidationIssue::with_path(
                format!("unexpected query parameter '{key}'"),
                root.child_key(key).to_vec(),
            ));
        }
    }

    for (idx, req_key) in schema.required.iter().enumerate() {
        if !seen_required.is_set(idx) {
            issues.push(ValidationIssue::with_path(
                format!("missing required query parameter '{req_key}'"),
                root.child_key(req_key).to_vec(),
            ));
        }
    }

    for (idx, prop) in schema.properties.iter().enumerate() {
        let count = counts[idx];
        if count == 0 {
            continue;
        }
        if let CompiledSchema::Array {
            min_items,
            max_items,
            ..
        } = &prop.schema
        {
            if let Some(min) = min_items
                && count < *min
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at least {min} item(s), got {count}"),
                    root.child_key(&prop.name).to_vec(),
                ));
            }
            if let Some(max) = max_items
                && count > *max
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at most {max} item(s), got {count}"),
                    root.child_key(&prop.name).to_vec(),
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
    let root = PathNode::root("headers");
    for (orig_name, lower_name) in &schema.required {
        if !headers.has(lower_name) {
            issues.push(ValidationIssue::with_path(
                format!("missing required header '{orig_name}'"),
                root.child_key(orig_name).to_vec(),
            ));
        }
    }

    for (orig_name, lower_name, prop_schema) in &schema.properties {
        if let Some(raw_val) = headers.get_cow(lower_name) {
            let path = root.child_key(orig_name);
            validate_coerced_scalar(prop_schema, raw_val.as_ref(), &path, issues);
        }
    }
}

/// Validates and coerces a raw string value from `params`, `query`, or `headers`
/// without using regex.
fn validate_coerced_scalar(
    schema: &CompiledSchema,
    raw: &str,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    match schema {
        CompiledSchema::Any => {}
        CompiledSchema::Nullable(inner) => {
            if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
                return;
            }
            validate_coerced_scalar(inner, raw, path, issues);
        }
        CompiledSchema::String {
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
                enum_values.as_ref(),
                path,
                issues,
            );
        }
        CompiledSchema::Integer { minimum, maximum } => match raw.trim().parse::<i64>() {
            Ok(val) => validate_int_constraints(val, *minimum, *maximum, path, issues),
            Err(_) => issues.push(ValidationIssue::with_path(
                format!("expected integer, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Number { minimum, maximum } => match raw.trim().parse::<f64>() {
            Ok(val) if val.is_finite() => {
                validate_num_constraints(val, *minimum, *maximum, path, issues);
            }
            _ => issues.push(ValidationIssue::with_path(
                format!("expected finite number, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Boolean => {
            let trimmed = raw.trim();
            if !(trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "1"
                || trimmed == "0")
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected boolean, got '{raw}'"),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Array {
            items,
            min_items,
            max_items,
        } => {
            let parts: Vec<&str> = if raw.is_empty() {
                Vec::new()
            } else {
                raw.split(',').map(str::trim).collect()
            };
            if let Some(min) = min_items
                && parts.len() < *min
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at least {min} item(s), got {}", parts.len()),
                    path.to_vec(),
                ));
            }
            if let Some(max) = max_items
                && parts.len() > *max
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at most {max} item(s), got {}", parts.len()),
                    path.to_vec(),
                ));
            }
            for (idx, part) in parts.iter().enumerate() {
                let elem_path = path.child_index(idx);
                validate_coerced_scalar(items, part, &elem_path, issues);
            }
        }
        CompiledSchema::Object { .. } => {
            issues.push(ValidationIssue::with_path(
                "expected scalar value, got object schema",
                path.to_vec(),
            ));
        }
    }
}

struct SchemaSeed<'a> {
    schema: &'a CompiledSchema,
    path: &'a PathNode<'a>,
    issues: &'a mut Vec<ValidationIssue>,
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

fn validate_json_value(
    schema: &CompiledSchema,
    value: &JsonValue,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};

    match schema {
        CompiledSchema::Any => {}
        CompiledSchema::Nullable(inner) => {
            if value.is_null() {
                return;
            }
            validate_json_value(inner, value, path, issues);
        }
        CompiledSchema::String {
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
                    enum_values.as_ref(),
                    path,
                    issues,
                );
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected string, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Integer { minimum, maximum } => {
            if let Some(i) = value.as_i64() {
                validate_int_constraints(i, *minimum, *maximum, path, issues);
            } else if let Some(u) = value.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    validate_int_constraints(i, *minimum, *maximum, path, issues);
                } else {
                    issues.push(ValidationIssue::with_path(
                        "integer value out of i64 range",
                        path.to_vec(),
                    ));
                }
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected integer, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Number { minimum, maximum } => {
            if let Some(n) = value.as_f64() {
                if n.is_finite() {
                    validate_num_constraints(n, *minimum, *maximum, path, issues);
                } else {
                    issues.push(ValidationIssue::with_path(
                        "expected finite number",
                        path.to_vec(),
                    ));
                }
            } else {
                issues.push(ValidationIssue::with_path(
                    format!("expected number, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Boolean => {
            if !value.is_boolean() {
                issues.push(ValidationIssue::with_path(
                    format!("expected boolean, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Array {
            items,
            min_items,
            max_items,
        } => {
            let Some(arr) = value.as_array() else {
                issues.push(ValidationIssue::with_path(
                    format!("expected array, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
                return;
            };
            if let Some(min) = min_items
                && arr.len() < *min
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at least {min} item(s), got {}", arr.len()),
                    path.to_vec(),
                ));
            }
            if let Some(max) = max_items
                && arr.len() > *max
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at most {max} item(s), got {}", arr.len()),
                    path.to_vec(),
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let elem_path = path.child_index(idx);
                validate_json_value(items, item, &elem_path, issues);
            }
        }
        CompiledSchema::Object {
            properties,
            required,
            additional_properties,
            ..
        } => {
            let Some(obj) = value.as_object() else {
                issues.push(ValidationIssue::with_path(
                    format!("expected object, got {}", json_type_name(value)),
                    path.to_vec(),
                ));
                return;
            };
            for req_key in required {
                if !obj.contains_key(req_key) {
                    issues.push(ValidationIssue::with_path(
                        format!("missing required property '{req_key}'"),
                        path.child_key(req_key).to_vec(),
                    ));
                }
            }
            for (key, prop_schema) in properties {
                if let Some(val) = obj.get(key) {
                    let field_path = path.child_key(key);
                    validate_json_value(prop_schema, val, &field_path, issues);
                }
            }
            if !additional_properties {
                for (key, _) in obj.iter() {
                    let key_str: &str = key;
                    if !properties.contains_key(key_str) {
                        issues.push(ValidationIssue::with_path(
                            format!("unexpected property '{key_str}'"),
                            path.child_key(key_str).to_vec(),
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

fn validate_int_constraints(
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

fn validate_num_constraints(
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

#[cfg(not(target_arch = "wasm32"))]
fn json_type_name(v: &JsonValue) -> &'static str {
    use sonic_rs::JsonValueTrait;
    if v.is_null() {
        "null"
    } else if v.is_boolean() {
        "boolean"
    } else if v.is_number() {
        "number"
    } else if v.is_str() {
        "string"
    } else if v.is_array() {
        "array"
    } else {
        "object"
    }
}

#[cfg(target_arch = "wasm32")]
const fn json_type_name(v: &JsonValue) -> &'static str {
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

        let valid_bytes = br#"{ "role": "admin", "age": 30, "bio": null }"#;
        let valid: JsonValue = crate::http_util::from_json_slice(valid_bytes).unwrap();
        assert!(compiled.validate_body_value(&valid).is_ok());
        assert!(compiled.validate_body_bytes(valid_bytes).is_ok());

        let invalid_bytes = br#"{ "role": "guest", "age": -5, "extra": true }"#;
        let invalid: JsonValue = crate::http_util::from_json_slice(invalid_bytes).unwrap();
        let err = compiled.validate_body_value(&invalid).unwrap_err();
        assert_eq!(err.issues.len(), 3);

        let stream_err = compiled.validate_body_bytes(invalid_bytes).unwrap_err();
        match stream_err {
            ServerError::Validation(v_err) => assert_eq!(v_err.issues.len(), 3),
            other => panic!("expected validation error, got {other:?}"),
        }
    }

    #[test]
    fn streaming_body_validation_handles_nested_arrays_overflow_and_invalid_json() {
        let mut big_obj = SchemaType::object().with_additional_properties(false);
        for i in 0..70 {
            big_obj = big_obj.required_property(format!("k{i}"), SchemaType::integer());
        }
        big_obj = big_obj.property(
            "items",
            SchemaType::array(
                SchemaType::object()
                    .required_property("name", SchemaType::string().with_min_length(2))
                    .property("opt", SchemaType::nullable(SchemaType::boolean())),
            )
            .with_min_items(1)
            .with_max_items(2),
        );
        let compiled = RouteSchema::new().with_body(big_obj).compile();

        // Build valid JSON with 70 required keys + nested array.
        let mut valid_json = String::from("{");
        for i in 0..70 {
            valid_json.push_str(&format!("\"k{i}\":{i},"));
        }
        valid_json.push_str("\"items\":[{\"name\":\"ok\",\"opt\":null}]}");
        assert!(compiled.validate_body_bytes(valid_json.as_bytes()).is_ok());

        // Missing key > 64 (k69) + array min_items violation + unexpected property.
        let mut bad_json = String::from("{");
        for i in 0..69 {
            bad_json.push_str(&format!("\"k{i}\":{i},"));
        }
        bad_json.push_str("\"items\":[],\"extra\":1}");
        let err = compiled
            .validate_body_bytes(bad_json.as_bytes())
            .unwrap_err();
        match err {
            ServerError::Validation(v_err) => {
                assert_eq!(v_err.issues.len(), 3);
                assert!(
                    v_err
                        .issues
                        .iter()
                        .any(|i| i.path == vec!["body".to_owned(), "k69".to_owned()])
                );
                assert!(
                    v_err
                        .issues
                        .iter()
                        .any(|i| i.path == vec!["body".to_owned(), "items".to_owned()])
                );
                assert!(
                    v_err
                        .issues
                        .iter()
                        .any(|i| i.path == vec!["body".to_owned(), "extra".to_owned()])
                );
            }
            other => panic!("expected validation error, got {other:?}"),
        }

        // Syntax error -> 400 INVALID_JSON.
        let syntax_err = compiled.validate_body_bytes(b"{invalid").unwrap_err();
        assert!(
            matches!(syntax_err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
        );

        // Trailing garbage -> 400 INVALID_JSON.
        let mut trailing = valid_json;
        trailing.push_str(" trailing");
        let trailing_err = compiled
            .validate_body_bytes(trailing.as_bytes())
            .unwrap_err();
        assert!(
            matches!(trailing_err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
        );
    }

    #[test]
    fn single_pass_query_validation_handles_repeated_missing_enum_and_unexpected() {
        let schema = RouteSchema::new().with_query(
            SchemaType::object()
                .required_property("role", SchemaType::string().with_enum(["admin", "user"]))
                .property(
                    "tag",
                    SchemaType::array(SchemaType::string().with_min_length(2))
                        .with_min_items(1)
                        .with_max_items(2),
                )
                .with_additional_properties(false),
        );
        let compiled = schema.compile();

        let ok_req = Request::new(
            "GET",
            "/search?role=admin&tag=rs&tag=go",
            Headers::new(),
            None,
            BodyLimit::default(),
        );
        assert!(compiled.validate_non_body(&ok_req).is_ok());

        // Invalid enum + too many array items + unexpected key.
        let bad_req = Request::new(
            "GET",
            "/search?role=guest&tag=a&tag=bc&tag=de&rogue=1",
            Headers::new(),
            None,
            BodyLimit::default(),
        );
        let err = compiled.validate_non_body(&bad_req).unwrap_err();
        assert!(err.issues.iter().any(|i| i.path == vec!["query", "role"]));
        assert!(err.issues.iter().any(|i| i.path == vec!["query", "rogue"]));
        assert!(err.issues.iter().any(|i| i.path == vec!["query", "tag"]));
        assert!(
            err.issues
                .iter()
                .any(|i| i.path == vec!["query", "tag", "0"])
        );
    }

    #[test]
    fn lazy_path_stack_preserves_nested_body_and_query_error_paths() {
        let schema = RouteSchema::new()
            .with_query(
                SchemaType::object()
                    .property("tag", SchemaType::array(SchemaType::integer()))
                    .with_additional_properties(false),
            )
            .with_body(
                SchemaType::object()
                    .required_property(
                        "groups",
                        SchemaType::array(
                            SchemaType::object()
                                .required_property("name", SchemaType::string().with_min_length(3))
                                .property("scores", SchemaType::array(SchemaType::integer()))
                                .with_additional_properties(false),
                        ),
                    )
                    .with_additional_properties(false),
            );
        let compiled = schema.compile();

        // Repeated query array preserves duplicate key order and reports index 1.
        let req = Request::new(
            "POST",
            "/items?tag=10&tag=bad&tag=20&extra=yes",
            Headers::new(),
            None,
            BodyLimit::default(),
        );
        let q_err = compiled.validate_non_body(&req).unwrap_err();
        assert!(
            q_err
                .issues
                .iter()
                .any(|i| i.path == vec!["query", "tag", "1"])
        );
        assert!(
            q_err
                .issues
                .iter()
                .any(|i| i.path == vec!["query", "extra"])
        );

        // Nested body validation errors report exact deep paths for both streaming and value paths.
        let body_bytes =
            br#"{"groups":[{"name":"ok","scores":[1,"bad"]},{"name":"ab","extra":true}]}"#;
        let stream_err = match compiled.validate_body_bytes(body_bytes).unwrap_err() {
            ServerError::Validation(v) => v,
            other => panic!("expected validation error, got {other:?}"),
        };
        let value: JsonValue = crate::http_util::from_json_slice(body_bytes).unwrap();
        let val_err = compiled.validate_body_value(&value).unwrap_err();

        for err in [&stream_err, &val_err] {
            assert!(
                err.issues
                    .iter()
                    .any(|i| i.path == vec!["body", "groups", "0", "name"])
            );
            assert!(
                err.issues
                    .iter()
                    .any(|i| i.path == vec!["body", "groups", "0", "scores", "1"])
            );
            assert!(
                err.issues
                    .iter()
                    .any(|i| i.path == vec!["body", "groups", "1", "name"])
            );
            assert!(
                err.issues
                    .iter()
                    .any(|i| i.path == vec!["body", "groups", "1", "extra"])
            );
        }
    }
}
