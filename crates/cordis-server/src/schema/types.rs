use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::compile::CompiledRouteSchema;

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
