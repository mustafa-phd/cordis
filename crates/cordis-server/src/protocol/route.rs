use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::config::{BodyLimit, CompressionOptions};

/// Extensible structured metadata value for route options and error details.
///
/// Serializes cleanly with both binary `postcard` (internal IPC) and JSON (external HTTP payloads).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RouteOptionValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<RouteOptionValue>),
    Map(BTreeMap<String, RouteOptionValue>),
}

/// Zero-allocation untagged JSON serializer for [`RouteOptionValue`] without building a JSON DOM.
pub(crate) struct UntaggedRouteOptionValue<'a>(pub(crate) &'a RouteOptionValue);

impl Serialize for UntaggedRouteOptionValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            RouteOptionValue::Null => serializer.serialize_unit(),
            RouteOptionValue::Bool(b) => serializer.serialize_bool(*b),
            RouteOptionValue::Int(i) => serializer.serialize_i64(*i),
            RouteOptionValue::Float(f) => {
                if f.is_finite() {
                    serializer.serialize_f64(*f)
                } else {
                    serializer.serialize_unit()
                }
            }
            RouteOptionValue::String(s) => serializer.serialize_str(s),
            RouteOptionValue::Array(items) => {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&UntaggedRouteOptionValue(item))?;
                }
                seq.end()
            }
            RouteOptionValue::Map(map) => {
                use serde::ser::SerializeMap;
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    m.serialize_entry(k, &UntaggedRouteOptionValue(v))?;
                }
                m.end()
            }
        }
    }
}

#[derive(Serialize)]
pub(super) struct HttpErrorJsonBody<'a> {
    pub(super) status: u16,
    pub(super) message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) details: Option<UntaggedRouteOptionValue<'a>>,
}

impl From<&str> for RouteOptionValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for RouteOptionValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for RouteOptionValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for RouteOptionValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// Per-route options merged with matching `std:server` intercept overrides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
    /// Optional per-route body size limit overriding `ServerConfig::body_limit`.
    pub body_limit: Option<BodyLimit>,
    /// Optional per-route dynamic compression override.
    pub compression: Option<CompressionOptions>,
    /// Extensible route metadata exposed to `server/route-request` and `server/route-check` listeners.
    pub metadata: BTreeMap<String, RouteOptionValue>,
    /// Optional declarative request/response schema and OpenAPI 3.1 metadata.
    #[serde(default)]
    pub schema: Option<crate::schema::RouteSchema>,
}

impl RouteOptions {
    /// Creates empty [`RouteOptions`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a per-route body limit.
    pub fn with_body_limit(mut self, limit: BodyLimit) -> Self {
        self.body_limit = Some(limit);
        self
    }

    /// Sets a per-route compression override.
    pub fn with_compression(mut self, compression: CompressionOptions) -> Self {
        self.compression = Some(compression);
        self
    }

    /// Inserts a custom metadata key-value entry.
    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<RouteOptionValue>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Attaches a declarative [`crate::schema::RouteSchema`] for pre-handler validation
    /// and OpenAPI 3.1 generation.
    pub fn with_schema(mut self, schema: crate::schema::RouteSchema) -> Self {
        self.schema = Some(schema);
        self
    }

    /// Merges `overrides` on top of `self` (keys in `overrides` replace keys in `self`,
    /// while keys absent from `overrides` are preserved).
    pub fn merge_overrides(&mut self, overrides: &RouteOptions) {
        if let Some(limit) = overrides.body_limit {
            self.body_limit = Some(limit);
        }
        if let Some(ref comp) = overrides.compression {
            match &mut self.compression {
                Some(existing) => existing.merge_overrides(comp),
                None => self.compression = Some(comp.clone()),
            }
        }
        for (k, v) in &overrides.metadata {
            self.metadata.insert(k.clone(), v.clone());
        }
        if let Some(ref schema) = overrides.schema {
            self.schema = Some(schema.clone());
        }
    }

    /// Serializes these route options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`RouteOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Interception metadata for `std:server`, scoped via `Context::intercept`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerIntercept {
    /// Path prefix prepended to routes registered in the intercepted context and appended to `public_url`.
    pub path: Option<String>,
    /// Per-route option overrides keyed by `"<METHOD> <path>"` (e.g. `"GET /items"`).
    pub routes: BTreeMap<String, RouteOptions>,
}

impl ServerIntercept {
    /// Creates an intercept setting a path prefix.
    pub fn with_path(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            routes: BTreeMap::new(),
        }
    }

    /// Adds a per-route option override for key `"<METHOD> <path>"`.
    pub fn with_route(mut self, key: impl Into<String>, options: RouteOptions) -> Self {
        self.routes.insert(key.into(), options);
        self
    }

    /// Serializes this intercept config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ServerIntercept`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Serializable portable route pattern descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePatternDescriptor {
    /// Portable string route pattern compiled with `path-to-regexp` semantics.
    Pattern {
        prefix: String,
        pattern: String,
        full_pattern: String,
    },
}

impl RoutePatternDescriptor {
    /// Returns the prefix associated with this pattern.
    pub fn prefix(&self) -> &str {
        match self {
            Self::Pattern { prefix, .. } => prefix,
        }
    }

    /// Returns `"pattern"`.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Pattern { .. } => "pattern",
        }
    }

    /// Serializes this pattern descriptor to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RoutePatternDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Kind of registered server route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
    /// HTTP route bound to a lowercase method (or `"all"`).
    Http { method: String },
    /// WebSocket route.
    Ws,
}

/// Serializable descriptor for a registered HTTP or WebSocket route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteDescriptor {
    pub id: u64,
    pub kind: RouteKind,
    pub pattern: RoutePatternDescriptor,
    pub options: RouteOptions,
}

impl RouteDescriptor {
    /// Serializes this route descriptor to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RouteDescriptor`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

pub use cordis_guest::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE,
};

/// Backwards-compatible alias for the canonical [`HttpRequestEnvelope`].
pub type WasmRequestEnvelope = HttpRequestEnvelope;

/// Backwards-compatible alias for the canonical [`HttpResponseEnvelope`].
pub type WasmResponseEnvelope = HttpResponseEnvelope;
