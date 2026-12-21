use crate::error::WasmHostError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_guest::fs::{WatchEvent as FsWatchEvent, WatchEventKind as FsWatchEventKind};
pub use cordis_guest::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
pub use cordis_guest::services::http::{
    HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse,
};
pub use cordis_guest::services::kv::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest,
    KvGetResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetRequest,
};
pub use cordis_guest::services::logger::{LogEntry as LogRpcRequest, LogLevel as LogRpcLevel};
pub use cordis_guest::services::package_manager::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse,
};
pub use cordis_guest::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, RegisterRouteRequest,
    RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
pub use cordis_guest::services::ssr::{
    FragmentBody as SsrFragmentBody, FragmentRequest as SsrFragmentRequest,
    FragmentResponse as SsrFragmentResponse, HeadElement as SsrHeadElement,
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, UnregisterHeadHookRequest,
    UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
pub use cordis_guest::services::timer::{
    CancelTimerRequest, CancelTimerResponse, ScheduleTimerRequest, ScheduleTimerResponse,
};
pub use cordis_guest::services::variables::{
    VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
};
pub use cordis_guest::services::{
    SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER,
    SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES,
};

/// Encodes any `Serialize` value into a `postcard` binary frame.
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, WasmHostError> {
    cordis_core::encode_postcard(value).map_err(WasmHostError::from)
}

/// Decodes a `postcard` binary frame into a typed `DeserializeOwned` value,
/// rejecting any trailing unconsumed bytes.
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WasmHostError> {
    cordis_core::decode_postcard(bytes).map_err(WasmHostError::from)
}

/// Detected WIT ABI version of a compiled Cordis WebAssembly plugin component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WasmPluginAbiVersion {
    /// Legacy `cordis:plugin@0.1.0` world using `postcard` payloads for core interfaces.
    V0_1_0,
    /// Typed `cordis:plugin@0.2.0` world using Canonical ABI records, enums, and variants.
    V0_2_0,
}

impl std::fmt::Display for WasmPluginAbiVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V0_1_0 => f.write_str("0.1.0"),
            Self::V0_2_0 => f.write_str("0.2.0"),
        }
    }
}

/// Field entry inside a flattened [`WasmConfigValue::Object`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigField {
    /// Field key name.
    pub key: String,
    /// 0-based index into the enclosing [`WasmConfigEntry::nodes`] table.
    pub node: u32,
}

/// Flat indexed configuration value node passed to `cordis:plugin@0.2.0` `lifecycle.init`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WasmConfigValue {
    /// Null value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// 64-bit floating-point value.
    Float(f64),
    /// UTF-8 string value.
    String(String),
    /// Sequence of child node indices into [`WasmConfigEntry::nodes`].
    Array(Vec<u32>),
    /// Ordered object fields referencing child node indices into [`WasmConfigEntry::nodes`].
    Object(Vec<WasmConfigField>),
}

impl PartialEq for WasmConfigValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Object(a), Self::Object(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for WasmConfigValue {}

impl WasmConfigValue {
    /// Estimates the wire byte footprint of this value for `max_payload_bytes` enforcement.
    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::Null => 1,
            Self::Bool(_) => 1,
            Self::Int(_) | Self::Float(_) => 8,
            Self::String(s) => s.len().saturating_add(4),
            Self::Array(indices) => indices.len().saturating_mul(4).saturating_add(4),
            Self::Object(fields) => fields.iter().fold(4usize, |acc, field| {
                acc.saturating_add(field.key.len()).saturating_add(8)
            }),
        }
    }
}

/// Top-level typed configuration entry passed to `cordis:plugin@0.2.0` `lifecycle.init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigEntry {
    /// Top-level configuration key name (empty string for non-object root values).
    pub key: String,
    /// Value of this entry. Nested `Array`/`Object` variants index into `nodes`.
    pub value: WasmConfigValue,
    /// Flat child node table for O(1) nested lookup.
    pub nodes: Vec<WasmConfigValue>,
}

impl WasmConfigEntry {
    /// Creates a scalar top-level configuration entry with an empty nested node table.
    pub fn scalar(key: impl Into<String>, value: WasmConfigValue) -> Self {
        Self {
            key: key.into(),
            value,
            nodes: Vec::new(),
        }
    }

    /// Estimates the wire byte footprint of this entry for `max_payload_bytes` enforcement.
    pub fn estimated_bytes(&self) -> usize {
        self.nodes.iter().fold(
            self.key
                .len()
                .saturating_add(self.value.estimated_bytes())
                .saturating_add(8),
            |acc, node| acc.saturating_add(node.estimated_bytes()),
        )
    }
}

/// Configuration payload passed to a WASM plugin component via
/// [`cordis_core::ComponentRegistry::use_component_with`].
///
/// Stores pre-encoded `postcard` binary bytes for `cordis:plugin@0.1.0` plugins and/or
/// typed [`WasmConfigEntry`] items for `cordis:plugin@0.2.0` plugins — zero JSON on the
/// plugin boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginConfig {
    bytes: Vec<u8>,
    #[serde(default)]
    entries: Option<Vec<WasmConfigEntry>>,
}

impl WasmPluginConfig {
    /// Creates an empty configuration payload.
    pub fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            entries: None,
        }
    }

    /// Wraps raw `postcard`-encoded configuration bytes (for `0.1.0` plugins).
    pub fn from_raw(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            entries: None,
        }
    }

    /// Wraps typed declarative configuration entries (for `0.2.0` plugins).
    pub fn from_entries(entries: Vec<WasmConfigEntry>) -> Self {
        Self {
            bytes: Vec::new(),
            entries: Some(entries),
        }
    }

    /// Serializes a typed configuration struct into a `postcard` payload (for `0.1.0` plugins).
    pub fn from_value<T: Serialize + ?Sized>(value: &T) -> Result<Self, WasmHostError> {
        Ok(Self {
            bytes: encode_postcard(value)?,
            entries: None,
        })
    }

    /// Attaches typed [`WasmConfigEntry`] items alongside existing raw `postcard` bytes.
    pub fn with_entries(mut self, entries: Vec<WasmConfigEntry>) -> Self {
        self.entries = Some(entries);
        self
    }

    /// Returns the raw `postcard`-encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the typed [`WasmConfigEntry`] slice if present.
    pub fn entries(&self) -> Option<&[WasmConfigEntry]> {
        self.entries.as_deref()
    }

    /// Consumes the config and returns the raw `postcard`-encoded bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Decodes the stored `postcard` bytes into a typed value.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.bytes)
    }
}

/// Binary event envelope dispatched across the WASM plugin boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmEventEnvelope {
    /// Logical event name.
    pub event_name: String,
    /// `postcard`-encoded binary payload.
    pub payload: Vec<u8>,
    /// Number of host/guest hops this event has already traversed.
    #[serde(default)]
    pub hops: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_postcard_accepts_exact_and_unit_payloads_and_rejects_trailing_bytes() {
        let encoded = encode_postcard(&42u32).unwrap();
        assert_eq!(decode_postcard::<u32>(&encoded).unwrap(), 42);

        let mut with_trailing = encoded.clone();
        with_trailing.push(0x99);
        assert!(
            matches!(
                decode_postcard::<u32>(&with_trailing),
                Err(WasmHostError::Postcard(
                    postcard::Error::DeserializeBadEncoding
                ))
            ),
            "expected trailing bytes to be rejected"
        );

        // Empty payload decodes unit `()` cleanly with zero remaining bytes.
        let unit_bytes = encode_postcard(&()).unwrap();
        assert!(unit_bytes.is_empty());
        decode_postcard::<()>(&unit_bytes).unwrap();
        assert!(
            decode_postcard::<()>(&[0x01]).is_err(),
            "expected trailing byte after unit payload to be rejected"
        );
    }
}
