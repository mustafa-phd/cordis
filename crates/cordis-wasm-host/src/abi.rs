use crate::error::WasmHostError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_core::http_envelope::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE,
};
pub use cordis_core::wasm_bridge::format_op_error;
pub use cordis_guest::fs::{WatchEvent as FsWatchEvent, WatchEventKind as FsWatchEventKind};
pub use cordis_guest::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
pub use cordis_guest::services::http::{
    HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse,
};
pub use cordis_guest::services::logger::{LogEntry as LogRpcRequest, LogLevel as LogRpcLevel};
pub use cordis_guest::services::package_manager::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse,
};
pub use cordis_guest::services::server::{
    RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
pub use cordis_guest::services::ssr::{
    FragmentBody as SsrFragmentBody, FragmentRequest as SsrFragmentRequest,
    FragmentResponse as SsrFragmentResponse, HeadElement as SsrHeadElement,
    RegisterHeadHookRequest, RegisterHeadHookResponse, RenderFragmentRequest,
    RenderFragmentResponse, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
};
pub use cordis_guest::services::timer::{
    CancelTimerRequest, CancelTimerResponse, ScheduleTimerRequest, ScheduleTimerResponse,
};
pub use cordis_guest::services::{
    SERVICE_ENV, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER,
    SERVICE_SSR, SERVICE_TIMER,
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

/// Configuration payload passed to a WASM plugin component via
/// [`cordis_core::ComponentRegistry::use_component_with`].
///
/// Always stores pre-encoded `postcard` binary bytes — zero JSON on the plugin boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginConfig {
    bytes: Vec<u8>,
}

impl WasmPluginConfig {
    /// Creates an empty configuration payload.
    pub fn empty() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Wraps raw `postcard`-encoded configuration bytes.
    pub fn from_raw(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Serializes a typed configuration struct into a `postcard` payload.
    pub fn from_value<T: Serialize + ?Sized>(value: &T) -> Result<Self, WasmHostError> {
        Ok(Self {
            bytes: encode_postcard(value)?,
        })
    }

    /// Returns the raw `postcard`-encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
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

/// Sanitized binary HTTP error envelope returned in HTTP 500 responses when a
/// WASM route handler fails.
///
/// Never carries raw Wasmtime backtraces, internal host paths, or unredacted guest trap strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorEnvelope {
    /// Machine-readable error code (e.g. `"wasm_plugin_error"`).
    pub code: String,
    /// Safe plain-language message suitable for external HTTP callers.
    pub message: String,
    /// Correlation ID matching the host-side error callback report.
    pub correlation_id: String,
}

impl HttpErrorEnvelope {
    /// Constructs a sanitized internal server error envelope with the given correlation ID.
    pub fn internal_error(correlation_id: impl Into<String>) -> Self {
        Self {
            code: "wasm_plugin_error".to_owned(),
            message: "internal plugin error".to_owned(),
            correlation_id: correlation_id.into(),
        }
    }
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
