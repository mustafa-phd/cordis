use crate::error::WasmHostError;
pub use crate::wire::HostLogLevel;
pub use crate::wire::HostLogLevel as WasmLogLevel;
pub use crate::wire::config::WireConfigValue;
pub const RESERVED_INTERNAL_SERVICE_PREFIX: &str = "__cordis_";
pub fn is_reserved_service_name(name: &str) -> bool {
  let trimmed = name.trim();
  matches!(trimmed, "env" | "fs" | "http" | "kv" | "logger" | "server" | "ssr" | "timer" | "variables") || trimmed.starts_with(RESERVED_INTERNAL_SERVICE_PREFIX)
}
use alloc::sync::Arc;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub fn encode_postcard<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, WasmHostError> {
  crate::wire::codec::encode(v).map_err(WasmHostError::from)
}
pub fn decode_postcard<T: DeserializeOwned>(b: &[u8]) -> Result<T, WasmHostError> {
  crate::wire::codec::decode(b).map_err(WasmHostError::from)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WasmPluginAbiVersion {
  V1_0_0,
}
impl std::fmt::Display for WasmPluginAbiVersion {
  methods! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result => f.write_str("1.0.0"); }
}
#[cfg(not(target_arch = "wasm32"))]
pub type WasmLogSink = Arc<dyn Fn(&str, WasmLogLevel, &str) + Send + Sync + 'static>;
/// Single-representation binary `postcard` configuration passed to `guest.apply(config)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginConfig {
  payload: Vec<u8>,
}
impl WasmPluginConfig {
  methods! { pub fn empty() -> Self => Self::default(); }
  methods! { pub fn from_raw(payload: Vec<u8>) -> Self => Self { payload }; }
  pub fn from_value<T: Serialize + ?Sized>(v: &T) -> Result<Self, WasmHostError> {
    Ok(Self { payload: encode_postcard(v)? })
  }
  methods! {
    pub fn as_bytes(&self) -> &[u8] => &self.payload;
    pub fn into_bytes(self) -> Vec<u8> => self.payload;
  }
  pub fn decode<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
    decode_postcard(&self.payload)
  }
}
mod arc_bytes_serde {
  use alloc::sync::Arc;
  use serde::{Deserialize, Deserializer, Serialize, Serializer};
  pub fn serialize<S: Serializer>(bytes: &Arc<[u8]>, serializer: S) -> Result<S::Ok, S::Error> {
    bytes.as_ref().serialize(serializer)
  }
  pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Arc<[u8]>, D::Error> {
    Vec::<u8>::deserialize(deserializer).map(Arc::from)
  }
}
def_struct! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct WasmEventEnvelope {
    pub event_name: String, #[serde(with = "arc_bytes_serde")] pub payload: Arc<[u8]>, #[serde(default)] pub hops: u8,
  }
}
