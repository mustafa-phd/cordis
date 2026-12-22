#![forbid(unsafe_code)]

pub mod extract;
mod plan;
pub mod schema;
pub mod value;

pub use extract::ConfigExtractError;
pub use group::{GroupAction, diff_group};
pub use host::{HostError, ModuleHandle, SpecHostBoundary};
pub use isolate::{
    IsolateNotification, IsolatePlan, IsolateSnapshot, IsolateTarget, NewGlobalRealm,
    NewLocalRealm, ProviderSnapshot, RealmId, RealmTransfer, plan_isolate,
};
pub use json::{dump_json, dump_json_array};
pub use plan::{group, host, isolate};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{
    ConfigObject, ConfigValue, DiagnosticWarning, GROUP_NAME, PathSegment, SourceLocation,
    deep_equal,
};
pub use wire::{decode_wire, encode_wire};

/// Binary `postcard` wire serialization helpers for Cordis specification payloads.
pub mod wire {
    /// Encode any serializable spec payload using the workspace binary `postcard` format.
    pub fn encode_wire<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(value)
    }

    /// Decode any deserializable spec payload from binary `postcard` bytes.
    pub fn decode_wire<T: for<'de> serde::Deserialize<'de>>(
        bytes: &[u8],
    ) -> Result<T, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Pretty-printed JSON formatter for [`crate::value::ConfigValue`] backed by
/// `sonic-rs` on native targets and `serde_json` on `wasm32`.
pub mod json {
    use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

    use crate::value::ConfigValue;

    struct JsonValue<'a>(&'a ConfigValue);
    struct JsonArray<'a>(&'a [ConfigValue]);

    impl Serialize for JsonValue<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self.0 {
                ConfigValue::Null => s.serialize_unit(),
                ConfigValue::Bool(b) => s.serialize_bool(*b),
                ConfigValue::Int(i) => s.serialize_i64(*i),
                ConfigValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
                ConfigValue::Float(_) => s.serialize_unit(),
                ConfigValue::String(v) => s.serialize_str(v),
                ConfigValue::Array(items) => JsonArray(items).serialize(s),
                ConfigValue::Object(entries) => {
                    let mut map = s.serialize_map(Some(entries.len()))?;
                    for (k, v) in entries {
                        map.serialize_entry(k, &JsonValue(v))?;
                    }
                    map.end()
                }
                ConfigValue::JsExpr(expr) => {
                    let mut map = s.serialize_map(Some(1))?;
                    map.serialize_entry("__jsExpr", expr)?;
                    map.end()
                }
                ConfigValue::RawValue(inner) => {
                    let mut map = s.serialize_map(Some(1))?;
                    map.serialize_entry("__rawValue", &JsonValue(inner))?;
                    map.end()
                }
                ConfigValue::Opaque(id) => s.serialize_u64(*id),
            }
        }
    }

    impl Serialize for JsonArray<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut seq = s.serialize_seq(Some(self.0.len()))?;
            for item in self.0 {
                seq.serialize_element(&JsonValue(item))?;
            }
            seq.end()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn to_pretty<T: Serialize>(value: &T) -> String {
        sonic_rs::to_string_pretty(value).unwrap_or_default()
    }

    #[cfg(target_arch = "wasm32")]
    fn to_pretty<T: Serialize>(value: &T) -> String {
        serde_json::to_string_pretty(value).unwrap_or_default()
    }

    /// Pretty-prints a [`ConfigValue`] as JSON with two-space indentation while
    /// preserving [`ConfigValue::Object`] key order.
    pub fn dump_json(value: &ConfigValue) -> String {
        to_pretty(&JsonValue(value))
    }

    /// Pretty-prints a slice of [`ConfigValue`] items as a JSON array with two-space
    /// indentation without cloning into a temporary [`ConfigValue::Array`].
    pub fn dump_json_array(items: &[ConfigValue]) -> String {
        to_pretty(&JsonArray(items))
    }
}
