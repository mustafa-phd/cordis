#![forbid(unsafe_code)]

pub mod extract;
pub mod schema;
pub mod value;

pub use extract::ConfigExtractError;
pub use json::{dump_json, dump_json_array};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{ConfigObject, ConfigValue, GROUP_NAME, PathSegment, deep_equal};
pub use wire::{decode_wire, encode_wire};

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

pub(crate) enum Ser<'a> {
    Val(&'a ConfigValue),
    Arr(&'a [ConfigValue]),
}

impl Serialize for Ser<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use ConfigValue as V;
        match *self {
            Self::Arr(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                items
                    .iter()
                    .try_for_each(|x| seq.serialize_element(&Self::Val(x)))?;
                seq.end()
            }
            Self::Val(v) => match v {
                V::Null => s.serialize_unit(),
                V::Bool(b) => s.serialize_bool(*b),
                V::Int(i) => s.serialize_i64(*i),
                V::Float(f) if f.is_finite() => s.serialize_f64(*f),
                V::Float(_) => s.serialize_unit(),
                V::String(st) => s.serialize_str(st),
                V::Array(items) => Self::Arr(items).serialize(s),
                V::Object(obj) => {
                    let mut m = s.serialize_map(Some(obj.len()))?;
                    obj.iter()
                        .try_for_each(|(k, v)| m.serialize_entry(k, &Self::Val(v)))?;
                    m.end()
                }
                V::JsExpr(e) => ser_one(s, "__jsExpr", e),
                V::RawValue(i) => ser_one(s, "__rawValue", &Self::Val(i)),
                V::Opaque(id) => s.serialize_u64(*id),
            },
        }
    }
}

fn ser_one<S: Serializer, V: Serialize>(s: S, k: &str, v: &V) -> Result<S::Ok, S::Error> {
    let mut m = s.serialize_map(Some(1))?;
    m.serialize_entry(k, v)?;
    m.end()
}

pub mod wire {
    use serde::{Serialize, de::DeserializeOwned};
    pub fn encode_wire<T: Serialize>(v: &T) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(v)
    }
    pub fn decode_wire<T: DeserializeOwned>(b: &[u8]) -> Result<T, postcard::Error> {
        postcard::from_bytes(b)
    }
}

pub mod json {
    use crate::{ConfigValue, Ser};
    #[cfg(target_arch = "wasm32")]
    use serde_json::to_string_pretty;
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::to_string_pretty;
    pub fn dump_json(value: &ConfigValue) -> String {
        to_string_pretty(&Ser::Val(value)).unwrap_or_default()
    }
    pub fn dump_json_array(items: &[ConfigValue]) -> String {
        to_string_pretty(&Ser::Arr(items)).unwrap_or_default()
    }
}
