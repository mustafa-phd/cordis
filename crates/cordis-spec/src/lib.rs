#![forbid(unsafe_code)]

pub mod extract;
pub mod schema;
pub mod value;

pub use extract::ConfigExtractError;
pub use json::{dump_json, dump_json_array};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{ConfigObject, ConfigValue, GROUP_NAME, PathSegment, deep_equal};
pub use wire::{decode_wire, encode_wire};

use serde::ser::{self, Serialize, SerializeMap, SerializeSeq, Serializer};

pub(crate) enum Ser<'a> {
    Val(&'a ConfigValue, bool),
    Obj(&'a ConfigObject, bool),
    Arr(&'a [ConfigValue], bool),
}

impl Serialize for Ser<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use ConfigValue as V;
        match *self {
            Self::Obj(obj, strict) => {
                let mut m = s.serialize_map(Some(obj.len()))?;
                for (k, v) in obj {
                    m.serialize_entry(k, &Self::Val(v, strict))?;
                }
                m.end()
            }
            Self::Arr(items, strict) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self::Val(item, strict))?;
                }
                seq.end()
            }
            Self::Val(mut v, strict) => {
                if strict {
                    while let V::RawValue(inner) = v {
                        v = inner;
                    }
                }
                match v {
                    V::Null => s.serialize_unit(),
                    V::Bool(b) => s.serialize_bool(*b),
                    V::Int(i) => s.serialize_i64(*i),
                    V::Float(f) if f.is_finite() => s.serialize_f64(*f),
                    V::Float(f) if strict => {
                        Err(ser::Error::custom(format!("non-finite float `{f}`")))
                    }
                    V::Float(_) => s.serialize_unit(),
                    V::String(st) => s.serialize_str(st),
                    V::Array(items) => Self::Arr(items, strict).serialize(s),
                    V::Object(obj) => Self::Obj(obj, strict).serialize(s),
                    V::JsExpr(_) if strict => Err(ser::Error::custom("unsupported js_expr")),
                    V::JsExpr(e) => ser_one(s, "__jsExpr", e),
                    V::RawValue(i) => ser_one(s, "__rawValue", &Self::Val(i, false)),
                    V::Opaque(_) if strict => Err(ser::Error::custom("unsupported opaque")),
                    V::Opaque(id) => s.serialize_u64(*id),
                }
            }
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
        to_string_pretty(&Ser::Val(value, false)).unwrap_or_default()
    }
    pub fn dump_json_array(items: &[ConfigValue]) -> String {
        to_string_pretty(&Ser::Arr(items, false)).unwrap_or_default()
    }
}
