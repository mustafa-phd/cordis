use std::{fmt, iter};

use serde::de::value::{MapAccessDeserializer, MapDeserializer, SeqDeserializer};
use serde::de::{self, Deserializer, IntoDeserializer};

use crate::value::ConfigValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigExtractError {
    path: String,
    message: String,
}

impl ConfigExtractError {
    pub(crate) fn new(m: impl Into<String>) -> Self {
        Self {
            path: "$".into(),
            message: m.into(),
        }
    }
    pub(crate) fn missing_key(key: &str) -> Self {
        Self::new(format!("missing required key `{key}`")).with_key(key)
    }
    pub(crate) fn with_key(mut self, key: &str) -> Self {
        let simple = key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        let seg = if simple {
            format!(".{key}")
        } else {
            format!("[\"{}\"]", key.replace('\\', "\\\\").replace('"', "\\\""))
        };
        self.path.insert_str(1, &seg);
        self
    }
    pub fn message(&self) -> &str {
        &self.message
    }
    pub fn format_path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for ConfigExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}
impl std::error::Error for ConfigExtractError {}
impl de::Error for ConfigExtractError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

type Err = ConfigExtractError;

pub(crate) fn peel(mut v: &ConfigValue) -> &ConfigValue {
    while let ConfigValue::RawValue(i) = v {
        v = i;
    }
    v
}

pub(crate) enum De<'de> {
    Val(&'de ConfigValue),
    Obj(&'de [(String, ConfigValue)]),
}

impl<'de> IntoDeserializer<'de, Err> for De<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for De<'de> {
    type Error = Err;

    fn deserialize_any<V: de::Visitor<'de>>(self, vis: V) -> Result<V::Value, Err> {
        use ConfigValue as V;
        match self {
            Self::Obj(e) => vis.visit_map(MapDeserializer::new(
                e.iter().map(|(k, v)| (k.as_str(), Self::Val(v))),
            )),
            Self::Val(v) => match peel(v) {
                V::Null => vis.visit_unit(),
                V::Bool(b) => vis.visit_bool(*b),
                V::Int(i) => vis.visit_i64(*i),
                V::Float(f) if f.is_finite() => vis.visit_f64(*f),
                V::Float(f) => Err(Err::new(format!("non-finite float `{f}`"))),
                V::String(s) => vis.visit_borrowed_str(s),
                V::Array(a) => vis.visit_seq(SeqDeserializer::new(a.iter().map(Self::Val))),
                V::Object(o) => Self::Obj(o).deserialize_any(vis),
                V::JsExpr(_) => Err(Err::new("unsupported js_expr")),
                V::Opaque(_) => Err(Err::new("unsupported opaque")),
                V::RawValue(_) => unreachable!(),
            },
        }
    }

    fn deserialize_option<V: de::Visitor<'de>>(self, vis: V) -> Result<V::Value, Err> {
        if matches!(self, Self::Val(v) if matches!(peel(v), ConfigValue::Null)) {
            vis.visit_none()
        } else {
            vis.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        vis: V,
    ) -> Result<V::Value, Err> {
        vis.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        n: &'static str,
        vs: &'static [&'static str],
        vis: V,
    ) -> Result<V::Value, Err> {
        match self {
            Self::Val(v) => match peel(v) {
                ConfigValue::String(s) => vis.visit_enum(s.as_str().into_deserializer()),
                ConfigValue::Object(o) => Self::Obj(o).deserialize_enum(n, vs, vis),
                _ => self.deserialize_any(vis),
            },
            Self::Obj([(k, v)]) => vis.visit_enum(MapAccessDeserializer::new(
                MapDeserializer::new(iter::once((k.as_str(), Self::Val(v)))),
            )),
            Self::Obj(e) => Err(de::Error::invalid_length(
                e.len(),
                &"externally tagged enum object",
            )),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct
        identifier ignored_any
    }
}
