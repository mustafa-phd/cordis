use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
/// Maximum nesting depth permitted when deserializing [`WireConfigValue`] trees.
pub const MAX_CONFIG_DECODE_DEPTH: usize = 32;
def_enum! { #[doc = "`#![no_std]` + `alloc` configuration value wire-compatible with `cordis_spec::ConfigValue`."] #[derive(Debug, Clone, Default, Serialize, Deserialize)] pub enum WireConfigValue { #[default] Null, Bool(bool), Int(i64), Float(f64), String(String), Array(Vec<WireConfigValue>), Object(Vec<(String, WireConfigValue)>), } }
impl PartialEq for WireConfigValue {
  methods! {
    fn eq(&self, other: &Self) -> bool => match (self, other) {
      (Self::Null, Self::Null) => true,
      (Self::Bool(a), Self::Bool(b)) => a == b,
      (Self::Int(a), Self::Int(b)) => a == b,
      (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
      (Self::String(a), Self::String(b)) => a == b,
      (Self::Array(a), Self::Array(b)) => a == b,
      (Self::Object(a), Self::Object(b)) => a == b,
      _ => false,
    };
  }
}
impl Eq for WireConfigValue {}
macro_rules! define_config_field_type {
  ($($variant:ident => $canon:literal $(, $alias:literal)*;)+) => {
    /// Supported scalar/structural field types in a plugin [`ConfigSchema`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum ConfigFieldType {
      $(
        $(#[serde(alias = $alias)])*
        $variant,
      )+
    }
    impl ConfigFieldType {
      pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        $(
          bail_if!(trimmed.eq_ignore_ascii_case($canon) $(|| trimmed.eq_ignore_ascii_case($alias))*, Some(Self::$variant));
        )+
        None
      }
      methods! { pub const fn as_str(self) -> &'static str => match self { $(Self::$variant => $canon,)+ }; }
    }
  };
}
define_config_field_type! {
  String => "string", "str";
  Int => "int", "integer", "i64";
  Float => "float", "f64";
  Number => "number", "num";
  Bool => "bool", "boolean";
  Array => "array", "list";
  Object => "object", "map";
  Any => "any";
}
/// Per-field type, requirement, secret, and default specification inside [`ConfigSchema`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "V: Deserialize<'de>"))]
pub struct ConfigFieldSchema<V = WireConfigValue> {
  #[serde(rename = "type")]
  pub field_type: ConfigFieldType,
  #[serde(default)]
  pub required: bool,
  #[serde(default)]
  pub secret: bool,
  #[serde(default)]
  pub default: Option<V>,
}
impl<V: PartialEq> Eq for ConfigFieldSchema<V> {}
impl<V> ConfigFieldSchema<V> {
  methods! { pub const fn optional(field_type: ConfigFieldType) -> Self => Self { field_type, required: false, secret: false, default: None }; }
  methods! { pub const fn required(field_type: ConfigFieldType) -> Self => Self { field_type, required: true, secret: false, default: None }; }
  methods! { pub const fn with_secret(mut self, secret: bool) -> Self => { self.secret = secret; self }; }
  methods! { pub fn with_default(mut self, default: V) -> Self => { self.default = Some(default); self }; }
}
/// Declarative typed configuration schema shared across host manifests and `#![no_std]` guest SDK.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "V: Deserialize<'de>"))]
pub struct ConfigSchema<V = WireConfigValue> {
  #[serde(default)]
  pub fields: BTreeMap<String, ConfigFieldSchema<V>>,
  #[serde(default)]
  pub strict: bool,
}
impl<V: PartialEq> Eq for ConfigSchema<V> {}
impl<V> Default for ConfigSchema<V> {
  methods! { fn default() -> Self => Self { fields: BTreeMap::new(), strict: false }; }
}
impl<V> ConfigSchema<V> {
  methods! { pub fn new() -> Self => Self::default(); }
  pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
    self.fields.insert(name.into(), ConfigFieldSchema { field_type, required, secret: false, default: None });
    self
  }
  methods! { pub fn with_strict(mut self, strict: bool) -> Self => { self.strict = strict; self }; }
}
