use serde::{Deserialize, Serialize};

/// The component name that identifies a group declaration entry.
pub const GROUP_NAME: &str = "@cordisjs/group";

/// A segment in a configuration path (object key or array index).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

impl PathSegment {
    pub fn as_str_key(&self) -> String {
        match self {
            PathSegment::Key(k) => k.clone(),
            PathSegment::Index(i) => i.to_string(),
        }
    }
}

/// 1-based source location (columns in UTF-16 code units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
}

/// A structured warning emitted during patching, journaling, or isolation planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
    pub format: String,
    pub args: Vec<String>,
}

impl DiagnosticWarning {
    pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            format: format.into(),
            args,
        }
    }
}

/// Core serializable configuration value used across YAML/JSON AST, journaling,
/// patching, group diffing, and the WASM/postcard host boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ConfigValue>),
    /// Ordered key-value pairs so serialization round-trips preserve key order.
    Object(Vec<(String, ConfigValue)>),
    /// YAML `!!js` expression node (`{ __jsExpr: string }`).
    JsExpr(String),
    /// YAML `!!raw` literal wrapper (`{ __rawValue: value }`).
    RawValue(Box<ConfigValue>),
    /// Ephemeral opaque handle for non-JSON JS host values (functions, symbols, etc.).
    Opaque(u64),
}

impl PartialEq for ConfigValue {
    fn eq(&self, other: &Self) -> bool {
        deep_equal(self, other)
    }
}

impl ConfigValue {
    /// Returns a human-readable type name for schema validation diagnostics.
    pub fn kind(&self) -> &'static str {
        match self {
            ConfigValue::Null => "null",
            ConfigValue::Bool(_) => "boolean",
            ConfigValue::Int(_) | ConfigValue::Float(_) => "number",
            ConfigValue::String(_) => "string",
            ConfigValue::Array(_) => "array",
            ConfigValue::Object(_) => "object",
            ConfigValue::JsExpr(_) => "js_expr",
            ConfigValue::RawValue(_) => "raw_value",
            ConfigValue::Opaque(_) => "opaque",
        }
    }

    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> {
        match self {
            ConfigValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, ConfigValue)>> {
        match self {
            ConfigValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[ConfigValue]> {
        match self {
            ConfigValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        match self {
            ConfigValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            ConfigValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.as_object_mut()?
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
        let key = key.into();
        if let Some(entries) = self.as_object_mut() {
            if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                *existing = value;
            } else {
                entries.push((key, value));
            }
        }
    }

    pub fn remove_field(&mut self, key: &str) -> Option<ConfigValue> {
        let entries = self.as_object_mut()?;
        let pos = entries.iter().position(|(k, _)| k == key)?;
        Some(entries.remove(pos).1)
    }

    pub fn has_field(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Returns the `id` field of a spec object if it is a non-empty string.
    pub fn spec_id(&self) -> Option<&str> {
        self.get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// Returns the `name` field of a spec object if it is a string.
    pub fn spec_name(&self) -> Option<&str> {
        self.get("name").and_then(|v| v.as_str())
    }

    /// Returns the members slice if this value is a `@cordisjs/group` entry with a `!!raw` array config.
    pub fn group_members(&self) -> Option<&[ConfigValue]> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array(),
            _ => None,
        }
    }

    /// Returns a mutable reference to the members vec if this value is a `@cordisjs/group` entry.
    pub fn group_members_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        if self.spec_name() != Some(GROUP_NAME) {
            return None;
        }
        match self.get_mut("config") {
            Some(ConfigValue::RawValue(inner)) => inner.as_array_mut(),
            _ => None,
        }
    }
}

/// Structural deep equality matching `cosmokit`'s `deepEqual` semantics.
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
    match (a, b) {
        (ConfigValue::Null, ConfigValue::Null) => true,
        (ConfigValue::Bool(x), ConfigValue::Bool(y)) => x == y,
        (ConfigValue::Int(x), ConfigValue::Int(y)) => x == y,
        (ConfigValue::Float(x), ConfigValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                x == y
            }
        }
        (ConfigValue::Int(x), ConfigValue::Float(y))
        | (ConfigValue::Float(y), ConfigValue::Int(x)) => (*x as f64) == *y,
        (ConfigValue::String(x), ConfigValue::String(y)) => x == y,
        (ConfigValue::JsExpr(x), ConfigValue::JsExpr(y)) => x == y,
        (ConfigValue::RawValue(x), ConfigValue::RawValue(y)) => deep_equal(x, y),
        (ConfigValue::Opaque(x), ConfigValue::Opaque(y)) => x == y,
        (ConfigValue::Array(xs), ConfigValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| deep_equal(x, y))
        }
        (ConfigValue::Object(xs), ConfigValue::Object(ys)) => {
            if xs.len() != ys.len() {
                return false;
            }
            xs.iter().all(|(k, v)| {
                ys.iter()
                    .find(|(yk, _)| yk == k)
                    .is_some_and(|(_, yv)| deep_equal(v, yv))
            })
        }
        _ => false,
    }
}
