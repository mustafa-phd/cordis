use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Declarative description of an accepted [`crate::value::ConfigValue`] shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    /// Accepts any value.
    Any,
    /// Accepts only [`crate::value::ConfigValue::Null`].
    Null,
    /// Accepts only [`crate::value::ConfigValue::Bool`].
    Boolean,
    /// Accepts [`crate::value::ConfigValue::Int`] or finite [`crate::value::ConfigValue::Float`] with optional bounds.
    Number {
        /// Inclusive minimum.
        #[serde(default)]
        min: Option<f64>,
        /// Inclusive maximum.
        #[serde(default)]
        max: Option<f64>,
        /// Reject fractional values when `true`.
        #[serde(default)]
        integer: bool,
    },
    /// Accepts [`crate::value::ConfigValue::String`] with optional length bounds and enumerated allowed values.
    String {
        /// Minimum length in Unicode scalar values (`chars().count()`).
        #[serde(default)]
        min_len: Option<usize>,
        /// Maximum length in Unicode scalar values (`chars().count()`).
        #[serde(default)]
        max_len: Option<usize>,
        /// Enumerated allowed string values.
        #[serde(default)]
        one_of: Option<Vec<std::string::String>>,
    },
    /// Accepts a homogeneous [`crate::value::ConfigValue::Array`].
    Array {
        /// Schema applied to each array element.
        items: Box<SchemaType>,
        /// Maximum allowed number of items.
        #[serde(default)]
        max_items: Option<usize>,
    },
    /// Accepts a [`crate::value::ConfigValue::Object`] with named fields.
    Object {
        /// Named field schemas.
        #[serde(default)]
        fields: BTreeMap<std::string::String, Field>,
        /// Reject unknown fields when `true` (default: `true`).
        #[serde(default = "default_true")]
        strict: bool,
    },
    /// Accepts a value matching any candidate variant.
    Union {
        /// Candidate schemas tried in order.
        variants: Vec<SchemaType>,
    },
    /// Accepts [`crate::value::ConfigValue::Null`] or a value matching `inner`.
    Optional {
        /// Inner schema validated when the value is not `Null`.
        inner: Box<SchemaType>,
    },
    /// Accepts a [`crate::value::ConfigValue::Object`] whose values all satisfy `values`.
    Map {
        /// Schema applied to every map value.
        values: Box<SchemaType>,
    },
}

fn default_true() -> bool {
    true
}

/// One named member of a [`SchemaType::Object`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// Member schema.
    pub schema: SchemaType,
    /// Whether the member must be present on the object.
    #[serde(default)]
    pub required: bool,
    /// Human-readable documentation for tooling.
    #[serde(default)]
    pub description: Option<String>,
}

/// A validation failure carrying the JSON path that caused it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    /// JSON path such as `$.retry.backoffFactor` or `$.items[0]`.
    pub path: String,
    /// Human-readable validation failure reason.
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SchemaError {}

impl SchemaType {
    /// Starts building a [`SchemaType::Object`] with `strict = true` by default.
    pub fn object() -> ObjectBuilder {
        ObjectBuilder {
            fields: BTreeMap::new(),
            strict: true,
        }
    }

    /// Human-readable schema type name for diagnostics.
    pub fn name(&self) -> &'static str {
        match self {
            SchemaType::Any => "any",
            SchemaType::Null => "null",
            SchemaType::Boolean => "boolean",
            SchemaType::Number { .. } => "number",
            SchemaType::String { .. } => "string",
            SchemaType::Array { .. } => "array",
            SchemaType::Object { .. } => "object",
            SchemaType::Union { .. } => "union",
            SchemaType::Optional { .. } => "optional",
            SchemaType::Map { .. } => "map",
        }
    }
}

/// Fluent builder for [`SchemaType::Object`].
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    fields: BTreeMap<String, Field>,
    strict: bool,
}

impl ObjectBuilder {
    /// Adds a named field to the object schema.
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: None,
            },
        );
        self
    }

    /// Adds a documented named field to the object schema.
    pub fn documented(
        mut self,
        name: &str,
        schema: SchemaType,
        required: bool,
        description: &str,
    ) -> Self {
        self.fields.insert(
            name.to_owned(),
            Field {
                schema,
                required,
                description: Some(description.to_owned()),
            },
        );
        self
    }

    /// Allows unknown fields on the object (`strict = false`).
    pub fn lenient(mut self) -> Self {
        self.strict = false;
        self
    }

    /// Finishes building the [`SchemaType::Object`].
    pub fn build(self) -> SchemaType {
        SchemaType::Object {
            fields: self.fields,
            strict: self.strict,
        }
    }
}
