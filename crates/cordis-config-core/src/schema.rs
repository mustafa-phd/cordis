//! Declarative runtime configuration schemas for [`ConfigValue`].
//!
//! Validates [`ConfigValue`] trees directly with JSON-path diagnostics (e.g.
//! `$.retry.backoffFactor`) and derives [`Serialize`]/[`Deserialize`] for
//! compact binary `postcard` transport across native and WASM boundaries.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

/// Declarative description of an accepted [`ConfigValue`] shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    /// Accepts any value.
    Any,
    /// Accepts only [`ConfigValue::Null`].
    Null,
    /// Accepts only [`ConfigValue::Bool`].
    Boolean,
    /// Accepts [`ConfigValue::Int`] or finite [`ConfigValue::Float`] with optional bounds.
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
    /// Accepts [`ConfigValue::String`] with optional length bounds and enumerated allowed values.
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
    /// Accepts a homogeneous [`ConfigValue::Array`].
    Array {
        /// Schema applied to each array element.
        items: Box<SchemaType>,
        /// Maximum allowed number of items.
        #[serde(default)]
        max_items: Option<usize>,
    },
    /// Accepts a [`ConfigValue::Object`] with named fields.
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
    /// Accepts [`ConfigValue::Null`] or a value matching `inner`.
    Optional {
        /// Inner schema validated when the value is not `Null`.
        inner: Box<SchemaType>,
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
    /// Validates `value` against this schema starting at root path `"$"`.
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
        self.check(value, "$")
    }

    /// Validates `value` against this schema starting at a custom JSON path prefix.
    pub fn validate_at(&self, value: &ConfigValue, path: &str) -> Result<(), SchemaError> {
        self.check(value, path)
    }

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
        }
    }

    fn check(&self, value: &ConfigValue, path: &str) -> Result<(), SchemaError> {
        let fail = |message: String| {
            Err(SchemaError {
                path: path.to_owned(),
                message,
            })
        };
        match (self, value) {
            (SchemaType::Any, _) => Ok(()),
            (SchemaType::Null, ConfigValue::Null) => Ok(()),
            (SchemaType::Boolean, ConfigValue::Bool(_)) => Ok(()),
            (SchemaType::Number { min, max, .. }, ConfigValue::Int(i)) => {
                let n = *i as f64;
                if let Some(min) = min {
                    if n < *min {
                        return fail(format!("{i} is below the minimum {min}"));
                    }
                }
                if let Some(max) = max {
                    if n > *max {
                        return fail(format!("{i} is above the maximum {max}"));
                    }
                }
                Ok(())
            }
            (SchemaType::Number { min, max, integer }, ConfigValue::Float(n)) => {
                if !n.is_finite() {
                    return fail(format!("expected finite number, got {n}"));
                }
                if *integer && n.fract() != 0.0 {
                    return fail(format!("expected integer, got {n}"));
                }
                if let Some(min) = min {
                    if n < min {
                        return fail(format!("{n} is below the minimum {min}"));
                    }
                }
                if let Some(max) = max {
                    if n > max {
                        return fail(format!("{n} is above the maximum {max}"));
                    }
                }
                Ok(())
            }
            (
                SchemaType::String {
                    min_len,
                    max_len,
                    one_of,
                },
                ConfigValue::String(s),
            ) => {
                let len = s.chars().count();
                if let Some(min) = min_len {
                    if len < *min {
                        return fail(format!("string shorter than {min} chars"));
                    }
                }
                if let Some(max) = max_len {
                    if len > *max {
                        return fail(format!("string longer than {max} chars"));
                    }
                }
                if let Some(allowed) = one_of {
                    if !allowed.iter().any(|a| a == s) {
                        return fail(format!("value must be one of {allowed:?}"));
                    }
                }
                Ok(())
            }
            (SchemaType::Array { items, max_items }, ConfigValue::Array(a)) => {
                if let Some(max) = max_items {
                    if a.len() > *max {
                        return fail(format!("more than {max} items"));
                    }
                }
                for (i, v) in a.iter().enumerate() {
                    items.check(v, &format!("{path}[{i}]"))?;
                }
                Ok(())
            }
            (SchemaType::Object { fields, strict }, ConfigValue::Object(entries)) => {
                for (key, field) in fields {
                    match entries.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
                        Some(v) => field.schema.check(v, &format!("{path}.{key}"))?,
                        None if field.required => {
                            return fail(format!("missing required field \"{key}\""));
                        }
                        None => {}
                    }
                }
                if *strict {
                    if let Some((unknown, _)) =
                        entries.iter().find(|(k, _)| !fields.contains_key(k))
                    {
                        return fail(format!("unknown field \"{unknown}\""));
                    }
                }
                Ok(())
            }
            (SchemaType::Union { variants }, v) => {
                if variants.iter().any(|s| s.check(v, path).is_ok()) {
                    Ok(())
                } else {
                    fail(format!("no union variant matched a {}", v.kind()))
                }
            }
            (SchemaType::Optional { .. }, ConfigValue::Null) => Ok(()),
            (SchemaType::Optional { inner }, v) => inner.check(v, path),
            (expected, got) => fail(format!("expected {}, got {}", expected.name(), got.kind())),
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

/// Types that can describe their own [`ConfigValue`] shape.
pub trait Schema {
    /// Returns the [`SchemaType`] describing this type.
    fn schema() -> SchemaType;
}

impl Schema for () {
    fn schema() -> SchemaType {
        SchemaType::Union {
            variants: vec![
                SchemaType::Null,
                SchemaType::Object {
                    fields: BTreeMap::new(),
                    strict: true,
                },
            ],
        }
    }
}

impl Schema for bool {
    fn schema() -> SchemaType {
        SchemaType::Boolean
    }
}

impl Schema for String {
    fn schema() -> SchemaType {
        SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: None,
        }
    }
}

impl Schema for f32 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for f64 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for ConfigValue {
    fn schema() -> SchemaType {
        SchemaType::Any
    }
}

impl<T: Schema> Schema for Option<T> {
    fn schema() -> SchemaType {
        SchemaType::Optional {
            inner: Box::new(T::schema()),
        }
    }
}

impl<T: Schema> Schema for Vec<T> {
    fn schema() -> SchemaType {
        SchemaType::Array {
            items: Box::new(T::schema()),
            max_items: None,
        }
    }
}

impl<T: Schema> Schema for BTreeMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Object {
            fields: BTreeMap::new(),
            strict: false,
        }
    }
}

impl<T: Schema> Schema for HashMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Object {
            fields: BTreeMap::new(),
            strict: false,
        }
    }
}

macro_rules! int_schema {
    ($($t:ty),* $(,)?) => {$(
        impl Schema for $t {
            fn schema() -> SchemaType {
                SchemaType::Number {
                    min: Some(<$t>::MIN as f64),
                    max: Some(<$t>::MAX as f64),
                    integer: true,
                }
            }
        }
    )*};
}

int_schema!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_wire, encode_wire};

    #[test]
    fn validates_primitives_and_null() {
        assert!(SchemaType::Any.validate(&ConfigValue::Null).is_ok());
        assert!(SchemaType::Any.validate(&ConfigValue::Opaque(7)).is_ok());

        assert!(SchemaType::Null.validate(&ConfigValue::Null).is_ok());
        let err = SchemaType::Null
            .validate(&ConfigValue::Bool(true))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert_eq!(err.message, "expected null, got boolean");

        assert!(SchemaType::Boolean
            .validate(&ConfigValue::Bool(false))
            .is_ok());
        let err = SchemaType::Boolean
            .validate(&ConfigValue::String("true".into()))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert_eq!(err.message, "expected boolean, got string");
    }

    #[test]
    fn validates_number_bounds_integer_and_finite() {
        let int_schema = SchemaType::Number {
            min: Some(0.0),
            max: Some(100.0),
            integer: true,
        };
        assert!(int_schema.validate(&ConfigValue::Int(0)).is_ok());
        assert!(int_schema.validate(&ConfigValue::Int(100)).is_ok());
        assert!(int_schema.validate(&ConfigValue::Float(42.0)).is_ok());

        let err = int_schema.validate(&ConfigValue::Int(-1)).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("below the minimum"));

        let err = int_schema.validate(&ConfigValue::Int(101)).unwrap_err();
        assert!(err.message.contains("above the maximum"));

        let err = int_schema.validate(&ConfigValue::Float(1.5)).unwrap_err();
        assert!(err.message.contains("expected integer"));

        let err = int_schema
            .validate(&ConfigValue::Float(f64::NAN))
            .unwrap_err();
        assert!(err.message.contains("finite"));

        let err = int_schema
            .validate(&ConfigValue::Float(f64::INFINITY))
            .unwrap_err();
        assert!(err.message.contains("finite"));
    }

    #[test]
    fn validates_string_constraints() {
        let s_schema = SchemaType::String {
            min_len: Some(2),
            max_len: Some(5),
            one_of: Some(vec!["dev".into(), "prod".into()]),
        };
        assert!(s_schema
            .validate(&ConfigValue::String("dev".into()))
            .is_ok());
        assert!(s_schema
            .validate(&ConfigValue::String("prod".into()))
            .is_ok());

        let err = s_schema
            .validate(&ConfigValue::String("a".into()))
            .unwrap_err();
        assert!(err.message.contains("shorter than 2"));

        let err = s_schema
            .validate(&ConfigValue::String("staging".into()))
            .unwrap_err();
        assert!(err.message.contains("longer than 5"));

        let err = s_schema
            .validate(&ConfigValue::String("test".into()))
            .unwrap_err();
        assert!(err.message.contains("must be one of"));
    }

    #[test]
    fn validates_array_and_element_paths() {
        let arr_schema = SchemaType::Array {
            items: Box::new(SchemaType::String {
                min_len: Some(1),
                max_len: None,
                one_of: None,
            }),
            max_items: Some(2),
        };
        assert!(arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::String("b".into()),
            ]))
            .is_ok());

        let err = arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::Int(123),
            ]))
            .unwrap_err();
        assert_eq!(err.path, "$[1]");
        assert_eq!(err.message, "expected string, got number");

        let err = arr_schema
            .validate(&ConfigValue::Array(vec![
                ConfigValue::String("a".into()),
                ConfigValue::String("b".into()),
                ConfigValue::String("c".into()),
            ]))
            .unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("more than 2 items"));
    }

    #[test]
    fn validates_nested_object_strict_and_lenient_paths() {
        let retry_schema = SchemaType::object()
            .documented(
                "backoffFactor",
                SchemaType::Number {
                    min: Some(1.0),
                    max: None,
                    integer: false,
                },
                false,
                "Exponential backoff multiplier",
            )
            .build();
        let root_schema = SchemaType::object()
            .field("timeout", u64::schema(), true)
            .field(
                "retry",
                SchemaType::Optional {
                    inner: Box::new(retry_schema),
                },
                false,
            )
            .build();

        let valid = ConfigValue::Object(vec![
            ("timeout".into(), ConfigValue::Int(3000)),
            (
                "retry".into(),
                ConfigValue::Object(vec![("backoffFactor".into(), ConfigValue::Float(2.0))]),
            ),
        ]);
        assert!(root_schema.validate(&valid).is_ok());

        // Null optional passes
        let null_retry = ConfigValue::Object(vec![
            ("timeout".into(), ConfigValue::Int(100)),
            ("retry".into(), ConfigValue::Null),
        ]);
        assert!(root_schema.validate(&null_retry).is_ok());

        // Deep path diagnostic
        let bad_backoff = ConfigValue::Object(vec![
            ("timeout".into(), ConfigValue::Int(3000)),
            (
                "retry".into(),
                ConfigValue::Object(vec![("backoffFactor".into(), ConfigValue::Float(0.5))]),
            ),
        ]);
        let err = root_schema.validate(&bad_backoff).unwrap_err();
        assert_eq!(err.path, "$.retry.backoffFactor");
        assert_eq!(
            err.to_string(),
            "$.retry.backoffFactor: 0.5 is below the minimum 1"
        );

        // Missing required field
        let missing_req = ConfigValue::Object(vec![]);
        let err = root_schema.validate(&missing_req).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("missing required field \"timeout\""));

        // Unknown field rejected in strict mode
        let unknown_field = ConfigValue::Object(vec![
            ("timeout".into(), ConfigValue::Int(100)),
            ("extra".into(), ConfigValue::Bool(true)),
        ]);
        let err = root_schema.validate(&unknown_field).unwrap_err();
        assert_eq!(err.path, "$");
        assert!(err.message.contains("unknown field \"extra\""));

        // Unknown field accepted in lenient mode
        let lenient = SchemaType::object()
            .field("timeout", u64::schema(), false)
            .lenient()
            .build();
        assert!(lenient.validate(&unknown_field).is_ok());
    }

    #[test]
    fn validates_union_and_optional() {
        let union = SchemaType::Union {
            variants: vec![
                SchemaType::Boolean,
                SchemaType::String {
                    min_len: None,
                    max_len: None,
                    one_of: None,
                },
            ],
        };
        assert!(union.validate(&ConfigValue::Bool(true)).is_ok());
        assert!(union.validate(&ConfigValue::String("auto".into())).is_ok());
        let err = union.validate(&ConfigValue::Int(42)).unwrap_err();
        assert_eq!(err.path, "$");
        assert_eq!(err.message, "no union variant matched a number");

        let opt = Option::<bool>::schema();
        assert!(opt.validate(&ConfigValue::Null).is_ok());
        assert!(opt.validate(&ConfigValue::Bool(false)).is_ok());
        assert!(opt.validate(&ConfigValue::Int(1)).is_err());
    }

    #[test]
    fn schema_type_round_trips_through_postcard() {
        let schema = SchemaType::object()
            .documented(
                "mode",
                SchemaType::String {
                    min_len: Some(1),
                    max_len: Some(16),
                    one_of: Some(vec!["dev".into(), "prod".into()]),
                },
                true,
                "Runtime mode",
            )
            .field(
                "retry",
                SchemaType::Optional {
                    inner: Box::new(
                        SchemaType::object()
                            .field("maxRetries", u32::schema(), false)
                            .field(
                                "backoffFactor",
                                SchemaType::Number {
                                    min: Some(1.0),
                                    max: None,
                                    integer: false,
                                },
                                false,
                            )
                            .field(
                                "tags",
                                SchemaType::Array {
                                    items: Box::new(String::schema()),
                                    max_items: Some(8),
                                },
                                false,
                            )
                            .lenient()
                            .build(),
                    ),
                },
                false,
            )
            .field(
                "flag",
                SchemaType::Union {
                    variants: vec![SchemaType::Null, SchemaType::Boolean, SchemaType::Any],
                },
                false,
            )
            .build();

        let bytes = encode_wire(&schema).expect("encode schema with postcard");
        let decoded: SchemaType = decode_wire(&bytes).expect("decode schema with postcard");
        assert_eq!(decoded, schema);
    }
}
