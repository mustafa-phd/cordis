#![forbid(unsafe_code)]

pub mod schema;
pub mod serde_bridge;
pub mod value;

pub use schema::{Field, ObjectBuilder, ResolveError, Schema, SchemaError, SchemaType};
pub use serde_bridge::{ConfigSerdeError, from_config_value, from_config_value_ref, to_config_value};
pub use value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
