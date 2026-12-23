#![forbid(unsafe_code)]

pub mod schema;
pub mod value;

pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
