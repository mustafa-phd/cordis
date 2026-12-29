#![forbid(unsafe_code)]

mod eval;
mod format;
mod json_schema;
pub mod schema;
pub mod value;

pub use eval::{CompiledSchema, SchemaError};
pub use schema::{ArrayBuilder, Field, ObjectAdditional, ObjectBuilder, SchemaKind, SchemaType, StringFormat, TupleBuilder, TupleRest};
pub use value::{ConfigObject, ConfigValue, PathSegment, cmp_i64_f64, deep_equal};
