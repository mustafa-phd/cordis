#![forbid(unsafe_code)]

mod eval;
mod format;
pub mod schema;
pub mod value;

pub use eval::{CompiledSchema, SchemaError, SchemaErrorCode};
pub use schema::{ArrayBuilder, Field, ObjectAdditional, ObjectBuilder, RefinementContext, SchemaKind, SchemaMeta, SchemaType, StringCase, StringFormat, TupleBuilder, TupleRest};
pub use value::{ConfigObject, ConfigValue, PathSegment, cmp_i64_f64, deep_equal};
