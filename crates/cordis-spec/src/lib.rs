#![forbid(unsafe_code)]

macro_rules! fns { ($($i:item)+) => { $($i)+ }; }

mod eval;
pub mod schema;
pub mod value;

pub use eval::SchemaError;
pub use schema::{ArrayBuilder, Field, ObjectBuilder, SchemaType};
pub use value::{ConfigObject, ConfigValue, PathSegment, cmp_i64_f64, deep_equal};
