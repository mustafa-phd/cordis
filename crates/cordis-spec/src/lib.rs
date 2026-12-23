macro_rules! spec_methods {
  () => {};
  ($(#[$a:meta])* $vis:vis fn $name:ident $([$($g:tt)+])? ($($args:tt)*) $(-> $ret:ty)? $body:block $($rest:tt)*) => {
    $(#[$a])* $vis fn $name $(<$($g)+>)? ($($args)*) $(-> $ret)? $body
    spec_methods!($($rest)*);
  };
}

pub mod schema;
pub mod value;

pub use schema::{CompiledSchema, Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
