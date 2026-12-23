macro_rules! spec_methods {
  () => {};
  ($(#[$a:meta])* $vis:vis fn $name:ident $([$($g:tt)+])? ($($args:tt)*) $(-> $ret:ty)? $body:block $($rest:tt)*) => {
    $(#[$a])* $vis fn $name $(<$($g)+>)? ($($args)*) $(-> $ret)? $body
    spec_methods!($($rest)*);
  };
}

pub mod schema;
pub mod serde_bridge;
pub mod value;

pub use schema::{CompiledSchema, Field, ObjectBuilder, ResolveError, Schema, SchemaError, SchemaType};
pub use serde_bridge::{ConfigSerdeError, from_config_value, from_config_value_ref, to_config_value};
pub use value::{ConfigObject, ConfigValue, PathSegment, deep_equal};
