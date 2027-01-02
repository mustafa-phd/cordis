#![forbid(unsafe_code)]

#[macro_use]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;

mod any_never_and_fatal;
mod differential_schema;
mod discriminated_unions;
mod json_schema_import;
mod schema;
mod value;
