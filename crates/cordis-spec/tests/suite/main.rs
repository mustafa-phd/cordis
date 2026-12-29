#![forbid(unsafe_code)]

#[macro_use]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;

mod json_schema_import;
mod schema;
mod unevaluated;
mod value;
