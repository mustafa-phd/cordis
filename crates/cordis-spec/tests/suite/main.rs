#![forbid(unsafe_code)]

#[macro_use]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;

mod differential_schema;
mod discriminated_unions;
mod schema;
mod value;
