//! Declarative runtime configuration schemas for [`crate::value::ConfigValue`].
//!
//! Validates [`crate::value::ConfigValue`] trees directly with JSON-path diagnostics (e.g.
//! `$.retry.backoffFactor`) and derives [`serde::Serialize`]/[`serde::Deserialize`] for
//! compact binary `postcard` transport across native and WASM boundaries.

#[cfg(test)]
mod tests;
mod traits;
mod types;
mod validate;

pub use traits::Schema;
pub use types::{Field, ObjectBuilder, SchemaError, SchemaType};
