//! Zero-dependency, zero-regex route request/response schema definitions and
//! pre-handler validation with scalar coercion for `cordis-server`.
//!
//! All schema descriptor types (`SchemaType`, `ResponseSchema`, `RouteSchema`)
//! are `wasm32-unknown-unknown` compatible and serialize cleanly with both binary
//! `postcard` and JSON.

mod compile;
mod types;
mod validate;

#[cfg(test)]
mod tests;

pub use compile::CompiledRouteSchema;
pub use types::{ResponseSchema, RouteSchema, SchemaType};
