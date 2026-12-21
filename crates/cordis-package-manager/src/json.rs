//! Zero-dependency RFC 8259 JSON string escaping/unescaping, [`ManifestValue`](crate::manifest::ManifestValue)
//! parser, and native `serde::Deserializer` with zero-allocation field skipping.

#[cfg(not(target_arch = "wasm32"))]
mod de;
mod error;
mod parser;
mod string;

#[cfg(test)]
mod tests;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use de::from_str;
pub use error::JsonError;
pub(crate) use parser::parse_manifest_value;
pub(crate) use string::{unescape_json_str_inner, write_escaped_string};
