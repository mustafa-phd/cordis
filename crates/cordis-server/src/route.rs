//! Native zero-dependency, zero-regex route pattern compilation and indexing for `cordis-server`.
//!
//! Supports portable `path-to-regexp` v8 semantics:
//! - Literal text and backslash escapes (`\x`)
//! - Named parameters (`:param`, `:"param"`)
//! - Wildcard parameters (`*wildcard`, `*"wildcard"`)
//! - Nested optional groups (`{...}`) with bounded branch expansion (`MAX_COMBINATIONS = 256`)
//! - Optional trailing slashes and case-sensitive intercept prefix stripping
//! - Case-insensitive route path matching
//! - `decode_uri_component` parameter decoding and `is_encoded` path validation
//! - O(1) static `HashMap` + O(segments) segment radix trie + zero-regex intra-segment fallback via [`RouteIndex`]

mod matcher;
mod radix;
mod types;

pub use radix::RouteIndex;
#[doc(hidden)]
pub use types::MAX_GROUP_DEPTH;
pub use types::{
    CompiledRoute, MAX_COMBINATIONS, RouteMatch, RouteParams, RoutePath, decode_uri_component,
    is_encoded,
};
