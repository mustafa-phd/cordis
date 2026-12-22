mod config;
pub(crate) mod engine;
mod error;
pub(crate) mod trie;

pub use config::{DEFAULT_REDACT_CENSOR, DEFAULT_REDACT_MAX_DEPTH, RedactConfig, merge_bindings};
pub use engine::{
    redact_map, redact_message, redact_message_postcard, redact_value, redact_value_postcard,
};
pub(crate) use engine::{
    redact_map_cow, redact_message_compiled, redact_value_compiled, redact_value_cow,
};
pub(crate) use error::redact_error_cow;
pub(crate) use trie::{ActiveNodes, CompiledRedact};
