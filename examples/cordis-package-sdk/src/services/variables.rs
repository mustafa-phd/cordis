//! Shared `postcard` wire DTO types for the per-plugin `variables` host service.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Request to read a scoped runtime variable (`variables::get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableGetRequest {
    /// Variable name.
    pub key: String,
}

/// Response returned by `variables::get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableGetResponse {
    /// Variable value if present.
    pub value: Option<String>,
}

/// Response returned by `variables::list_keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableListKeysResponse {
    /// Sorted list of variable keys permitted for the calling plugin.
    pub keys: Vec<String>,
}
