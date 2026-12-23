//! Shared `postcard` wire DTO types for the allowlisted `env` host service.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Request to read a single allowlisted environment variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvGetRequest {
    /// Environment variable name.
    pub key: String,
}

/// Response containing the environment variable value if set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvGetResponse {
    /// Variable value if present in the host environment.
    pub value: Option<String>,
}

/// Response listing all allowlisted environment variable names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvListResponse {
    /// Sorted list of allowlisted environment variable keys.
    pub keys: Vec<String>,
}
