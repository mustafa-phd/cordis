//! Typed `postcard` client for the per-plugin `variables` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_VARIABLES;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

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

/// Reads a scoped runtime variable by `key`.
#[cfg(feature = "runtime")]
pub fn get(key: &str) -> Result<Option<String>, GuestError> {
    let resp: VariableGetResponse = call_service(
        SERVICE_VARIABLES,
        "get",
        &VariableGetRequest {
            key: key.to_string(),
        },
    )?;
    Ok(resp.value)
}

/// Lists all runtime variable keys permitted for this plugin.
#[cfg(feature = "runtime")]
pub fn list_keys() -> Result<Vec<String>, GuestError> {
    let resp: VariableListKeysResponse = call_service(SERVICE_VARIABLES, "list_keys", &())?;
    Ok(resp.keys)
}
