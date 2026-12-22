//! Typed `postcard` client for the allowlisted `env` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_ENV;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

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

/// Reads an allowlisted environment variable from the host `env` service.
#[cfg(feature = "runtime")]
pub fn get(key: &str) -> Result<Option<String>, GuestError> {
    let resp: EnvGetResponse = call_service(
        SERVICE_ENV,
        "get",
        &EnvGetRequest {
            key: key.to_string(),
        },
    )?;
    Ok(resp.value)
}

/// Lists all environment variable keys explicitly allowlisted for this host bridge.
#[cfg(feature = "runtime")]
pub fn list_allowed_keys() -> Result<Vec<String>, GuestError> {
    let resp: EnvListResponse = call_service(SERVICE_ENV, "list", &())?;
    Ok(resp.keys)
}
