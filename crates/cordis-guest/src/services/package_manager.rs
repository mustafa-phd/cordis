//! Typed `postcard` client for the `package_manager` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_PACKAGE_MANAGER;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Resolved workspace package metadata (wire-compatible with `cordis_package_manager::wire::WirePackageState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    /// Package name (e.g. `"cordis"` or `"@cordisjs/core"`).
    pub name: String,
    /// Optional resolved version string.
    pub version: Option<String>,
    /// Resolution identifier or registry specifier.
    pub resolution: String,
    /// Whether this package is a local workspace package.
    pub local: bool,
    /// Canonical virtual or filesystem path to the package root.
    pub realpath: String,
}

/// Request to inspect a single installed package (`package_manager::get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetPackageRequest {
    /// Package name to look up.
    pub name: String,
}

/// Response returned by `package_manager::get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetPackageResponse {
    /// Package metadata if installed/known.
    pub package: Option<PackageInfo>,
}

/// Response returned by `package_manager::list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPackagesResponse {
    /// All installed/known packages visible to this workspace.
    pub packages: Vec<PackageInfo>,
}

/// Request to resolve a package specifier (`package_manager::resolve`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePackageRequest {
    /// Package or module specifier to resolve.
    pub specifier: String,
    /// Optional base directory for relative resolution.
    pub from_dir: Option<String>,
}

/// Response returned by `package_manager::resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePackageResponse {
    /// Resolved entry path if found.
    pub resolved_path: Option<String>,
}

/// Active package manager agent metadata (`package_manager::agent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfoResponse {
    /// Detected agent name (e.g. `"npm"`, `"pnpm"`, `"yarn"`).
    pub name: String,
    /// Detected agent version, if available.
    pub version: Option<String>,
}

/// Looks up metadata for a single package by name.
#[cfg(feature = "runtime")]
pub fn get(name: &str) -> Result<Option<PackageInfo>, GuestError> {
    let resp: GetPackageResponse = call_service(
        SERVICE_PACKAGE_MANAGER,
        "get",
        &GetPackageRequest {
            name: name.to_string(),
        },
    )?;
    Ok(resp.package)
}

/// Lists all workspace/installed packages reported by the host `package_manager` service.
#[cfg(feature = "runtime")]
pub fn list() -> Result<Vec<PackageInfo>, GuestError> {
    let resp: ListPackagesResponse = call_service(SERVICE_PACKAGE_MANAGER, "list", &())?;
    Ok(resp.packages)
}

/// Resolves a package `specifier`, optionally relative to `from_dir`.
#[cfg(feature = "runtime")]
pub fn resolve(specifier: &str, from_dir: Option<&str>) -> Result<Option<String>, GuestError> {
    let resp: ResolvePackageResponse = call_service(
        SERVICE_PACKAGE_MANAGER,
        "resolve",
        &ResolvePackageRequest {
            specifier: specifier.to_string(),
            from_dir: from_dir.map(ToString::to_string),
        },
    )?;
    Ok(resp.resolved_path)
}

/// Queries the active package manager agent name and version.
#[cfg(feature = "runtime")]
pub fn agent() -> Result<AgentInfoResponse, GuestError> {
    call_service(SERVICE_PACKAGE_MANAGER, "agent", &())
}
