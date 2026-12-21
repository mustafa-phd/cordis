use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The packages of a project by location (relative to the project root with `/` separators).
pub type InstallState = BTreeMap<String, PackageState>;

/// The package that a location resolves to in an isolated layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub version: Option<String>,
    pub realpath: String,
    pub local: bool,
}

/// A package added, removed, or updated at an absolute path below the real project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states with resolved absolute paths.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StateDiff {
    pub added: Vec<PackageChange>,
    pub removed: Vec<PackageChange>,
    pub updated: Vec<PackageChange>,
}

/// A package installed at a location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageState {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

/// Install state together with workspace root dependency locations and parent-child edges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallGraph {
    pub state: InstallState,
    /// Relative locations (keys in `state`) directly depended on by the workspace root.
    pub root_dependencies: Vec<String>,
    /// Directed `(parent_location, child_location)` dependency edges between keys in `state`.
    pub edges: Vec<(String, String)>,
}

/// A package added, removed, or updated at a relative location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawPackageChange {
    pub location: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states (relative locations; Node resolves absolute paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStateDiff {
    pub added: Vec<RawPackageChange>,
    pub removed: Vec<RawPackageChange>,
    pub updated: Vec<RawPackageChange>,
}
