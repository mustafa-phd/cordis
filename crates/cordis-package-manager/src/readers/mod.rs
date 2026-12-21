//! Native lockfile and install-state readers for npm, pnpm, Yarn Classic, and Yarn Berry.

pub mod npm;
pub mod pnpm;
pub mod yarn_berry;
pub mod yarn_classic;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::Deserialize;

use crate::files::{posix_join, read_text, resolve_path};
use crate::state::InstallState;

/// Error returned while reading an install state from lockfiles or metadata.
#[derive(Debug)]
pub enum ReaderError {
    Io(std::io::Error),
    Json(crate::json::JsonError),
    Yaml(crate::yaml::YamlParseError),
    V8(crate::v8_decode::V8DecodeError),
    Unsupported(String),
}

impl fmt::Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Json(err) => write!(f, "JSON parse error: {err}"),
            Self::Yaml(err) => err.fmt(f),
            Self::V8(err) => err.fmt(f),
            Self::Unsupported(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ReaderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Yaml(err) => Some(err),
            Self::V8(err) => Some(err),
            Self::Unsupported(_) => None,
        }
    }
}

impl From<std::io::Error> for ReaderError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<crate::json::JsonError> for ReaderError {
    fn from(err: crate::json::JsonError) -> Self {
        Self::Json(err)
    }
}

impl From<crate::yaml::YamlParseError> for ReaderError {
    fn from(err: crate::yaml::YamlParseError) -> Self {
        Self::Yaml(err)
    }
}

impl From<crate::v8_decode::V8DecodeError> for ReaderError {
    fn from(err: crate::v8_decode::V8DecodeError) -> Self {
        Self::V8(err)
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PackageDepsManifest {
    #[serde(default)]
    pub(crate) dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    pub(crate) dev_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    pub(crate) optional_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    pub(crate) peer_dependencies: BTreeMap<String, String>,
}

impl PackageDepsManifest {
    pub(crate) fn root_dependency_names(self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        names.extend(self.dependencies.into_keys());
        names.extend(self.dev_dependencies.into_keys());
        names.extend(self.optional_dependencies.into_keys());
        names.extend(self.peer_dependencies.into_keys());
        names
    }

    pub(crate) fn runtime_dependency_names(self) -> Vec<String> {
        let mut names = BTreeSet::new();
        names.extend(self.dependencies.into_keys());
        names.extend(self.optional_dependencies.into_keys());
        names.extend(self.peer_dependencies.into_keys());
        names.into_iter().collect()
    }
}

/// Read the direct dependency names declared in `<root>/package.json`.
pub(crate) async fn read_root_dependency_names(
    root: &Path,
) -> Result<BTreeSet<String>, ReaderError> {
    let Some(text) = read_text(&resolve_path(root, "package.json")).await? else {
        return Ok(BTreeSet::new());
    };
    let manifest: PackageDepsManifest = crate::json::from_str(&text)?;
    Ok(manifest.root_dependency_names())
}

/// Resolve a dependency `dep_name` from a hoisted `parent_loc` using Node.js ancestor
/// `node_modules` lookup against `state`.
pub(crate) fn resolve_hoisted_dep(
    parent_loc: &str,
    dep_name: &str,
    state: &InstallState,
) -> Option<String> {
    let dep = dep_name.trim_matches('/');
    let needs_norm = parent_loc.starts_with('/')
        || parent_loc.contains("//")
        || parent_loc.contains("/.")
        || parent_loc == "."
        || parent_loc == ".."
        || parent_loc.starts_with("./")
        || parent_loc.starts_with("../")
        || dep.contains("//")
        || dep.contains("/.")
        || dep == "."
        || dep == ".."
        || dep.starts_with("./")
        || dep.starts_with("../");

    let mut buf = String::with_capacity(parent_loc.len() + "/node_modules/".len() + dep.len());
    let mut current = parent_loc;
    loop {
        buf.clear();
        if needs_norm {
            let joined = if current.is_empty() {
                posix_join("node_modules", dep_name)
            } else {
                posix_join(&posix_join(current, "node_modules"), dep_name)
            };
            buf.push_str(&joined);
        } else {
            let cur = current.trim_end_matches('/');
            if !cur.is_empty() {
                buf.push_str(cur);
                buf.push('/');
            }
            buf.push_str("node_modules");
            if !dep.is_empty() {
                buf.push('/');
                buf.push_str(dep);
            }
        }
        if state.contains_key(buf.as_str()) {
            return Some(buf);
        }
        if current.is_empty() {
            return None;
        }
        if let Some(idx) = current.rfind("/node_modules/") {
            current = &current[..idx];
        } else {
            current = "";
        }
    }
}

pub use npm::{read_npm_graph, read_npm_state};
pub use pnpm::{
    PNPM_ISOLATED_VERSIONS, read_pnpm_hoisted_graph, read_pnpm_hoisted_state,
    read_pnpm_isolated_graph, read_pnpm_isolated_state,
};
pub use yarn_berry::{
    YARN_PNPM_LINKER_VERSIONS, read_yarn_berry_hoisted_graph, read_yarn_berry_hoisted_state,
    read_yarn_berry_isolated_graph, read_yarn_berry_isolated_state,
};
pub use yarn_classic::{read_yarn_classic_graph, read_yarn_classic_state};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PackageState;

    fn dummy_pkg(name: &str) -> PackageState {
        PackageState {
            name: name.to_string(),
            version: Some("1.0.0".to_string()),
            resolution: format!("{name}@1.0.0"),
            local: false,
            realpath: format!("/tmp/{name}"),
        }
    }

    #[test]
    fn resolve_hoisted_dep_probes_nested_ancestor_and_root_locations() {
        let mut state = InstallState::new();
        for loc in [
            "node_modules/a",
            "node_modules/a/node_modules/b",
            "node_modules/a/node_modules/b/node_modules/direct",
            "node_modules/a/node_modules/mid",
            "node_modules/mid",
            "node_modules/root-only",
            "node_modules/@scope/pkg",
        ] {
            state.insert(loc.to_string(), dummy_pkg(loc));
        }

        let deep = "node_modules/a/node_modules/b";
        assert_eq!(
            resolve_hoisted_dep(deep, "direct", &state).as_deref(),
            Some("node_modules/a/node_modules/b/node_modules/direct")
        );
        // Closer ancestor shadows root package.
        assert_eq!(
            resolve_hoisted_dep(deep, "mid", &state).as_deref(),
            Some("node_modules/a/node_modules/mid")
        );
        // Falls back all the way to root node_modules.
        assert_eq!(
            resolve_hoisted_dep(deep, "root-only", &state).as_deref(),
            Some("node_modules/root-only")
        );
        // Scoped package resolution.
        assert_eq!(
            resolve_hoisted_dep(deep, "@scope/pkg", &state).as_deref(),
            Some("node_modules/@scope/pkg")
        );
        // Empty parent resolves directly under root node_modules.
        assert_eq!(
            resolve_hoisted_dep("", "root-only", &state).as_deref(),
            Some("node_modules/root-only")
        );
        // Missing dependency returns None.
        assert_eq!(resolve_hoisted_dep(deep, "missing", &state), None);
    }
}
