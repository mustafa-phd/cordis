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
    Json(sonic_rs::Error),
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

impl From<sonic_rs::Error> for ReaderError {
    fn from(err: sonic_rs::Error) -> Self {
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
    let manifest: PackageDepsManifest = sonic_rs::from_str(&text)?;
    Ok(manifest.root_dependency_names())
}

/// Resolve a dependency `dep_name` from a hoisted `parent_loc` using Node.js ancestor
/// `node_modules` lookup against `state`.
#[doc(hidden)]
pub fn resolve_hoisted_dep(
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
