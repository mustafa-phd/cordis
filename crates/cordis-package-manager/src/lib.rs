pub mod state;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use state::{
    DependencyTreeNode, DuplicatePackage, InstallGraph, InstallState, PackageIndex, PackageRef,
    PackageState, StateDiff, WhyChain,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AgentInfo, CARGO_LOCK_FILENAME, CARGO_TOML_FILENAME, DEFAULT_MAX_LOCKFILE_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, PackageManager, PackageManagerConfig, PackageManagerError,
    load_cargo_lock, load_cargo_lock_with_limit, load_cargo_lock_with_manifests,
    load_workspace_manifests, load_workspace_manifests_with_limit, lockfile_to_install_graph,
    lockfile_to_install_graph_with_manifests,
};

/// Typed `serde` models and binary `postcard` wire endpoints.
pub mod wire {
    use serde::{Deserialize, Serialize};

    use crate::state::{PackageState, RawPackageChange, RawStateDiff, merge_diff, sort_dedup_last};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WirePackageState {
        pub name: String,
        pub version: Option<String>,
        pub resolution: String,
        pub local: bool,
        pub realpath: String,
    }

    impl From<PackageState> for WirePackageState {
        fn from(v: PackageState) -> Self {
            Self {
                name: v.name,
                version: v.version,
                resolution: v.resolution,
                local: v.local,
                realpath: v.realpath,
            }
        }
    }

    impl From<WirePackageState> for PackageState {
        fn from(v: WirePackageState) -> Self {
            Self {
                name: v.name,
                version: v.version,
                resolution: v.resolution,
                local: v.local,
                realpath: v.realpath,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WirePackageChange {
        pub location: String,
        pub name: String,
        pub before: Option<WirePackageState>,
        pub after: Option<WirePackageState>,
    }

    impl From<RawPackageChange> for WirePackageChange {
        fn from(v: RawPackageChange) -> Self {
            Self {
                location: v.location,
                name: v.name,
                before: v.before.map(Into::into),
                after: v.after.map(Into::into),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WireStateDiff {
        pub added: Vec<WirePackageChange>,
        pub removed: Vec<WirePackageChange>,
        pub updated: Vec<WirePackageChange>,
    }

    impl From<RawStateDiff> for WireStateDiff {
        fn from(v: RawStateDiff) -> Self {
            Self {
                added: v.added.into_iter().map(Into::into).collect(),
                removed: v.removed.into_iter().map(Into::into).collect(),
                updated: v.updated.into_iter().map(Into::into).collect(),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WireDiffStateRequest {
        pub before: Vec<(String, WirePackageState)>,
        pub after: Vec<(String, WirePackageState)>,
    }

    #[doc(hidden)]
    pub fn decode_exact<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, postcard::Error> {
        let (value, trailing) = postcard::take_from_bytes(bytes)?;
        if !trailing.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok(value)
    }

    #[derive(Serialize, Deserialize)]
    struct WirePackageStateRef<'a> {
        name: &'a str,
        version: Option<&'a str>,
        resolution: &'a str,
        local: bool,
        realpath: &'a str,
    }

    #[derive(Serialize)]
    struct WirePackageChangeRef<'a> {
        location: &'a str,
        name: &'a str,
        before: Option<WirePackageStateRef<'a>>,
        after: Option<WirePackageStateRef<'a>>,
    }

    #[derive(Serialize)]
    struct WireStateDiffRef<'a> {
        added: Vec<WirePackageChangeRef<'a>>,
        removed: Vec<WirePackageChangeRef<'a>>,
        updated: Vec<WirePackageChangeRef<'a>>,
    }

    #[derive(Deserialize)]
    struct WireDiffStateRequestRef<'a> {
        #[serde(borrow)]
        before: Vec<(&'a str, WirePackageStateRef<'a>)>,
        #[serde(borrow)]
        after: Vec<(&'a str, WirePackageStateRef<'a>)>,
    }

    /// Binary `postcard` endpoint for `diff_state` using zero-copy borrowed strings.
    pub fn diff_state_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
        let req: WireDiffStateRequestRef<'_> = decode_exact(bytes)?;
        let (added, removed, updated) = merge_diff(
            sort_dedup_last(req.before),
            sort_dedup_last(req.after),
            |b, a| a.local || b.resolution != a.resolution || b.realpath != a.realpath,
            |location, before, after| WirePackageChangeRef {
                location,
                name: after.as_ref().or(before.as_ref()).unwrap().name,
                before,
                after,
            },
        );
        postcard::to_allocvec(&WireStateDiffRef {
            added,
            removed,
            updated,
        })
    }
}
