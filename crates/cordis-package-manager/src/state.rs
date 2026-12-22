//! Package install state, O(1) package index, and deterministic state diffing.

mod diff;
mod index;
mod types;

pub use diff::{diff_state, diff_state_with_root};
pub use index::PackageIndex;
pub use types::{
    InstallGraph, InstallState, PackageChange, PackageState, RawPackageChange, RawStateDiff,
    StateDiff,
};
