//! Install state helpers and deterministic state diffing.

mod diff;
mod index;
mod path;
mod types;

#[cfg(test)]
mod tests;

pub use diff::{diff_state, diff_state_with_root};
pub use index::PackageIndex;
pub use path::{insert_isolated_target, name_of, name_of_str, relative_posix, split_name};
pub use types::{
    InstallGraph, InstallState, PackageChange, PackageState, RawPackageChange, RawStateDiff,
    StateDiff, Target,
};
