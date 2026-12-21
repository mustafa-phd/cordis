//! Native Rust `Group` component for Cordis.
//!
//! Realizes a list of keyed [`cordis_config_core::ConfigValue`] declarations as child
//! [`cordis_core::Fiber`] instances on a [`cordis_core::Context`], reconciling changes via
//! [`cordis_config_core::diff_group`], tracking revisions, write-back commit hooks, in-flight
//! child disposals, and `settle()` convergence.

#[allow(clippy::module_inception)]
mod group;
mod signal;
mod validation;

#[cfg(test)]
mod tests;

pub use group::{CommitHook, GROUP_META_KEY, Group, GroupCommitCallback, SpecSpawner};
pub use validation::{GroupValidationIssue, validate_group_config};
