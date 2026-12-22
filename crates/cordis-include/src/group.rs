//! Native Rust `Group` component for Cordis.
//!
//! Realizes a list of keyed [`cordis_spec::ConfigValue`] declarations as child
//! [`cordis_core::Fiber`] instances on a [`cordis_core::Context`], reconciling changes via
//! [`cordis_spec::diff_group`], tracking revisions, write-back commit hooks, in-flight
//! child disposals, and `settle()` convergence.

#[allow(clippy::module_inception)]
mod group;
mod signal;
mod validation;

pub use group::{CommitHook, GROUP_META_KEY, Group, GroupCommitCallback, SpecSpawner};
#[doc(hidden)]
pub use validation::decl_id;
pub use validation::{GroupValidationIssue, validate_group_config};
