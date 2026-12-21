//! Native async `PackageManager` service with workspace root discovery, cached agent
//! detection + invalidation, serialized `tokio::sync::Mutex` install queue, and
//! transactional `FileBackup` rollback.

mod audit;
mod error;
mod index;
mod install;
mod manager;
mod options;
mod outdated;
mod retry;
mod update;

#[cfg(test)]
mod tests_index;
#[cfg(test)]
mod tests_install;
#[cfg(test)]
mod tests_queries;
#[cfg(test)]
mod tests_update;

pub use crate::wire::{
    AuditAdvisory, AuditReport, AuditScope, AuditSeverity, AuditSummary, DependencyChange,
    DependencySection, DuplicateInstance, DuplicatePackage, DuplicatesReport, LockfileMode,
    NetworkMode, OutdatedEntry, TreeNode, TreeOptions, TreeReport, UpdateMode, WhyReport,
};
pub use error::PackageManagerError;
pub use manager::{PackageManager, find_workspace_root};
pub use options::{
    AuditOptions, DEFAULT_AUDIT_OUTPUT_LIMIT, DEFAULT_OUTDATED_OUTPUT_LIMIT, DEFAULT_TIMEOUT,
    InstallOptions, InstallResult, OutdatedOptions, PackageManagerConfig, UpdateOptions,
};
