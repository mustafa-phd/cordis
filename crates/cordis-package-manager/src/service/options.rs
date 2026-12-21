use std::fmt;
use std::time::Duration;

use crate::agent::AgentInfo;
use crate::manifest::DependencySection;
use crate::process::{CancellationToken, OutputCallback};
use crate::state::StateDiff;
use crate::wire::{AuditScope, AuditSeverity, LockfileMode, NetworkMode, UpdateMode};

/// Default inactivity timeout for package manager install subprocesses (10 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// Default maximum bytes retained for `outdated` stdout/stderr capture (1 MiB).
pub const DEFAULT_OUTDATED_OUTPUT_LIMIT: usize = 1_048_576;

/// Default maximum bytes retained for `audit` stdout/stderr capture (4 MiB).
pub const DEFAULT_AUDIT_OUTPUT_LIMIT: usize = 4 * 1_048_576;

/// Configuration for [`PackageManager`](super::PackageManager).
#[derive(Clone)]
pub struct PackageManagerConfig {
    /// Inactivity timeout before terminating the package manager process tree.
    pub timeout: Duration,
    /// Optional callback receiving stdout/stderr output chunks during installs.
    pub on_output: Option<OutputCallback>,
    /// Optional base environment override (defaults to current process environment).
    pub env: Option<crate::process::Env>,
}

impl Default for PackageManagerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            on_output: None,
            env: None,
        }
    }
}

impl fmt::Debug for PackageManagerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageManagerConfig")
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Options for [`PackageManager::install`](super::PackageManager::install) and
/// [`PackageManager::install_sectioned`](super::PackageManager::install_sectioned).
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub cancel: Option<CancellationToken>,
    pub lockfile_mode: LockfileMode,
    pub network_mode: NetworkMode,
    pub default_section: DependencySection,
}

impl InstallOptions {
    /// Create install options with [`LockfileMode::Frozen`] and [`NetworkMode::Online`].
    pub fn frozen() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Online,
            default_section: DependencySection::Dependencies,
        }
    }

    /// Create install options with [`LockfileMode::Mutable`] and [`NetworkMode::Offline`].
    pub fn offline() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Mutable,
            network_mode: NetworkMode::Offline,
            default_section: DependencySection::Dependencies,
        }
    }

    /// Create install options with [`LockfileMode::Frozen`] and [`NetworkMode::Offline`].
    pub fn frozen_offline() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Offline,
            default_section: DependencySection::Dependencies,
        }
    }
}

/// Options for [`PackageManager::update`](super::PackageManager::update).
#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub cancel: Option<CancellationToken>,
    pub mode: UpdateMode,
    pub network_mode: NetworkMode,
}

impl UpdateOptions {
    /// Create update options with [`UpdateMode::Latest`] and [`NetworkMode::Online`].
    pub fn latest() -> Self {
        Self {
            cancel: None,
            mode: UpdateMode::Latest,
            network_mode: NetworkMode::Online,
        }
    }

    /// Create update options with [`UpdateMode::Range`] and [`NetworkMode::Offline`].
    pub fn offline() -> Self {
        Self {
            cancel: None,
            mode: UpdateMode::Range,
            network_mode: NetworkMode::Offline,
        }
    }
}

/// Options for [`PackageManager::outdated`](super::PackageManager::outdated).
#[derive(Debug, Clone)]
pub struct OutdatedOptions {
    pub cancel: Option<CancellationToken>,
    /// Optional inactivity timeout override (defaults to `PackageManagerConfig::timeout`).
    pub timeout: Option<Duration>,
    /// Maximum number of bytes retained from subprocess `stdout` and `stderr`.
    pub output_limit: usize,
}

impl Default for OutdatedOptions {
    fn default() -> Self {
        Self {
            cancel: None,
            timeout: None,
            output_limit: DEFAULT_OUTDATED_OUTPUT_LIMIT,
        }
    }
}

/// Options for [`PackageManager::audit`](super::PackageManager::audit).
#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub cancel: Option<CancellationToken>,
    /// Optional inactivity timeout override (defaults to `PackageManagerConfig::timeout`).
    pub timeout: Option<Duration>,
    /// Maximum number of bytes retained from subprocess `stdout` and `stderr`.
    pub output_limit: usize,
    /// Dependency scope to scan (`All` or `Prod`).
    pub scope: AuditScope,
    /// Optional minimum severity threshold applied uniformly in Rust.
    pub min_severity: Option<AuditSeverity>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            cancel: None,
            timeout: None,
            output_limit: DEFAULT_AUDIT_OUTPUT_LIMIT,
            scope: AuditScope::All,
            min_severity: None,
        }
    }
}

/// Result of a successful [`PackageManager::install`](super::PackageManager::install) call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallResult {
    pub agent: AgentInfo,
    pub diff: StateDiff,
}
