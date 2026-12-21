use crate::wire::{AuditScope, LockfileMode, NetworkMode, UpdateMode};

use super::types::AgentKind;

const LOCKFILE_MODE_COUNT: usize = 2;
const NETWORK_MODE_COUNT: usize = 3;
const AUDIT_SCOPE_COUNT: usize = 2;
const UPDATE_MODE_COUNT: usize = 2;

const YARN_BERRY_OFFLINE_ENV: &[(&str, &str)] = &[("YARN_ENABLE_NETWORK", "false")];

/// Capabilities and CLI arguments for a package manager kind.
#[derive(Debug, Clone, Copy)]
pub struct Adapter {
    pub kind: AgentKind,
    pub install_args: &'static [&'static str],
    pub recover_args: &'static [&'static str],
    /// Static CLI arguments for JSON/NDJSON outdated inspection, or `None` when unsupported.
    pub outdated_args: Option<&'static [&'static str]>,
    pub lockfiles: &'static [&'static str],
    pub restored_files: &'static [&'static str],
    install_table: [[&'static [&'static str]; NETWORK_MODE_COUNT]; LOCKFILE_MODE_COUNT],
    recover_table: [&'static [&'static str]; NETWORK_MODE_COUNT],
    update_table: [[&'static [&'static str]; NETWORK_MODE_COUNT]; UPDATE_MODE_COUNT],
    audit_table: [Option<&'static [&'static str]>; AUDIT_SCOPE_COUNT],
    offline_env: &'static [(&'static str, &'static str)],
}

impl Adapter {
    /// Resolve static CLI arguments for a vulnerability audit invocation
    /// in O(1) time with zero heap allocation, or `None` when unsupported.
    pub const fn resolve_audit_args(&self, scope: AuditScope) -> Option<&'static [&'static str]> {
        self.audit_table[scope.index()]
    }
    /// Resolve static CLI arguments and environment overrides for an install invocation
    /// in O(1) time with zero heap allocation.
    pub const fn resolve_install_args(
        &self,
        lockfile_mode: LockfileMode,
        network_mode: NetworkMode,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        let args = self.install_table[lockfile_mode.index()][network_mode.index()];
        let env = match network_mode {
            NetworkMode::Offline => self.offline_env,
            NetworkMode::Online | NetworkMode::PreferOffline => &[],
        };
        (args, env)
    }

    /// Resolve static CLI arguments and environment overrides for rollback recovery
    /// in O(1) time with zero heap allocation.
    pub const fn resolve_recover_args(
        &self,
        network_mode: NetworkMode,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        let args = self.recover_table[network_mode.index()];
        let env = match network_mode {
            NetworkMode::Offline => self.offline_env,
            NetworkMode::Online | NetworkMode::PreferOffline => &[],
        };
        (args, env)
    }

    /// Resolve static CLI arguments and environment overrides for a dependency update
    /// invocation in O(1) time with zero heap allocation.
    pub const fn resolve_update_args(
        &self,
        mode: UpdateMode,
        network_mode: NetworkMode,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        let args = self.update_table[mode.index()][network_mode.index()];
        let env = match network_mode {
            NetworkMode::Offline => self.offline_env,
            NetworkMode::Online | NetworkMode::PreferOffline => &[],
        };
        (args, env)
    }
}

pub const NPM_ADAPTER: Adapter = Adapter {
    kind: AgentKind::Npm,
    install_args: &["install", "--no-audit", "--no-fund"],
    recover_args: &["install", "--no-audit", "--no-fund", "--prefer-offline"],
    outdated_args: Some(&["outdated", "--json"]),
    lockfiles: &["package-lock.json", "npm-shrinkwrap.json"],
    restored_files: &[".npmrc"],
    install_table: [
        [
            &["install", "--no-audit", "--no-fund"],
            &["install", "--no-audit", "--no-fund", "--prefer-offline"],
            &["install", "--no-audit", "--no-fund", "--offline"],
        ],
        [
            &["ci", "--no-audit", "--no-fund"],
            &["ci", "--no-audit", "--no-fund", "--prefer-offline"],
            &["ci", "--no-audit", "--no-fund", "--offline"],
        ],
    ],
    recover_table: [
        &["install", "--no-audit", "--no-fund", "--prefer-offline"],
        &["install", "--no-audit", "--no-fund", "--prefer-offline"],
        &["install", "--no-audit", "--no-fund", "--offline"],
    ],
    update_table: [
        [
            &["update", "--no-audit", "--no-fund"],
            &["update", "--no-audit", "--no-fund", "--prefer-offline"],
            &["update", "--no-audit", "--no-fund", "--offline"],
        ],
        [
            &["update", "--no-audit", "--no-fund", "--save"],
            &[
                "update",
                "--no-audit",
                "--no-fund",
                "--save",
                "--prefer-offline",
            ],
            &["update", "--no-audit", "--no-fund", "--save", "--offline"],
        ],
    ],
    audit_table: [
        Some(&["audit", "--json"]),
        Some(&["audit", "--json", "--omit=dev"]),
    ],
    offline_env: &[],
};

pub const PNPM_ADAPTER: Adapter = Adapter {
    kind: AgentKind::Pnpm,
    install_args: &[
        "install",
        "--no-frozen-lockfile",
        "--config.confirmModulesPurge=false",
    ],
    recover_args: &[
        "install",
        "--frozen-lockfile",
        "--prefer-offline",
        "--config.confirmModulesPurge=false",
        "--config.optimisticRepeatInstall=false",
    ],
    outdated_args: Some(&["outdated", "--format", "json"]),
    lockfiles: &["pnpm-lock.yaml"],
    restored_files: &["pnpm-workspace.yaml", ".npmrc"],
    install_table: [
        [
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
            ],
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline",
            ],
        ],
        [
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
            ],
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline",
            ],
        ],
    ],
    recover_table: [
        &[
            "install",
            "--frozen-lockfile",
            "--prefer-offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
        &[
            "install",
            "--frozen-lockfile",
            "--prefer-offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
    ],
    update_table: [
        [
            &["update", "--config.confirmModulesPurge=false"],
            &[
                "update",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &["update", "--config.confirmModulesPurge=false", "--offline"],
        ],
        [
            &["update", "--latest", "--config.confirmModulesPurge=false"],
            &[
                "update",
                "--latest",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &[
                "update",
                "--latest",
                "--config.confirmModulesPurge=false",
                "--offline",
            ],
        ],
    ],
    audit_table: [
        Some(&["audit", "--json"]),
        Some(&["audit", "--json", "--prod"]),
    ],
    offline_env: &[],
};

pub const YARN_CLASSIC_ADAPTER: Adapter = Adapter {
    kind: AgentKind::YarnClassic,
    install_args: &["install", "--non-interactive"],
    recover_args: &[
        "install",
        "--non-interactive",
        "--frozen-lockfile",
        "--prefer-offline",
    ],
    outdated_args: Some(&["outdated", "--json"]),
    lockfiles: &["yarn.lock"],
    restored_files: &[".yarnrc", ".npmrc"],
    install_table: [
        [
            &["install", "--non-interactive"],
            &["install", "--non-interactive", "--prefer-offline"],
            &["install", "--non-interactive", "--offline"],
        ],
        [
            &["install", "--non-interactive", "--frozen-lockfile"],
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--prefer-offline",
            ],
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--offline",
            ],
        ],
    ],
    recover_table: [
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--prefer-offline",
        ],
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--prefer-offline",
        ],
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--offline",
        ],
    ],
    update_table: [
        [
            &["upgrade", "--non-interactive"],
            &["upgrade", "--non-interactive", "--prefer-offline"],
            &["upgrade", "--non-interactive", "--offline"],
        ],
        [
            &["upgrade", "--non-interactive", "--latest"],
            &[
                "upgrade",
                "--non-interactive",
                "--latest",
                "--prefer-offline",
            ],
            &["upgrade", "--non-interactive", "--latest", "--offline"],
        ],
    ],
    audit_table: [
        Some(&["audit", "--json"]),
        Some(&["audit", "--json", "--groups", "dependencies"]),
    ],
    offline_env: &[],
};

pub const YARN_BERRY_ADAPTER: Adapter = Adapter {
    kind: AgentKind::YarnBerry,
    install_args: &["install", "--no-immutable"],
    recover_args: &["install", "--immutable"],
    outdated_args: None,
    lockfiles: &["yarn.lock"],
    restored_files: &[".yarnrc.yml", ".yarn/install-state.gz"],
    install_table: [
        [
            &["install", "--no-immutable"],
            &["install", "--no-immutable"],
            &["install", "--no-immutable"],
        ],
        [
            &["install", "--immutable"],
            &["install", "--immutable"],
            &["install", "--immutable"],
        ],
    ],
    recover_table: [
        &["install", "--immutable"],
        &["install", "--immutable"],
        &["install", "--immutable"],
    ],
    update_table: [
        [&["up", "-R"], &["up", "-R"], &["up", "-R"]],
        [&["up"], &["up"], &["up"]],
    ],
    audit_table: [
        Some(&["npm", "audit", "--json"]),
        Some(&["npm", "audit", "--json", "--environment", "production"]),
    ],
    offline_env: YARN_BERRY_OFFLINE_ENV,
};

/// Return the static [`Adapter`] for a given [`AgentKind`].
pub fn adapter_for(kind: AgentKind) -> &'static Adapter {
    match kind {
        AgentKind::Npm => &NPM_ADAPTER,
        AgentKind::Pnpm => &PNPM_ADAPTER,
        AgentKind::YarnClassic => &YARN_CLASSIC_ADAPTER,
        AgentKind::YarnBerry => &YARN_BERRY_ADAPTER,
    }
}
