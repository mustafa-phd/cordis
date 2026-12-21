pub(crate) mod json;
pub mod manifest;
pub mod pnpm_path;
pub mod state;
pub mod version;
pub mod wire;
pub mod yarn_classic;

#[cfg(not(target_arch = "wasm32"))]
pub mod agent;
#[cfg(not(target_arch = "wasm32"))]
pub mod audit;
#[cfg(not(target_arch = "wasm32"))]
pub mod backup;
#[cfg(not(target_arch = "wasm32"))]
pub mod files;
#[cfg(not(target_arch = "wasm32"))]
pub mod outdated;
#[cfg(not(target_arch = "wasm32"))]
pub mod process;
#[cfg(not(target_arch = "wasm32"))]
pub mod readers;
#[cfg(not(target_arch = "wasm32"))]
pub mod service;
#[cfg(not(target_arch = "wasm32"))]
pub mod v8_decode;
#[cfg(not(target_arch = "wasm32"))]
pub mod yaml;

pub use state::{InstallGraph, PackageIndex};
pub use wire::{
    AuditAdvisory, AuditReport, AuditScope, AuditSeverity, AuditSummary, DependencyChange,
    DependencySection, DuplicateInstance, DuplicatePackage, DuplicatesReport, LockfileMode,
    NetworkMode, OutdatedEntry, TreeNode, TreeOptions, TreeReport, UpdateMode, WhyNode, WhyPath,
    WhyReport, WireAuditOptions, WireInstallOptions, WireUpdateOptions,
};

#[cfg(not(target_arch = "wasm32"))]
pub use agent::{
    Adapter, Agent, AgentError, AgentInfo, AgentKind, AgentLayout, AgentName, StateReaderKind,
    adapter_for, detect_agent,
};
#[cfg(not(target_arch = "wasm32"))]
pub use audit::{AuditParseError, parse_audit_output};
#[cfg(not(target_arch = "wasm32"))]
pub use backup::FileBackup;
#[cfg(not(target_arch = "wasm32"))]
pub use outdated::{OutdatedParseError, parse_outdated_output};
#[cfg(not(target_arch = "wasm32"))]
pub use process::{
    CancellationToken, Env, OutputCallback, RunError, RunOptions, RunOutput, RunResult, create_env,
    invalidate_which_cache, run, run_with_status, which,
};
#[cfg(not(target_arch = "wasm32"))]
pub use readers::{
    PNPM_ISOLATED_VERSIONS, ReaderError, YARN_PNPM_LINKER_VERSIONS, read_npm_graph, read_npm_state,
    read_pnpm_hoisted_graph, read_pnpm_hoisted_state, read_pnpm_isolated_graph,
    read_pnpm_isolated_state, read_yarn_berry_hoisted_graph, read_yarn_berry_hoisted_state,
    read_yarn_berry_isolated_graph, read_yarn_berry_isolated_state, read_yarn_classic_graph,
    read_yarn_classic_state,
};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AuditOptions, InstallOptions, InstallResult, OutdatedOptions, PackageManager,
    PackageManagerConfig, PackageManagerError, UpdateOptions, find_workspace_root,
};
