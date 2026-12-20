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
pub mod backup;
#[cfg(not(target_arch = "wasm32"))]
pub mod files;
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

#[cfg(not(target_arch = "wasm32"))]
pub use agent::{
    adapter_for, detect_agent, Adapter, Agent, AgentError, AgentInfo, AgentKind, AgentLayout,
    AgentName, StateReaderKind,
};
#[cfg(not(target_arch = "wasm32"))]
pub use backup::FileBackup;
#[cfg(not(target_arch = "wasm32"))]
pub use process::{
    create_env, invalidate_which_cache, run, which, CancellationToken, Env, OutputCallback,
    RunError, RunOptions, RunResult,
};
#[cfg(not(target_arch = "wasm32"))]
pub use readers::{
    read_npm_state, read_pnpm_hoisted_state, read_pnpm_isolated_state,
    read_yarn_berry_hoisted_state, read_yarn_berry_isolated_state, read_yarn_classic_state,
    ReaderError, PNPM_ISOLATED_VERSIONS, YARN_PNPM_LINKER_VERSIONS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    find_workspace_root, InstallOptions, InstallResult, PackageManager, PackageManagerConfig,
    PackageManagerError,
};

#[cfg(target_arch = "wasm32")]
pub mod wasm;
