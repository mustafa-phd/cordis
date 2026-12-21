//! Package manager adapters (`npm`, `pnpm`, `yarn-classic`, `yarn-berry`) and
//! concurrent `--version` + layout config probes.

mod adapter;
mod detect;
mod error;
mod types;

#[cfg(test)]
mod tests;

pub use adapter::{
    Adapter, NPM_ADAPTER, PNPM_ADAPTER, YARN_BERRY_ADAPTER, YARN_CLASSIC_ADAPTER, adapter_for,
};
pub use detect::{detect_agent, parse_package_manager_spec};
pub use error::AgentError;
pub use types::{Agent, AgentInfo, AgentKind, AgentLayout, AgentName, StateReaderKind};
