#![forbid(unsafe_code)]

//! Native Rust `Include` component for Cordis.
//!
//! Coordinates file reading, watching via [`cordis_fs::Watcher`], YAML/JSON parsing,
//! patch overlays, three-way journal reconciliation, atomic temp-file writes with
//! stale-write detection and retry, `settle()` convergence, and pending-spec
//! dependency injection diagnostics on top of [`cordis_config_core::ConfigEngine`],
//! [`crate::group::Group`], [`cordis_core::Context`], and [`cordis_fs::Fs`].

mod error;
pub mod group;
pub mod host;
mod io;
mod ops;
mod state;
mod tree;

#[cfg(test)]
mod tests;

pub use error::IncludeError;
pub use group::{
    CommitHook, GROUP_META_KEY, Group, GroupCommitCallback, GroupValidationIssue, SpecSpawner,
    validate_group_config,
};
pub use host::{
    ActiveIsolateMap, ComponentMap, NativeSpecHost, WasmExprEvaluator, build_spec_spawner,
    is_native_dynamic_library, is_wasm_specifier,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{
    ActiveWasmPlugin, WasmPluginTable, build_spec_spawner_with_wasm, parse_decl_wasm_manifest,
    validate_decl_wasm_config,
};
pub use state::{ConfigFormat, Include, IncludeConfig, PendingSpecDiagnostic};
