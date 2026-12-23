#![forbid(unsafe_code)]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod builder;
pub mod cli;
#[cfg(feature = "runtime")]
pub mod config;
#[cfg(feature = "runtime")]
pub mod diagnostics;
pub mod env;
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub mod hmr;
#[cfg(feature = "runtime")]
pub mod include;
#[cfg(feature = "runtime")]
pub mod scaffold;
#[cfg(feature = "runtime")]
pub mod supervisor;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod wasm_bridges;
#[cfg(all(any(feature = "runtime", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod worker;

// Compatibility module re-exports preserving the pre-consolidation public module paths.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::builtin_registry;
#[cfg(all(any(feature = "runtime", feature = "hmr"), not(target_arch = "wasm32")))]
pub use worker::debouncer;
#[cfg(feature = "runtime")]
pub use {diagnostics::integrity, env::loader as env_loader, supervisor::ipc};

pub use cli::*;
#[cfg(feature = "runtime")]
pub use config::*;
#[cfg(feature = "runtime")]
pub use diagnostics::integrity::*;
#[cfg(feature = "runtime")]
pub use diagnostics::*;
#[cfg(feature = "runtime")]
pub use env::loader::*;
#[cfg(feature = "runtime")]
pub use scaffold::*;
#[cfg(feature = "runtime")]
pub use supervisor::ipc::*;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {builder::*, supervisor::*, worker::builtin_registry::*, worker::*};
