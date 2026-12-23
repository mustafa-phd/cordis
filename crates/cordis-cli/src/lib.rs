#![forbid(unsafe_code)]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod builder;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod builtin_registry;
pub mod cli;
#[cfg(feature = "runtime")]
pub mod config;
#[cfg(all(any(feature = "runtime", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod debouncer;
#[cfg(feature = "runtime")]
pub mod diagnostics;
pub mod env;
#[cfg(feature = "runtime")]
pub mod env_loader;
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub mod hmr;
#[cfg(feature = "runtime")]
pub mod include;
#[cfg(feature = "runtime")]
pub mod integrity;
#[cfg(feature = "runtime")]
pub mod ipc;
#[cfg(feature = "runtime")]
pub mod scaffold;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod supervisor;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod worker;

pub use cli::*;
#[cfg(feature = "runtime")]
pub use config::*;
#[cfg(feature = "runtime")]
pub use diagnostics::*;
#[cfg(feature = "runtime")]
pub use env_loader::*;
#[cfg(feature = "runtime")]
pub use integrity::*;
#[cfg(feature = "runtime")]
pub use ipc::*;
#[cfg(feature = "runtime")]
pub use scaffold::*;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {builder::*, builtin_registry::*, supervisor::*, worker::*};
