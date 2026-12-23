#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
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
#[cfg(feature = "integrity")]
pub use diagnostics::integrity;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use env::io;
#[cfg(feature = "runtime")]
pub mod scaffold;
#[cfg(feature = "runtime")]
pub mod supervisor;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod wasm_bridges;
#[cfg(all(any(feature = "runtime", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod worker;

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub use builder::*;
pub use cli::*;
#[cfg(feature = "runtime")]
pub use config::*;
#[cfg(feature = "runtime")]
pub use diagnostics::*;
#[cfg(feature = "runtime")]
pub use env::loader::*;
#[cfg(feature = "integrity")]
pub use integrity::*;
#[cfg(feature = "runtime")]
pub use scaffold::*;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {supervisor::*, worker::builtin_registry::*, worker::*};
