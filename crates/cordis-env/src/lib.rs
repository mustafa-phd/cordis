//! Environment file loader for Cordis.
//!
//! Port of `@cordisjs/env`:
//! - Four-file `.env` priority cascade (`.env`, `.env.local`, `.env.{mode}`, `.env.{mode}.local`)
//! - `dotenv` parsing and `dotenv-expand` variable expansion
//! - Process environment precedence (including empty-string values)
//! - Minimal [`FileReader`] trait for pure/WASM-compatible loading
//! - Opt-in [`PopulateGuard`] on native targets to mirror variables into `std::env`
//!   and restore unchanged values on drop.

pub mod loader;
pub mod parser;
#[cfg(not(target_arch = "wasm32"))]
pub mod populate;

#[cfg(not(target_arch = "wasm32"))]
pub use loader::{load_env, FsFileReader};
pub use loader::{
    load_env_with_reader, EnvConfig, EnvError, EnvMap, FileReader, LoadedEnv, MemoryFileReader,
};
pub use parser::{expand_env, parse_dotenv};
#[cfg(not(target_arch = "wasm32"))]
pub use populate::PopulateGuard;
