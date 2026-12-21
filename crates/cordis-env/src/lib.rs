//! Environment file loader for Cordis.
//!
//! Unified Rust/WASM engine for `@cordisjs/env`:
//! - Configurable `.env` priority cascade (`.env`, `.env.local`, `.env.{mode}`, `.env.{mode}.local`)
//!   with `mode`, `env_dir`, and explicit `env_file_path` overrides
//! - `dotenv` parsing and `dotenv-expand` variable expansion
//! - Process environment precedence (including empty-string values)
//! - Serializable [`EnvSchema`] startup validation, defaults, allowed enums, type coercion,
//!   secret redaction, and aggregated errors
//! - Minimal [`FileReader`] trait for pure/WASM-compatible loading
//! - Binary `postcard` wire and `wasm-bindgen` entrypoints
//! - Opt-in [`PopulateGuard`] on native targets to mirror variables into `std::env`
//!   and restore unchanged values on drop.

pub mod config;
pub mod loader;
pub mod parser;
#[cfg(not(target_arch = "wasm32"))]
pub mod populate;
#[cfg(target_arch = "wasm32")]
pub mod wasm;
pub mod wire;

#[cfg(not(target_arch = "wasm32"))]
pub use config::from_env;
pub use config::{from_loaded, from_map, from_pairs};
pub use loader::{
    EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvMap, EnvSchema, EnvValidationIssue,
    EnvValueSource, EnvValueType, FileReader, LoadedEnv, MemoryFileReader, is_sensitive_key,
    load_env_with_config, load_env_with_reader, resolve_env_files, validate_env,
    validate_env_with_sources,
};
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{FsFileReader, load_env};
pub use parser::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, expand_env,
    parse_dotenv, parse_dotenv_with_diagnostics,
};
#[cfg(not(target_arch = "wasm32"))]
pub use populate::PopulateGuard;
pub use wire::{
    ExpandEnvRequest, LoadEnvRequest, ParseDotenvRequest, ResolveEnvFilesRequest,
    ValidateEnvRequest, ValidateEnvResponse, expand_env_bytes, load_env_bytes, parse_dotenv_bytes,
    parse_dotenv_with_diagnostics_bytes, resolve_env_files_bytes, validate_env_bytes,
};
