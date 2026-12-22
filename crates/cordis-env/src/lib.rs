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
//! - Binary `postcard` wire entrypoints.

pub mod config;
pub mod loader;
pub mod parser;
pub mod units;
pub mod wire;

pub use config::{
    EnvDeserializeOptions, from_loaded, from_loaded_with_options, from_map, from_map_with_options,
    from_pairs, from_pairs_with_options,
};
#[cfg(not(target_arch = "wasm32"))]
pub use config::{from_env, from_env_with_options};
pub use loader::{
    DEFAULT_MAX_ENV_FILE_BYTES, EnvCoercedValue, EnvConfig, EnvError, EnvFieldSchema, EnvMap,
    EnvSchema, EnvValidationIssue, EnvValueSource, EnvValueType, FileReader, LoadedEnv,
    MemoryFileReader, SecretString, is_sensitive_key, load_env_with_config, load_env_with_reader,
    resolve_env_files, try_resolve_env_files, validate_env, validate_env_with_sources,
};
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{FsFileReader, load_env};
pub use parser::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, MAX_EXPANSION_DEPTH, ParsedDotenv, ParsedEnvEntry,
    expand_env, parse_dotenv, parse_dotenv_with_diagnostics,
};
pub use units::{ByteSize, ParseUnitError, parse_byte_size, parse_duration};
pub use wire::{
    ExpandEnvRequest, LoadEnvRequest, ParseDotenvRequest, ResolveEnvFilesRequest,
    ValidateEnvRequest, ValidateEnvResponse, expand_env_bytes, load_env_bytes, parse_dotenv_bytes,
    parse_dotenv_with_diagnostics_bytes, render_dotenv_example_bytes, resolve_env_files_bytes,
    validate_env_bytes,
};
