//! Configuration loading, YAML parsing/dumping, env interpolation, mode overlays,
//! patching, declarative `Group` reconciliation, and `Include` hot-reload.

mod engine;
mod error;
mod group;
mod host;
mod interpolate;
mod patch;
mod provenance;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod wasm;
mod wasm_manifest;
mod yaml;

pub use cordis_spec::GROUP_NAME;
pub use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};

pub use engine::{Include, IncludeConfig};
pub use error::{DiagnosticWarning, HostError, IncludeError, LoadReconcileError, SourceLocation};
pub use group::{Group, GroupAction, SpecSpawner};
pub use host::{ComponentMap, build_spec_spawner, is_native_dynamic_library, parse_fs_intercept};
pub use interpolate::{
    EnvLookup, InterpolateEnvResponse, InterpolationIssue, MAX_INTERPOLATION_DEPTH,
    interpolate_env, interpolate_env_with,
};
pub use patch::{
    InvalidModeError, PatchOptions, PatchResult, apply_patches, overlay_layers_to_patches,
    parse_overlay_yaml, resolve_overlay_paths, validate_mode_name,
};
pub use provenance::{
    DECL_RESERVED_FIELDS, DEFAULT_ENV_SEPARATOR, DiffLeaf, PRECEDENCE_BASE,
    PRECEDENCE_ENV_INTERPOLATION, PRECEDENCE_ENV_PREFIXED, PRECEDENCE_OVERLAY_BASE,
    PRECEDENCE_PATCH, ProvenanceSnapshot, ProvenanceSource, ValueProvenance, bind_prefixed_env,
    coerce_env_scalar, collect_diff_leaves, format_yaml_errors, lookup_config_key,
    lookup_config_key_with_paths,
};
#[cfg(not(target_arch = "wasm32"))]
pub use provenance::{
    ResolvedConfig, build_cli_config_override_patches, env_origins_for_path, lookup_winning_file,
    resolve_config_sync,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm::{ActiveWasmPlugin, WasmPluginTable};
pub use wasm_manifest::decl_wasm_manifest_schema;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm_manifest::{
    lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config,
};
pub use yaml::{
    MAX_EVAL_DEPTH, MAX_EVAL_NODES, ParsedDocument, YamlError, dump_yaml, parse_yaml,
    resolve_core_scalar,
};
