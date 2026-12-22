#![forbid(unsafe_code)]

//! Configuration loading, YAML parsing/dumping, env interpolation, mode overlays,
//! patching/journaling, declarative `Group` reconciliation, and `Include` hot-reload.

mod error;
mod group;
mod host;
mod include;
mod interpolate;
mod overlay;
mod patch;
mod wasm;
mod wasm_manifest;
mod yaml;

pub use cordis_spec::GROUP_NAME;
pub use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};

pub use error::{
    DiagnosticWarning, HostError, IncludeError, IncludeErrorKind, LoadReconcileError,
    SourceLocation,
};
pub use group::{
    GROUP_META_KEY, Group, GroupAction, GroupValidationIssue, SpecSpawner, decl_id, diff_group,
    validate_group_config,
};
pub use host::{
    ComponentMap, GlobalRealmMap, apply_decl_intercepts, apply_decl_isolates, build_spec_spawner,
    is_native_dynamic_library, is_wasm_specifier, parse_fs_intercept,
};
pub use include::{Include, IncludeConfig, IncludeErrorEvent, IncludeErrorSnapshot};
pub use interpolate::{
    EnvLookup, InterpolateEnvResponse, InterpolationIssue, MAX_INTERPOLATION_DEPTH,
    interpolate_env, interpolate_env_with,
};
pub use overlay::{
    InvalidModeError, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths,
    validate_mode_name,
};
pub use patch::{
    ChangeValue, Journal, JournalRecord, PatchOptions, PatchResult, apply_journal, apply_patches,
    find_entry_mut,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm::{ActiveWasmPlugin, WasmPluginTable};
pub use wasm_manifest::decl_wasm_manifest_schema;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm_manifest::{
    lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config,
};
pub use yaml::{
    MAX_EVAL_DEPTH, MAX_EVAL_NODES, ParsedDocument, YamlError, dump_yaml, dump_yaml_array,
    parse_yaml, resolve_core_scalar,
};
