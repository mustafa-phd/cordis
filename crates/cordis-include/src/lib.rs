#![forbid(unsafe_code)]

pub mod engine;
mod error;
pub mod group;
pub mod host;
pub mod interpolate;
mod io;
pub mod journal;
mod ops;
pub mod overlay;
pub mod patch;
pub mod plan;
mod state;
#[doc(hidden)]
pub mod tree;
pub mod yaml;

pub use plan::group::{GroupAction, diff_group};
pub use plan::host::{
    DiagnosticWarning, HostError, ModuleHandle, SourceLocation, SpecHostBoundary,
};
pub use plan::isolate;
pub use plan::isolate::{
    IsolateNotification, IsolatePlan, IsolateSnapshot, IsolateTarget, NewGlobalRealm,
    NewLocalRealm, ProviderSnapshot, RealmId, RealmTransfer, plan_isolate,
};

pub use engine::{ApplySnapshotResult, ConfigEngine, LoadReconcileError};
pub use error::{IncludeError, IncludeErrorKind};
pub use group::{
    CommitHook, GROUP_META_KEY, Group, GroupCommitCallback, GroupValidationIssue, SpecSpawner,
    validate_group_config,
};
pub use host::{
    ActiveIsolateMap, ComponentMap, NativeSpecHost, WasmExprEvaluator, build_spec_spawner,
    decl_wasm_manifest_schema, is_native_dynamic_library, is_wasm_specifier,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use host::{
    ActiveWasmPlugin, WasmPluginTable, build_spec_spawner_with_wasm,
    build_spec_spawner_with_wasm_profile, parse_decl_wasm_manifest, validate_decl_wasm_config,
};
pub use interpolate::{
    EnvLookup, InterpolateEnvResponse, InterpolationIssue, MAX_INTERPOLATION_DEPTH,
    interpolate_env, interpolate_env_map, interpolate_env_with,
};
pub use journal::{
    ChangeValue, Conflict, FlatEntry, FlatEntryRef, Journal, JournalEntries, JournalEntriesIter,
    JournalRecord, ParentTarget, TreeIndex, apply_changes, apply_journal,
    apply_journal_with_ledger, detach, diff_options, find_entry, flatten, flatten_into,
    flatten_ref, flatten_ref_into, merge_journal, merge_records, place, reconcile, reconcile_ref,
};
pub use overlay::{
    InvalidModeError, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths,
    validate_mode_name,
};
pub use patch::{
    EmbeddedKey, EntryOwner, OverrideMap, PatchIndex, PatchOptions, PatchResult, RouteResult,
    apply_patches, embedded_list, route_journal,
};
pub use state::{
    ConfigFormat, Include, IncludeConfig, IncludeErrorEvent, IncludeErrorSnapshot,
    PendingSpecDiagnostic,
};
pub use yaml::{
    LineCounter, MAX_EVAL_DEPTH, MAX_EVAL_NODES, OffsetIndex, ParsedDocument, Utf16Range,
    YamlError, YamlNode, YamlScalarStyle, dump_yaml, dump_yaml_array, parse_yaml,
    parse_yaml_with_offsets, resolve_core_scalar, scan_scalar_utf16, seek, seek_expr,
    unresolved_aliases,
};
