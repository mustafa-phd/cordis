pub mod group;
pub mod host;
pub mod interpolate;
pub mod isolate;
pub mod journal;
pub mod json;
pub mod overlay;
pub mod patch;
pub mod schema;
pub mod value;
pub mod yaml;

pub use group::{GroupAction, diff_group};
pub use host::{
    ApplySnapshotResult, ConfigEngine, HostError, LoadReconcileError, ModuleHandle,
    SpecHostBoundary,
};
pub use interpolate::{
    InterpolateEnvResponse, InterpolationIssue, MAX_INTERPOLATION_DEPTH, interpolate_env,
};
pub use isolate::{
    IsolateNotification, IsolatePlan, IsolateSnapshot, IsolateTarget, NewGlobalRealm,
    NewLocalRealm, ProviderSnapshot, RealmId, RealmTransfer, plan_isolate,
};
pub use journal::{
    ChangeValue, Conflict, FlatEntry, FlatEntryRef, Journal, JournalEntries, JournalEntriesIter,
    JournalRecord, ParentTarget, TreeIndex, apply_changes, apply_journal,
    apply_journal_with_ledger, detach, diff_options, find_entry, flatten, flatten_into,
    flatten_ref, flatten_ref_into, merge_journal, merge_records, place, reconcile, reconcile_ref,
};
pub use json::{dump_json, dump_json_array};
pub use overlay::{
    InvalidModeError, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths,
    validate_mode_name,
};
pub use patch::{
    EmbeddedKey, EntryOwner, OverrideIndex, OverrideMap, PatchIndex, PatchOptions, PatchResult,
    RouteResult, apply_patches, embedded_list, route_journal,
};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{
    ConfigObject, ConfigValue, DiagnosticWarning, GROUP_NAME, PathSegment, SourceLocation,
    deep_equal,
};
pub use yaml::{
    LineCounter, MAX_EVAL_DEPTH, MAX_EVAL_NODES, OffsetIndex, ParsedDocument, Utf16Range,
    YamlError, YamlNode, YamlScalarStyle, dump_yaml, dump_yaml_array, parse_yaml,
    parse_yaml_with_offsets, resolve_core_scalar, scan_scalar_utf16, seek, seek_expr,
    unresolved_aliases,
};

/// Encode any serializable config engine payload using the workspace binary `postcard` format.
pub fn encode_wire<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
}

/// Decode any deserializable config engine payload from binary `postcard` bytes.
pub fn decode_wire<T: for<'de> serde::Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    postcard::from_bytes(bytes)
}
