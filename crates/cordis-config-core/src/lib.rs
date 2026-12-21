pub mod group;
pub mod host;
pub mod interpolate;
pub mod isolate;
pub mod journal;
pub mod json;
pub mod patch;
pub mod schema;
pub mod value;
pub mod wire;
pub mod yaml;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use group::{diff_group, GroupAction};
pub use host::{
    ApplySnapshotResult, ConfigEngine, HostError, LoadReconcileError, ModuleHandle,
    SpecHostBoundary,
};
pub use interpolate::{
    interpolate_env, InterpolateEnvResponse, InterpolationIssue, MAX_INTERPOLATION_DEPTH,
};
pub use isolate::{
    plan_isolate, IsolateNotification, IsolatePlan, IsolateSnapshot, IsolateTarget, NewGlobalRealm,
    NewLocalRealm, ProviderSnapshot, RealmId, RealmTransfer,
};
pub use journal::{
    apply_changes, apply_journal, detach, diff_options, find_entry, flatten, merge_journal,
    merge_records, place, reconcile, ChangeValue, Conflict, FlatEntry, Journal, JournalRecord,
    ParentTarget,
};
pub use json::dump_json;
pub use patch::{
    apply_patches, embedded_list, route_journal, EmbeddedKey, EntryOwner, OverrideIndex,
    PatchIndex, PatchOptions, PatchResult, RouteResult,
};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{
    deep_equal, ConfigObject, ConfigValue, DiagnosticWarning, PathSegment, SourceLocation,
    GROUP_NAME,
};
pub use yaml::{
    dump_yaml, parse_yaml, resolve_core_scalar, scan_scalar_utf16, seek, seek_expr,
    unresolved_aliases, LineCounter, ParsedDocument, Utf16Range, YamlError, YamlNode,
    YamlScalarStyle, MAX_EVAL_DEPTH, MAX_EVAL_NODES,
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
