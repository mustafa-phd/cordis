#![forbid(unsafe_code)]

pub mod extract;
pub mod group;
pub mod host;
pub mod isolate;
pub mod json;
pub mod schema;
pub mod value;
pub mod wire;

pub use extract::ConfigExtractError;
pub use group::{GroupAction, diff_group};
pub use host::{HostError, ModuleHandle, SpecHostBoundary};
pub use isolate::{
    IsolateNotification, IsolatePlan, IsolateSnapshot, IsolateTarget, NewGlobalRealm,
    NewLocalRealm, ProviderSnapshot, RealmId, RealmTransfer, plan_isolate,
};
pub use json::{dump_json, dump_json_array};
pub use schema::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
pub use value::{
    ConfigObject, ConfigValue, DiagnosticWarning, GROUP_NAME, PathSegment, SourceLocation,
    deep_equal,
};
pub use wire::{decode_wire, encode_wire};
