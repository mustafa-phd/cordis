//! Source locations, monotonic timestamps, dependency graph snapshots, and pending diagnostics.

mod graph;
mod location;
mod pending;
mod suggestions;

pub use graph::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
pub use location::{Place, Timestamp, format_utc};
pub use suggestions::{
    DEFAULT_MAX_SUGGESTION_DISTANCE, PendingDiagnostic, find_closest_services,
    format_pending_details, levenshtein,
};

pub(crate) use pending::{collect_pending_diagnostic, collect_pending_diagnostics};
