use std::fmt;

use serde::{Deserialize, Serialize};

use crate::group::GroupAction;
use crate::isolate::IsolatePlan;
use crate::value::{ConfigValue, DiagnosticWarning, PathSegment, SourceLocation};

/// Opaque handle returned by a host after importing a plugin/component module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleHandle {
    pub id: String,
    pub resolved_specifier: String,
}

/// Structured error returned across the `SpecHostBoundary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
    pub code: String,
    pub message: String,
    pub location: Option<SourceLocation>,
}

impl HostError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
        }
    }

    pub fn with_location(mut self, location: SourceLocation) -> Self {
        self.location = Some(location);
        self
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HostError {}

/// Narrow host adapter trait separating pure Rust config state transitions from
/// runtime-specific behaviors (JS `!!js` evaluation, dynamic ESM/CJS module loading,
/// live `Context` isolate prototype rewiring, and group fiber lifecycle execution).
///
/// The JS runtime implements this boundary over WASM + `serde`, while future
/// native-only runtimes can implement it directly in Rust with a sandboxed DSL
/// and static plugin registry without modifying `cordis-spec`.
pub trait SpecHostBoundary {
    /// Evaluate a `!!js` expression node against the host's live evaluation context.
    fn evaluate_expr(
        &mut self,
        expr: &str,
        path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError>;

    /// Resolve and import a dynamic plugin/component module relative to `base_url`.
    fn import_module(
        &mut self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError>;

    /// Execute keyed group lifecycle actions (`Create`, `Update`, `Remove`).
    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError>;

    /// Apply an isolation map update plan to the host's live service registry.
    fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError>;

    /// Report a non-fatal diagnostic warning emitted by patching or journaling.
    fn report_warning(&mut self, warning: &DiagnosticWarning);
}
