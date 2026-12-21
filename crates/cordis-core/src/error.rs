use crate::diagnostics::{Place, Timestamp, format_pending_details};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Machine-readable lifecycle error code for [`FiberError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FiberErrorCode {
    /// The fiber is not in a running state (`Loading`, `Active`, or `Updating`).
    NotRunning,
    /// The fiber has been permanently disposed.
    Disposed,
    /// The fiber settled in `Pending` because required services are unavailable.
    Pending,
    /// Synchronous disposal was requested on an effect tree containing an asynchronous disposer.
    AsyncDisposalRequired,
    /// The context belongs to a previous activation generation of its owning fiber.
    StaleContext,
    /// A fiber lifecycle phase (apply or dispose) exceeded its configured timeout.
    Timeout,
    /// A circular dependency between components was detected.
    CircularDependency,
}

impl FiberErrorCode {
    /// Returns the default Cordis message for this error code.
    pub fn default_message(self) -> &'static str {
        match self {
            Self::NotRunning => "fiber is not running",
            Self::Disposed => "fiber has been disposed",
            Self::Pending => "fiber is pending",
            Self::AsyncDisposalRequired => {
                "async disposal required: call dispose().await instead of dispose_sync()"
            }
            Self::StaleContext => "stale context: fiber has moved to a newer generation",
            Self::Timeout => "fiber lifecycle operation timed out",
            Self::CircularDependency => "circular dependency detected",
        }
    }
}

/// Structured timeout metadata recorded on a [`FiberErrorCode::Timeout`] error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberTimeoutDetails {
    /// Lifecycle phase (`"apply"` or `"dispose"`) that timed out.
    pub phase: String,
    /// Configured timeout duration in milliseconds, if known.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Recorded provenance metadata (caller source location and UTC timestamp)
/// attached to structured runtime errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorOrigin {
    /// Source call-site location (`file:line:col`).
    pub place: String,
    /// Creation timestamp.
    pub timestamp: Timestamp,
}

impl ErrorOrigin {
    #[track_caller]
    fn capture() -> Box<Self> {
        Box::new(Self {
            place: Place::caller().to_string(),
            timestamp: Timestamp::now(),
        })
    }
}

/// Boxed auxiliary metadata attached to a [`FiberError`] (timeout details and
/// caller provenance), stored behind a single pointer to keep `FiberError` compact.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FiberErrorDetails {
    /// Structured timeout phase and duration details when `code == FiberErrorCode::Timeout`.
    #[serde(default)]
    pub timeout: Option<FiberTimeoutDetails>,
    /// Caller source location and creation timestamp.
    #[serde(default)]
    pub origin: Option<ErrorOrigin>,
}

/// An operation cannot complete in the fiber's current lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberError {
    /// Lifecycle condition that prevented the operation.
    pub code: FiberErrorCode,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Required services unavailable when the awaited fiber settled in `Pending` or timed out.
    pub missing: Option<Vec<String>>,
    /// Display name of the affected component, if known.
    pub component: Option<String>,
    /// Closest registered service names (within edit distance 2) for missing tokens.
    pub suggestions: Option<Box<BTreeMap<String, Vec<String>>>>,
    /// Detected circular dependency chain across blocked components, if any.
    pub cycle: Option<Vec<String>>,
    /// Auxiliary timeout and caller provenance details, boxed to keep `FiberError` compact.
    #[serde(default)]
    pub details: Option<Box<FiberErrorDetails>>,
}

impl FiberError {
    #[track_caller]
    fn origin_only() -> Option<Box<FiberErrorDetails>> {
        Some(Box::new(FiberErrorDetails {
            timeout: None,
            origin: Some(*ErrorOrigin::capture()),
        }))
    }

    /// Creates a new [`FiberError`] with the default message for `code`.
    #[track_caller]
    pub fn new(code: FiberErrorCode) -> Self {
        Self {
            code,
            message: code.default_message().to_owned(),
            missing: None,
            component: None,
            suggestions: None,
            cycle: None,
            details: Self::origin_only(),
        }
    }

    /// Creates a `PENDING` [`FiberError`] listing the missing required services.
    #[track_caller]
    pub fn pending(missing: Vec<String>) -> Self {
        let message = if missing.is_empty() {
            FiberErrorCode::Pending.default_message().to_owned()
        } else {
            format!(
                "{}: missing {}",
                FiberErrorCode::Pending.default_message(),
                missing.join(", ")
            )
        };
        Self {
            code: FiberErrorCode::Pending,
            message,
            missing: Some(missing),
            component: None,
            suggestions: None,
            cycle: None,
            details: Self::origin_only(),
        }
    }

    /// Creates an enriched `PENDING` [`FiberError`] with component identity,
    /// missing services, typo suggestions, and an optional circular dependency chain.
    #[track_caller]
    pub fn pending_with_details(
        component: Option<String>,
        missing: Vec<String>,
        suggestions: BTreeMap<String, Vec<String>>,
        cycle: Option<Vec<String>>,
    ) -> Self {
        let prefix = match component.as_deref() {
            Some(name) if !name.is_empty() => format!("fiber <{name}> is pending"),
            _ => FiberErrorCode::Pending.default_message().to_owned(),
        };
        let message = if missing.is_empty() {
            prefix
        } else {
            format!(
                "{prefix}: {}",
                format_pending_details(&missing, Some(&suggestions), cycle.as_deref())
            )
        };
        Self {
            code: FiberErrorCode::Pending,
            message,
            missing: Some(missing),
            component,
            suggestions: Some(Box::new(suggestions)),
            cycle,
            details: Self::origin_only(),
        }
    }

    /// Creates a `STALE_CONTEXT` [`FiberError`] when a context generation lags behind its fiber.
    #[track_caller]
    pub fn stale_context(expected: u64, actual: u64) -> Self {
        Self {
            code: FiberErrorCode::StaleContext,
            message: format!(
                "stale context: fiber is at generation {expected}, but context has generation {actual}"
            ),
            missing: None,
            component: None,
            suggestions: None,
            cycle: None,
            details: Self::origin_only(),
        }
    }

    /// Creates a `TIMEOUT` [`FiberError`] when a lifecycle phase exceeds its deadline.
    #[track_caller]
    pub fn timeout(phase: &str) -> Self {
        Self {
            code: FiberErrorCode::Timeout,
            message: format!("fiber {phase} timed out"),
            missing: None,
            component: None,
            suggestions: None,
            cycle: None,
            details: Some(Box::new(FiberErrorDetails {
                timeout: Some(FiberTimeoutDetails {
                    phase: phase.to_owned(),
                    timeout_ms: None,
                }),
                origin: Some(*ErrorOrigin::capture()),
            })),
        }
    }

    /// Creates an enriched `TIMEOUT` [`FiberError`] recording the component name,
    /// lifecycle phase, configured timeout duration in milliseconds, and any missing
    /// dependencies.
    #[track_caller]
    pub fn timeout_with_details(
        component: Option<String>,
        phase: &str,
        timeout_ms: u64,
        missing: Option<Vec<String>>,
    ) -> Self {
        let missing = missing.filter(|deps| !deps.is_empty());
        let base = match component.as_deref() {
            Some(name) if !name.is_empty() => {
                format!("fiber <{name}> {phase} timed out after {timeout_ms}ms")
            }
            _ => format!("fiber {phase} timed out after {timeout_ms}ms"),
        };
        let message = match missing.as_deref() {
            Some(deps) => format!("{base}: missing {}", deps.join(", ")),
            None => base,
        };
        Self {
            code: FiberErrorCode::Timeout,
            message,
            missing,
            component,
            suggestions: None,
            cycle: None,
            details: Some(Box::new(FiberErrorDetails {
                timeout: Some(FiberTimeoutDetails {
                    phase: phase.to_owned(),
                    timeout_ms: Some(timeout_ms),
                }),
                origin: Some(*ErrorOrigin::capture()),
            })),
        }
    }

    /// Creates a `CIRCULAR_DEPENDENCY` [`FiberError`] with the ordered cycle chain.
    #[track_caller]
    pub fn circular_dependency(component: Option<String>, cycle: Vec<String>) -> Self {
        let prefix = match component.as_deref() {
            Some(name) if !name.is_empty() => {
                format!("circular dependency detected for fiber <{name}>")
            }
            _ => FiberErrorCode::CircularDependency
                .default_message()
                .to_owned(),
        };
        let message = if cycle.is_empty() {
            prefix
        } else {
            format!("{prefix}: {}", cycle.join(" -> "))
        };
        Self {
            code: FiberErrorCode::CircularDependency,
            message,
            missing: None,
            component,
            suggestions: None,
            cycle: Some(cycle),
            details: Self::origin_only(),
        }
    }

    /// Returns the lifecycle phase (`"apply"` or `"dispose"`) that timed out, if applicable.
    pub fn phase(&self) -> Option<&str> {
        self.details
            .as_deref()
            .and_then(|d| d.timeout.as_ref())
            .map(|t| t.phase.as_str())
    }

    /// Returns the configured timeout duration in milliseconds, if applicable.
    pub fn timeout_ms(&self) -> Option<u64> {
        self.details
            .as_deref()
            .and_then(|d| d.timeout.as_ref())
            .and_then(|t| t.timeout_ms)
    }

    /// Returns the recorded caller location (`file:line:col`), if captured.
    pub fn place(&self) -> Option<&str> {
        self.details
            .as_deref()
            .and_then(|d| d.origin.as_ref())
            .map(|o| o.place.as_str())
    }

    /// Returns the recorded creation timestamp, if captured.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.details
            .as_deref()
            .and_then(|d| d.origin.as_ref())
            .map(|o| o.timestamp)
    }
}

impl fmt::Display for FiberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.place() {
            Some(place) => write!(f, "{} (at {place})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for FiberError {}

/// A configuration update was superseded by a newer valid update or by fiber
/// disposal before it was accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSupersededError {
    pub message: String,
}

impl UpdateSupersededError {
    /// Creates a new [`UpdateSupersededError`].
    pub fn new() -> Self {
        Self {
            message: "update superseded before it was accepted".to_owned(),
        }
    }
}

impl Default for UpdateSupersededError {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for UpdateSupersededError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpdateSupersededError {}

/// A single validation issue reported by a component configuration validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub message: String,
    pub path: Vec<String>,
}

impl ValidationIssue {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            path: Vec::new(),
        }
    }

    pub fn with_path(message: impl Into<String>, path: Vec<String>) -> Self {
        Self {
            message: message.into(),
            path,
        }
    }
}

/// Error returned when a configuration value fails validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub issues: Vec<ValidationIssue>,
    pub message: String,
}

impl ValidationError {
    pub fn new(issues: Vec<ValidationIssue>) -> Self {
        Self::with_prefix(issues, "invalid config")
    }

    pub fn with_prefix(issues: Vec<ValidationIssue>, prefix: &str) -> Self {
        let formatted: Vec<String> = issues
            .iter()
            .map(|issue| {
                if issue.path.is_empty() {
                    format!("  - {}", issue.message)
                } else {
                    format!("  - {} (at {})", issue.message, issue.path.join("."))
                }
            })
            .collect();
        let message = format!("{prefix}:\n{}", formatted.join("\n"));
        Self { issues, message }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Machine-readable kind for [`AccessError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccessErrorKind {
    /// Attempted to access a service without declaring it in `inject`.
    NotInjected,
    /// Attempted to access a declared service from an inactive fiber.
    InactiveContext,
    /// Attempted to access a service that has not been provided in the realm.
    NotProvided,
    /// Attempted to set a service that has not been provided in the realm.
    CannotSetWithoutProvide,
    /// Attempted to set a service that is provided by a different fiber.
    CannotSetInMultipleFibers,
    /// Attempted to declare a property/service name already declared with a different kind.
    AlreadyDeclared,
    /// Attempted to register a service already registered in the same isolation realm.
    AlreadyRegistered,
    /// The registered service implementation does not match the requested Rust type.
    TypeMismatch,
}

/// Error returned by typed service registry operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessError {
    pub kind: AccessErrorKind,
    pub service: String,
    pub message: String,
    /// Caller source location and creation timestamp, boxed to keep `AccessError` compact.
    #[serde(default)]
    pub origin: Option<Box<ErrorOrigin>>,
}

impl AccessError {
    #[track_caller]
    pub fn not_injected(service: impl Into<String>) -> Self {
        let service = service.into();
        let message = format!("cannot get property \"{service}\" without inject");
        Self {
            kind: AccessErrorKind::NotInjected,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn inactive_context(service: impl Into<String>) -> Self {
        let service = service.into();
        let message = format!("cannot get required service \"{service}\" in inactive context");
        Self {
            kind: AccessErrorKind::InactiveContext,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn not_provided(service: impl Into<String>) -> Self {
        let service = service.into();
        let message = format!("service \"{service}\" is not provided");
        Self {
            kind: AccessErrorKind::NotProvided,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn cannot_set_without_provide(service: impl Into<String>) -> Self {
        let service = service.into();
        let message = format!("cannot set property \"{service}\" without provide");
        Self {
            kind: AccessErrorKind::CannotSetWithoutProvide,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn cannot_set_in_multiple_fibers(service: impl Into<String>) -> Self {
        let service = service.into();
        let message = format!("cannot set property \"{service}\" in multiple fibers");
        Self {
            kind: AccessErrorKind::CannotSetInMultipleFibers,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn already_declared(service: impl Into<String>, existing_kind: &str) -> Self {
        let service = service.into();
        let message = format!("property \"{service}\" is already declared as {existing_kind}");
        Self {
            kind: AccessErrorKind::AlreadyDeclared,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn already_registered(service: impl Into<String>, owner_fiber: &str) -> Self {
        let service = service.into();
        let message = format!("service \"{service}\" has been registered at <{owner_fiber}>");
        Self {
            kind: AccessErrorKind::AlreadyRegistered,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    /// Creates an [`AccessErrorKind::AlreadyRegistered`] error including the prior
    /// registration's caller [`Place`] and [`Timestamp`].
    #[track_caller]
    pub fn already_registered_at(
        service: impl Into<String>,
        owner_fiber: &str,
        prior_place: Place,
        prior_registered_at: Timestamp,
    ) -> Self {
        let service = service.into();
        let message = format!(
            "service \"{service}\" has been registered at <{owner_fiber}> ({prior_place}, {prior_registered_at})"
        );
        Self {
            kind: AccessErrorKind::AlreadyRegistered,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    #[track_caller]
    pub fn type_mismatch(service: impl Into<String>, expected: &'static str) -> Self {
        let service = service.into();
        let message = format!("service \"{service}\" does not match expected type `{expected}`");
        Self {
            kind: AccessErrorKind::TypeMismatch,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    /// Overrides the recorded caller [`Place`] (useful when an error is
    /// constructed inside a closure on behalf of an outer `#[track_caller]`
    /// entry point).
    pub fn with_place(mut self, place: Place) -> Self {
        match self.origin.as_deref_mut() {
            Some(origin) => origin.place = place.to_string(),
            None => {
                self.origin = Some(Box::new(ErrorOrigin {
                    place: place.to_string(),
                    timestamp: Timestamp::now(),
                }));
            }
        }
        self
    }

    /// Returns the recorded caller location (`file:line:col`), if captured.
    pub fn place(&self) -> Option<&str> {
        self.origin.as_deref().map(|o| o.place.as_str())
    }

    /// Returns the recorded creation timestamp, if captured.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.origin.as_deref().map(|o| o.timestamp)
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.place() {
            Some(place) => write!(f, "{} (at {place})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for AccessError {}

/// Error returned when one or more listeners of an event fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateError {
    pub event: String,
    pub errors: Vec<String>,
    pub message: String,
}

impl AggregateError {
    pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
        let event = event.into();
        let message = format!("one or more listeners of event \"{event}\" failed");
        Self {
            event,
            errors,
            message,
        }
    }
}

impl fmt::Display for AggregateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if !self.errors.is_empty() {
            f.write_str(":")?;
            for err in &self.errors {
                write!(f, "\n  - {err}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for AggregateError {}

/// Unified error type across Cordis core operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreError {
    Fiber(FiberError),
    UpdateSuperseded(UpdateSupersededError),
    Validation(ValidationError),
    Access(AccessError),
    Aggregate(AggregateError),
    Aborted,
    Panic(String),
    Custom(String),
}

impl CoreError {
    #[track_caller]
    pub fn custom(msg: impl Into<String>) -> Self {
        let place = Place::caller();
        let _at = Timestamp::now();
        Self::Custom(format!("{} (at {place})", msg.into()))
    }

    /// Converts a caught unwind panic payload into a structured [`CoreError::Panic`].
    #[track_caller]
    pub fn from_panic(payload: Box<dyn std::any::Any + Send>, context: &str) -> Self {
        let place = Place::caller();
        let _at = Timestamp::now();
        let detail = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_owned()
        };
        Self::Panic(format!("{context} panicked: {detail} (at {place})"))
    }

    /// Returns the recorded caller location (`file:line:col`) if available on this error.
    pub fn place(&self) -> Option<&str> {
        match self {
            Self::Fiber(err) => err.place(),
            Self::Access(err) => err.place(),
            Self::Panic(msg) | Self::Custom(msg) => msg
                .rsplit_once(" (at ")
                .and_then(|(_, rest)| rest.strip_suffix(')')),
            _ => None,
        }
    }

    /// Returns the recorded creation timestamp if available on this error.
    pub fn timestamp(&self) -> Option<Timestamp> {
        match self {
            Self::Fiber(err) => err.timestamp(),
            Self::Access(err) => err.timestamp(),
            _ => None,
        }
    }
}

impl From<FiberError> for CoreError {
    fn from(value: FiberError) -> Self {
        Self::Fiber(value)
    }
}

impl From<UpdateSupersededError> for CoreError {
    fn from(value: UpdateSupersededError) -> Self {
        Self::UpdateSuperseded(value)
    }
}

impl From<ValidationError> for CoreError {
    fn from(value: ValidationError) -> Self {
        Self::Validation(value)
    }
}

impl From<AccessError> for CoreError {
    fn from(value: AccessError) -> Self {
        Self::Access(value)
    }
}

impl From<AggregateError> for CoreError {
    fn from(value: AggregateError) -> Self {
        Self::Aggregate(value)
    }
}

impl From<String> for CoreError {
    fn from(value: String) -> Self {
        Self::Custom(value)
    }
}

impl From<&str> for CoreError {
    fn from(value: &str) -> Self {
        Self::Custom(value.to_owned())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fiber(err) => err.fmt(f),
            Self::UpdateSuperseded(err) => err.fmt(f),
            Self::Validation(err) => err.fmt(f),
            Self::Access(err) => err.fmt(f),
            Self::Aggregate(err) => err.fmt(f),
            Self::Aborted => f.write_str("operation aborted"),
            Self::Panic(msg) => f.write_str(msg),
            Self::Custom(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CoreError {}
