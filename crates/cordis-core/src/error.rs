use crate::diagnostics::{Place, Timestamp, format_pending_details};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FiberErrorCode {
    NotRunning,
    Disposed,
    Pending,
    AsyncDisposalRequired,
    StaleContext,
    Timeout,
    CircularDependency,
}

impl FiberErrorCode {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberTimeoutDetails {
    pub phase: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorOrigin {
    pub place: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FiberErrorDetails {
    #[serde(default)]
    pub timeout: Option<FiberTimeoutDetails>,
    #[serde(default)]
    pub origin: Option<ErrorOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberError {
    pub code: FiberErrorCode,
    pub message: String,
    pub missing: Option<Vec<String>>,
    pub component: Option<String>,
    pub suggestions: Option<Box<BTreeMap<String, Vec<String>>>>,
    pub cycle: Option<Vec<String>>,
    #[serde(default)]
    pub details: Option<Box<FiberErrorDetails>>,
}

impl FiberError {
    #[track_caller]
    fn base(code: FiberErrorCode, message: String, timeout: Option<FiberTimeoutDetails>) -> Self {
        Self {
            code,
            message,
            missing: None,
            component: None,
            suggestions: None,
            cycle: None,
            details: Some(Box::new(FiberErrorDetails {
                timeout,
                origin: Some(*ErrorOrigin::capture()),
            })),
        }
    }

    #[track_caller]
    pub fn new(code: FiberErrorCode) -> Self {
        Self::base(code, code.default_message().to_owned(), None)
    }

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
            missing: Some(missing),
            ..Self::base(FiberErrorCode::Pending, message, None)
        }
    }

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
            missing: Some(missing),
            component,
            suggestions: Some(Box::new(suggestions)),
            cycle,
            ..Self::base(FiberErrorCode::Pending, message, None)
        }
    }

    #[track_caller]
    pub fn stale_context(expected: u64, actual: u64) -> Self {
        Self::base(
            FiberErrorCode::StaleContext,
            format!(
                "stale context: fiber is at generation {expected}, but context has generation {actual}"
            ),
            None,
        )
    }

    #[track_caller]
    pub fn timeout(phase: &str) -> Self {
        Self::base(
            FiberErrorCode::Timeout,
            format!("fiber {phase} timed out"),
            Some(FiberTimeoutDetails {
                phase: phase.to_owned(),
                timeout_ms: None,
            }),
        )
    }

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
            missing,
            component,
            ..Self::base(
                FiberErrorCode::Timeout,
                message,
                Some(FiberTimeoutDetails {
                    phase: phase.to_owned(),
                    timeout_ms: Some(timeout_ms),
                }),
            )
        }
    }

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
            component,
            cycle: Some(cycle),
            ..Self::base(FiberErrorCode::CircularDependency, message, None)
        }
    }

    pub fn phase(&self) -> Option<&str> {
        self.details
            .as_deref()
            .and_then(|d| d.timeout.as_ref())
            .map(|t| t.phase.as_str())
    }

    pub fn timeout_ms(&self) -> Option<u64> {
        self.details
            .as_deref()
            .and_then(|d| d.timeout.as_ref())
            .and_then(|t| t.timeout_ms)
    }

    pub fn place(&self) -> Option<&str> {
        self.details
            .as_deref()
            .and_then(|d| d.origin.as_ref())
            .map(|o| o.place.as_str())
    }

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSupersededError {
    pub message: String,
}

impl UpdateSupersededError {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub message: String,
    pub path: Vec<String>,
}

impl ValidationIssue {
    pub fn new(message: impl Into<String>) -> Self {
        Self::with_path(message, Vec::new())
    }

    pub fn with_path(message: impl Into<String>, path: Vec<String>) -> Self {
        Self {
            message: message.into(),
            path,
        }
    }
}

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
            .map(|i| {
                if i.path.is_empty() {
                    format!("  - {}", i.message)
                } else {
                    format!("  - {} (at {})", i.message, i.path.join("."))
                }
            })
            .collect();
        Self {
            message: format!("{prefix}:\n{}", formatted.join("\n")),
            issues,
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ValidationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccessErrorKind {
    NotInjected,
    InactiveContext,
    NotProvided,
    CannotSetWithoutProvide,
    CannotSetInMultipleFibers,
    AlreadyDeclared,
    AlreadyRegistered,
    TypeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessError {
    pub kind: AccessErrorKind,
    pub service: String,
    pub message: String,
    #[serde(default)]
    pub origin: Option<Box<ErrorOrigin>>,
}

macro_rules! access_err_simple {
    ($($fn_name:ident => $kind:ident, $fmt:literal);+ $(;)?) => {
        $(
            #[track_caller]
            pub fn $fn_name(service: impl Into<String>) -> Self {
                let s = service.into();
                Self::make(AccessErrorKind::$kind, format!($fmt, s), s)
            }
        )+
    };
}

impl AccessError {
    #[track_caller]
    fn make(kind: AccessErrorKind, message: String, service: String) -> Self {
        Self {
            kind,
            service,
            message,
            origin: Some(ErrorOrigin::capture()),
        }
    }

    access_err_simple! {
        not_injected => NotInjected, "cannot get property \"{}\" without inject";
        inactive_context => InactiveContext, "cannot get required service \"{}\" in inactive context";
        not_provided => NotProvided, "service \"{}\" is not provided";
        cannot_set_without_provide => CannotSetWithoutProvide, "cannot set property \"{}\" without provide";
        cannot_set_in_multiple_fibers => CannotSetInMultipleFibers, "cannot set property \"{}\" in multiple fibers";
    }

    #[track_caller]
    pub fn already_declared(service: impl Into<String>, existing_kind: &str) -> Self {
        let s = service.into();
        Self::make(
            AccessErrorKind::AlreadyDeclared,
            format!("property \"{s}\" is already declared as {existing_kind}"),
            s,
        )
    }

    #[track_caller]
    pub fn already_registered(service: impl Into<String>, owner_fiber: &str) -> Self {
        let s = service.into();
        Self::make(
            AccessErrorKind::AlreadyRegistered,
            format!("service \"{s}\" has been registered at <{owner_fiber}>"),
            s,
        )
    }

    #[track_caller]
    pub fn already_registered_at(
        service: impl Into<String>,
        owner_fiber: &str,
        prior_place: Place,
        prior_registered_at: Timestamp,
    ) -> Self {
        let s = service.into();
        Self::make(
            AccessErrorKind::AlreadyRegistered,
            format!(
                "service \"{s}\" has been registered at <{owner_fiber}> ({prior_place}, {prior_registered_at})"
            ),
            s,
        )
    }

    #[track_caller]
    pub fn type_mismatch(service: impl Into<String>, expected: &'static str) -> Self {
        let s = service.into();
        Self::make(
            AccessErrorKind::TypeMismatch,
            format!("service \"{s}\" does not match expected type `{expected}`"),
            s,
        )
    }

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

    pub fn place(&self) -> Option<&str> {
        self.origin.as_deref().map(|o| o.place.as_str())
    }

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

    #[track_caller]
    pub fn from_panic(payload: Box<dyn std::any::Any + Send>, context: &str) -> Self {
        let place = Place::caller();
        let _at = Timestamp::now();
        let detail = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_owned());
        Self::Panic(format!("{context} panicked: {detail} (at {place})"))
    }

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

    pub fn timestamp(&self) -> Option<Timestamp> {
        match self {
            Self::Fiber(err) => err.timestamp(),
            Self::Access(err) => err.timestamp(),
            _ => None,
        }
    }
}

macro_rules! impl_core_from {
    ($($ty:ty => $var:ident),+ $(,)?) => {
        $(
            impl From<$ty> for CoreError {
                fn from(value: $ty) -> Self {
                    Self::$var(value)
                }
            }
        )+
    };
}

impl_core_from!(
    FiberError => Fiber,
    UpdateSupersededError => UpdateSuperseded,
    ValidationError => Validation,
    AccessError => Access,
    AggregateError => Aggregate,
    String => Custom,
);

impl From<&str> for CoreError {
    fn from(value: &str) -> Self {
        Self::Custom(value.to_owned())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fiber(e) => e.fmt(f),
            Self::UpdateSuperseded(e) => e.fmt(f),
            Self::Validation(e) => e.fmt(f),
            Self::Access(e) => e.fmt(f),
            Self::Aggregate(e) => e.fmt(f),
            Self::Aborted => f.write_str("operation aborted"),
            Self::Panic(msg) | Self::Custom(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CoreError {}
