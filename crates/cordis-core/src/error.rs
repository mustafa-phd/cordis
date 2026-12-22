//! Core error types for fibers, service access, config validation, and event dispatch.

use crate::diagnostics::format_pending_details;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

macro_rules! impl_msg_error {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message) }
            }
            impl std::error::Error for $ty {}
        )+
    };
}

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
pub struct FiberError {
    pub code: FiberErrorCode,
    pub message: String,
    pub missing: Option<Vec<String>>,
    pub component: Option<String>,
    pub suggestions: Option<Box<BTreeMap<String, Vec<String>>>>,
    pub cycle: Option<Vec<String>>,
    #[serde(default)]
    timeout: Option<Box<(String, Option<u64>)>>,
}

impl FiberError {
    fn base(code: FiberErrorCode, message: String) -> Self {
        Self {
            code,
            message,
            missing: None,
            component: None,
            suggestions: None,
            cycle: None,
            timeout: None,
        }
    }
    methods! {
        pub fn new(code: FiberErrorCode) -> Self => Self::base(code, code.default_message().to_owned());
        pub fn stale_context(expected: u64, actual: u64) -> Self => Self::base(FiberErrorCode::StaleContext, format!("stale context: fiber is at generation {expected}, but context has generation {actual}"));
        pub fn timeout(phase: &str) -> Self => Self { timeout: Some(Box::new((phase.to_owned(), None))), ..Self::base(FiberErrorCode::Timeout, format!("fiber {phase} timed out")) };
        pub fn phase(&self) -> Option<&str> => self.timeout.as_ref().map(|t| t.0.as_str());
        pub fn timeout_ms(&self) -> Option<u64> => self.timeout.as_ref().and_then(|t| t.1);
    }
    pub fn pending(missing: Vec<String>) -> Self {
        let msg = if missing.is_empty() {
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
            ..Self::base(FiberErrorCode::Pending, msg)
        }
    }
    pub fn pending_with_details(
        component: Option<String>,
        missing: Vec<String>,
        suggestions: BTreeMap<String, Vec<String>>,
        cycle: Option<Vec<String>>,
    ) -> Self {
        let prefix = match component.as_deref() {
            Some(n) if !n.is_empty() => format!("fiber <{n}> is pending"),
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
            ..Self::base(FiberErrorCode::Pending, message)
        }
    }
    pub fn timeout_with_details(
        component: Option<String>,
        phase: &str,
        timeout_ms: u64,
        missing: Option<Vec<String>>,
    ) -> Self {
        let missing = missing.filter(|d| !d.is_empty());
        let base = match component.as_deref() {
            Some(n) if !n.is_empty() => {
                format!("fiber <{n}> {phase} timed out after {timeout_ms}ms")
            }
            _ => format!("fiber {phase} timed out after {timeout_ms}ms"),
        };
        let message = missing.as_deref().map_or(base.clone(), |d| {
            format!("{base}: missing {}", d.join(", "))
        });
        Self {
            missing,
            component,
            timeout: Some(Box::new((phase.to_owned(), Some(timeout_ms)))),
            ..Self::base(FiberErrorCode::Timeout, message)
        }
    }
    pub fn circular_dependency(component: Option<String>, cycle: Vec<String>) -> Self {
        let prefix = match component.as_deref() {
            Some(n) if !n.is_empty() => format!("circular dependency detected for fiber <{n}>"),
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
            ..Self::base(FiberErrorCode::CircularDependency, message)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSupersededError {
    pub message: String,
}
impl_default_new!(UpdateSupersededError);
impl UpdateSupersededError {
    methods! { pub fn new() -> Self => Self { message: "update superseded before it was accepted".to_owned() }; }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub message: String,
    pub path: Vec<String>,
}
impl ValidationIssue {
    methods! {
        pub fn new(message: impl Into<String>) -> Self => Self { message: message.into(), path: Vec::new() };
        pub fn with_path(message: impl Into<String>, path: Vec<String>) -> Self => Self { message: message.into(), path };
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub issues: Vec<ValidationIssue>,
    pub message: String,
}
impl ValidationError {
    methods! { pub fn new(issues: Vec<ValidationIssue>) -> Self => Self::with_prefix(issues, "invalid config"); }
    pub fn with_prefix(issues: Vec<ValidationIssue>, prefix: &str) -> Self {
        let lines: Vec<String> = issues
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
            message: format!("{prefix}:\n{}", lines.join("\n")),
            issues,
        }
    }
}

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
}

macro_rules! access_err_ctor {
    ($($f:ident $(($a:ident : $t:ty))? => $k:ident, $fmt:literal);+ $(;)?) => {
        $(pub fn $f(service: impl Into<String> $(, $a: $t)?) -> Self {
            let s = service.into();
            Self { kind: AccessErrorKind::$k, message: format!($fmt, s $(, $a)?), service: s }
        })+
    };
}
impl AccessError {
    access_err_ctor! {
        not_injected => NotInjected, "cannot get property \"{}\" without inject";
        inactive_context => InactiveContext, "cannot get required service \"{}\" in inactive context";
        not_provided => NotProvided, "service \"{}\" is not provided";
        cannot_set_without_provide => CannotSetWithoutProvide, "cannot set property \"{}\" without provide";
        cannot_set_in_multiple_fibers => CannotSetInMultipleFibers, "cannot set property \"{}\" in multiple fibers";
        already_declared(kind: &str) => AlreadyDeclared, "property \"{}\" is already declared as {}";
        already_registered(owner: &str) => AlreadyRegistered, "service \"{}\" has been registered at <{}>";
        type_mismatch(expected: &'static str) => TypeMismatch, "service \"{}\" does not match expected type `{}`";
    }
}

impl_msg_error!(
    FiberError,
    UpdateSupersededError,
    ValidationError,
    AccessError
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateError {
    pub event: String,
    pub errors: Vec<String>,
    pub message: String,
}
impl AggregateError {
    pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
        let event = event.into();
        Self {
            message: format!("one or more listeners of event \"{event}\" failed"),
            event,
            errors,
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
pub enum CoreErrorKind {
    Fiber(FiberError),
    UpdateSuperseded(UpdateSupersededError),
    Validation(ValidationError),
    Access(AccessError),
    Aggregate(AggregateError),
    Aborted,
    Panic(String),
    Custom(String),
}
impl fmt::Display for CoreErrorKind {
    methods! { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result => match self { Self::Fiber(e) => e.fmt(f), Self::UpdateSuperseded(e) => e.fmt(f), Self::Validation(e) => e.fmt(f), Self::Access(e) => e.fmt(f), Self::Aggregate(e) => e.fmt(f), Self::Aborted => f.write_str("operation aborted"), Self::Panic(m) | Self::Custom(m) => f.write_str(m) }; }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CoreError(Box<CoreErrorKind>);

impl CoreError {
    methods! {
        pub fn new(kind: CoreErrorKind) -> Self => Self(Box::new(kind));
        pub fn kind(&self) -> &CoreErrorKind => &self.0;
        pub fn into_kind(self) -> CoreErrorKind => *self.0;
        pub fn aborted() -> Self => Self::new(CoreErrorKind::Aborted);
        pub fn custom(msg: impl Into<String>) -> Self => Self::new(CoreErrorKind::Custom(msg.into()));
    }
    pub fn from_panic(payload: Box<dyn std::any::Any + Send>, ctx: &str) -> Self {
        let d = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_owned());
        Self::new(CoreErrorKind::Panic(format!("{ctx} panicked: {d}")))
    }
}
impl std::ops::Deref for CoreError {
    type Target = CoreErrorKind;
    methods! { fn deref(&self) -> &Self::Target => &self.0; }
}
impl From<CoreErrorKind> for CoreError {
    methods! { fn from(kind: CoreErrorKind) -> Self => Self::new(kind); }
}
macro_rules! impl_core_from { ($($ty:ty => $var:ident),+ $(,)?) => { $(impl From<$ty> for CoreError { fn from(v: $ty) -> Self { Self::new(CoreErrorKind::$var(v)) } })+ }; }
impl_core_from!(FiberError => Fiber, UpdateSupersededError => UpdateSuperseded, ValidationError => Validation, AccessError => Access, AggregateError => Aggregate, String => Custom);
impl From<&str> for CoreError {
    methods! { fn from(v: &str) -> Self => Self::custom(v); }
}
impl fmt::Display for CoreError {
    methods! { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result => self.0.fmt(f); }
}
impl std::error::Error for CoreError {}
