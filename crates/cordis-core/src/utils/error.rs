use serde::{Deserialize, Serialize};
use std::{any::Any, fmt};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateError {
  pub event: String,
  pub errors: Vec<String>,
  pub message: String,
}
impl AggregateError {
  pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
    let event = event.into();
    Self { message: format!("one or more listeners of event \"{event}\" failed"), event, errors }
  }
}
impl fmt::Display for AggregateError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)?;
    if !self.errors.is_empty() {
      f.write_str(":")?;
      self.errors.iter().try_for_each(|e| write!(f, "\n  - {e}"))?;
    }
    Ok(())
  }
}
impl std::error::Error for AggregateError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreError {
  NotRunning,
  Disposed,
  Pending { missing: Vec<String>, contended: Vec<String> },
  AsyncDisposalRequired,
  StaleContext { expected: u64, actual: u64 },
  Timeout { component: Option<String>, phase: String, timeout_ms: Option<u64> },
  CircularDependency { component: Option<String>, cycle: Vec<String> },
  NotInjected(String),
  InactiveContext(String),
  NotProvided(String),
  CannotSetWithoutProvide(String),
  CannotSetInMultipleFibers(String),
  AlreadyRegistered { service: String, owner: String },
  TypeMismatch { service: String, expected: String },
  Aggregate(AggregateError),
  Aborted,
  Panic(String),
  Custom(String),
  AsyncResolutionRequired(String),
  ValidationFailed(Vec<String>),
}
impl CoreError {
  pub fn aborted() -> Self {
    Self::Aborted
  }
  pub fn custom(msg: impl Into<String>) -> Self {
    Self::Custom(msg.into())
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn from_panic(payload: Box<dyn Any + Send>, ctx: &str) -> Self {
    let d = payload.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "non-string panic payload".to_owned());
    Self::Panic(format!("{ctx} panicked: {d}"))
  }
  pub(crate) fn with_fiber(self, name: &str) -> Self {
    match self {
      Self::Custom(m) if !m.contains(" (at ") => Self::Custom(format!("{m} (at {name})")),
      other => other,
    }
  }
}
pub(crate) fn fmt_pending_reasons(f: &mut fmt::Formatter<'_>, missing: &[String], contended: &[String]) -> fmt::Result {
  match (missing.is_empty(), contended.is_empty()) {
    (true, true) => Ok(()),
    (false, true) => write!(f, ": missing {}", missing.join(", ")),
    (true, false) => write!(f, ": contended {}", contended.join(", ")),
    (false, false) => write!(f, ": missing {}; contended {}", missing.join(", "), contended.join(", ")),
  }
}
impl fmt::Display for CoreError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotRunning => f.write_str("fiber is not running"),
      Self::Disposed => f.write_str("fiber has been disposed"),
      Self::Pending { missing, contended } => {
        f.write_str("fiber is pending")?;
        fmt_pending_reasons(f, missing, contended)
      }
      Self::AsyncDisposalRequired => f.write_str("async disposal required: call dispose().await instead of dispose_sync()"),
      Self::StaleContext { expected, actual } => write!(f, "stale context: fiber is at generation {expected}, but context has generation {actual}"),
      Self::Timeout { component, phase, timeout_ms } => {
        if let Some(n) = component.as_deref().filter(|n| !n.is_empty()) {
          write!(f, "fiber <{n}> {phase} timed out")?
        } else {
          write!(f, "fiber {phase} timed out")?
        }
        timeout_ms.map_or(Ok(()), |ms| write!(f, " after {ms}ms"))
      }
      Self::CircularDependency { component, cycle } => {
        if let Some(n) = component.as_deref().filter(|n| !n.is_empty()) {
          write!(f, "circular dependency detected for fiber <{n}>")?
        } else {
          f.write_str("circular dependency detected")?
        }
        if cycle.is_empty() { Ok(()) } else { write!(f, ": {}", cycle.join(" -> ")) }
      }
      Self::NotInjected(s) => write!(f, "cannot get property \"{s}\" without inject"),
      Self::InactiveContext(s) => write!(f, "cannot get required service \"{s}\" in inactive context"),
      Self::NotProvided(s) => write!(f, "service \"{s}\" is not provided"),
      Self::CannotSetWithoutProvide(s) => write!(f, "cannot set property \"{s}\" without provide"),
      Self::CannotSetInMultipleFibers(s) => write!(f, "cannot set property \"{s}\" in multiple fibers"),
      Self::AlreadyRegistered { service, owner } => write!(f, "service \"{service}\" has been registered at <{owner}>"),
      Self::TypeMismatch { service, expected } => write!(f, "service \"{service}\" does not match expected type `{expected}`"),
      Self::Aggregate(e) => e.fmt(f),
      Self::Aborted => f.write_str("operation aborted"),
      Self::Panic(m) | Self::Custom(m) => f.write_str(m),
      Self::AsyncResolutionRequired(s) => write!(f, "service \"{s}\" requires async resolution: call service_async().await instead of service()"),
      Self::ValidationFailed(issues) if issues.is_empty() => f.write_str("container validation failed"),
      Self::ValidationFailed(issues) => {
        f.write_str("container validation failed:")?;
        issues.iter().try_for_each(|issue| write!(f, "\n  - {issue}"))
      }
    }
  }
}
impl std::error::Error for CoreError {}
impl_from! { AggregateError => CoreError: |v| Self::Aggregate(v); String => CoreError: |v| Self::Custom(v); &str => CoreError: |v| Self::Custom(v.to_owned()); }
