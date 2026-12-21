use crate::fiber::AbortSignal;
use serde::{Deserialize, Serialize};

/// Options controlling listener registration order and filter behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOptions {
    /// Insert the listener before existing listeners for the same event.
    pub prepend: bool,
    /// Receive dispatches regardless of the source context's filter predicate.
    pub global: bool,
}

impl EventOptions {
    pub fn prepend() -> Self {
        Self {
            prepend: true,
            global: false,
        }
    }

    pub fn global() -> Self {
        Self {
            prepend: false,
            global: true,
        }
    }
}

/// Options controlling cascade middleware dispatch.
#[derive(Clone, Default)]
pub struct CascadeOptions {
    /// Optional [`AbortSignal`] checked before dispatch, before each `next()`
    /// step, and before invoking the inner handler.
    pub signal: Option<AbortSignal>,
}

impl CascadeOptions {
    /// Creates [`CascadeOptions`] configured with the given [`AbortSignal`].
    pub fn with_signal(signal: AbortSignal) -> Self {
        Self {
            signal: Some(signal),
        }
    }
}
