use crate::error::CoreError;
use crate::events::{EventKey, SyncMode};
use crate::fiber::{Fiber, FiberState};

/// Event emitted when a component fiber is registered or removed on disposal.
pub struct FiberLifecycleEvent;
impl EventKey for FiberLifecycleEvent {
    const NAME: &'static str = "fiber";
    type Mode = SyncMode;
    type Payload = Fiber;
    type Output = ();
}

/// Event emitted when a fiber is reassigned by [`super::ComponentRegistry::replace`].
pub struct ReplaceEvent;
impl EventKey for ReplaceEvent {
    const NAME: &'static str = "replace";
    type Mode = SyncMode;
    type Payload = Fiber;
    type Output = ();
}

/// Payload for [`StatusEvent`].
#[derive(Clone)]
pub struct StatusChange {
    pub fiber: Fiber,
    pub old_state: FiberState,
}

/// Event emitted when a fiber transitions to a new [`FiberState`].
pub struct StatusEvent;
impl EventKey for StatusEvent {
    const NAME: &'static str = "status";
    type Mode = SyncMode;
    type Payload = StatusChange;
    type Output = ();
}

/// Payload for [`ErrorEvent`].
#[derive(Clone)]
pub struct FiberErrorReport {
    pub fiber: Fiber,
    pub error: CoreError,
}

/// Event emitted when an unthrowable error occurs in a fiber (e.g. during disposal).
pub struct ErrorEvent;
impl EventKey for ErrorEvent {
    const NAME: &'static str = "error";
    type Mode = SyncMode;
    type Payload = FiberErrorReport;
    type Output = ();
}
