#[cfg(doc)]
use crate::context::Context;
use crate::error::CoreError;
use crate::events::{AsyncCascadeMode, EventKey};
use futures_util::future::BoxFuture;
use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use super::state::Fiber;

/// Event dispatched on a fiber's own emitter when a validated configuration update is accepted.
///
/// Calling `next()` marks the execution for restart; omitting `next()` applies the update in place.
pub struct FiberUpdateEvent;

impl EventKey for FiberUpdateEvent {
    const NAME: &'static str = "update";
    type Mode = AsyncCascadeMode;
    type Payload = Arc<dyn Any + Send + Sync>;
    type Output = ();
}

/// Async validator callback passed into [`FiberConfigHook`].
pub type ValidateFn = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

/// Custom configuration validator hook for [`FiberOptions`].
pub type FiberConfigHook = Arc<
    dyn Fn(
            Fiber,
            Arc<dyn Any + Send + Sync>,
            ValidateFn,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

/// Commit hook invoked synchronously when a validated update is accepted.
pub type FiberCommitHook = Arc<dyn Fn(&Fiber, &Arc<dyn Any + Send + Sync>) + Send + Sync>;

/// Dispose hook invoked synchronously during fiber disposal.
pub type FiberDisposeHook = Arc<dyn Fn(&Fiber) + Send + Sync>;

/// Runtime-agnostic sleep factory returning a future that resolves after the given [`Duration`].
///
/// On non-`wasm32` targets, root [`Context`] provides a default Tokio-backed adapter when a Tokio
/// runtime is active. On `wasm32` targets (or custom runtimes), callers can provide a platform
/// `SleepFn` via [`Context::set_sleep`] or [`FiberOptions::with_sleep`].
pub type SleepFn = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// Per-fiber timeout override policy for [`FiberOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeoutPolicy {
    /// Inherit the timeout configured on the root [`Context`].
    #[default]
    Inherit,
    /// Enforce a specific bounded timeout duration (a zero duration disables the timeout).
    Duration(Duration),
    /// Explicitly disable timeout enforcement for this fiber.
    Disabled,
}

impl TimeoutPolicy {
    fn into_option(self) -> Option<Duration> {
        match self {
            Self::Inherit => None,
            Self::Duration(d) => Some(d),
            Self::Disabled => Some(Duration::ZERO),
        }
    }
}

/// Lifecycle hooks and optional timeout configuration for a [`Fiber`].
#[derive(Clone, Default)]
pub struct FiberOptions {
    /// Custom configuration validator wrapping the component's default validation step.
    pub config: Option<FiberConfigHook>,
    /// Callback invoked synchronously when a validated update is accepted.
    pub commit: Option<FiberCommitHook>,
    /// Callback invoked synchronously during fiber disposal.
    pub dispose: Option<FiberDisposeHook>,
    /// Optional deadline for component activation (`apply`).
    ///
    /// - `None` inherits the root [`Context`] default (`10_000ms` by default).
    /// - `Some(Duration::ZERO)` explicitly disables the `apply` timeout for this fiber.
    /// - `Some(d)` overrides the deadline to `d`.
    pub apply_timeout: Option<Duration>,
    /// Optional deadline for effect teardown (`dispose`).
    ///
    /// - `None` inherits the root [`Context`] default (`10_000ms` by default).
    /// - `Some(Duration::ZERO)` explicitly disables the `dispose` timeout for this fiber.
    /// - `Some(d)` overrides the deadline to `d`.
    pub dispose_timeout: Option<Duration>,
    /// Runtime-agnostic sleep factory used to enforce `apply_timeout` and `dispose_timeout`.
    /// When `None`, inherits the root [`Context`] default timer adapter.
    pub sleep: Option<SleepFn>,
}

impl FiberOptions {
    /// Configures a bounded deadline for component activation using `sleep`.
    pub fn with_apply_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.apply_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    /// Configures a bounded deadline for fiber teardown/disposal using `sleep`.
    pub fn with_dispose_timeout(mut self, timeout: Duration, sleep: SleepFn) -> Self {
        self.dispose_timeout = Some(timeout);
        self.sleep = Some(sleep);
        self
    }

    /// Overrides the component activation (`apply`) timeout while inheriting the root [`SleepFn`].
    pub fn with_apply_timeout_duration(mut self, timeout: Duration) -> Self {
        self.apply_timeout = Some(timeout);
        self
    }

    /// Overrides the fiber teardown (`dispose`) timeout while inheriting the root [`SleepFn`].
    pub fn with_dispose_timeout_duration(mut self, timeout: Duration) -> Self {
        self.dispose_timeout = Some(timeout);
        self
    }

    /// Applies an explicit [`TimeoutPolicy`] for component activation (`apply`).
    pub fn with_apply_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.apply_timeout = policy.into_option();
        self
    }

    /// Applies an explicit [`TimeoutPolicy`] for fiber teardown (`dispose`).
    pub fn with_dispose_timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.dispose_timeout = policy.into_option();
        self
    }

    /// Explicitly disables the `apply` timeout for this fiber, overriding the root default.
    pub fn without_apply_timeout(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self
    }

    /// Explicitly disables the `dispose` timeout for this fiber, overriding the root default.
    pub fn without_dispose_timeout(mut self) -> Self {
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    /// Explicitly disables both `apply` and `dispose` timeouts for this fiber.
    pub fn without_timeouts(mut self) -> Self {
        self.apply_timeout = Some(Duration::ZERO);
        self.dispose_timeout = Some(Duration::ZERO);
        self
    }

    /// Overrides the [`SleepFn`] timer factory used by this fiber.
    pub fn with_sleep(mut self, sleep: SleepFn) -> Self {
        self.sleep = Some(sleep);
        self
    }
}
