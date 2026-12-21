//! Fiber lifecycle machine, effect tracking, abort signals, and admission overlays.

mod abort;
mod admission;
mod disposable;
mod futures;
mod lifecycle;
mod options;
mod state;
mod state_machine;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use abort::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture,
};
pub use disposable::{Disposable, DisposeEffectFuture, DisposerFn, EffectMetadata, EffectOutput};
pub use futures::{SettleFuture, UpdateFuture};
pub use options::{
    FiberCommitHook, FiberConfigHook, FiberDisposeHook, FiberOptions, FiberUpdateEvent, SleepFn,
    TimeoutPolicy, ValidateFn,
};
pub use state::{Fiber, FiberSnapshot, FiberState};

#[allow(unused_imports)]
pub(crate) use state::FiberInner;
