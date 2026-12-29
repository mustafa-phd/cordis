#![forbid(unsafe_code)]
//! Native Rust core runtime for Cordis.

#[macro_use]
mod utils;
mod component;
mod context;
mod events;
mod fiber;
mod reflect;
mod service;

pub use component::{Component, Plugin};
pub use context::{Context, RootHandle};
pub use events::{
  AsyncCascadeMode, AsyncMode, AsyncNext, AsyncWildcardEvent, DispatchReport, ErrorEvent, EventControl, EventKey, EventListenerKind, EventListenerObserver, EventMode, EventOptions, EventSubscriber,
  EventSubscriptions, EventTraceReport, EventTraceSession, FiberErrorReport, ListenerEvent, ListenerInfo, ListenerTrace, MaxListenersWarning, MutAsyncMode, MutSyncMode, SkipReason, SkippedListener,
  SyncMode, WildcardEvent,
};
pub use fiber::{Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState};
pub use futures_util::future::BoxFuture;
pub use reflect::{Inject, RealmId};
pub use service::{CallableService, Scoped, Service, ServiceChangePayload, ServiceEvent};
pub use utils::{AbortController, AbortSignal, AbortSubscription, AggregateError, CoreError, FastBuildHasher, FastHasher, FastMap, FastSet, lock, now_epoch_ms};

pub mod prelude {
  pub use crate::{
    AbortController, AbortSignal, AbortSubscription, AggregateError, AsyncCascadeMode, AsyncMode, AsyncNext, AsyncWildcardEvent, BoxFuture, CallableService, Component, Context, CoreError,
    DispatchReport, Disposable, EffectOutput, ErrorEvent, EventControl, EventKey, EventListenerKind, EventListenerObserver, EventOptions, EventSubscriber, EventSubscriptions, EventTraceReport,
    EventTraceSession, Fiber, FiberErrorReport, FiberOptions, FiberSnapshot, FiberState, Inject, ListenerEvent, ListenerInfo, ListenerTrace, MaxListenersWarning, MutAsyncMode, MutSyncMode, Plugin,
    RealmId, RootHandle, Scoped, Service, ServiceChangePayload, ServiceEvent, SkipReason, SkippedListener, SyncMode, WildcardEvent, event_key, impl_service,
  };
}
