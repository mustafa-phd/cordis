#![forbid(unsafe_code)]
//! Native Rust core runtime for Cordis.

#[macro_use]
mod utils;
mod component;
mod context;
mod events;
mod fiber;
mod inspect;
mod reflect;
mod service;

pub use component::{Component, Plugin};
pub use context::{Context, ContextScopeGuard, RootHandle};
pub use events::{
  AsyncCascadeMode, AsyncMode, AsyncNext, AsyncWildcardEvent, DispatchReport, ErrorEvent, EventControl, EventKey, EventListenerKind, EventListenerObserver, EventMode, EventOptions, EventSubscriber,
  EventSubscriptions, EventTraceReport, EventTraceSession, FiberErrorReport, InternalFiberEvent, InternalFiberPayload, InternalReplaceEvent, InternalReplacePayload, InternalStatusEvent,
  InternalStatusPayload, ListenerEvent, ListenerInfo, ListenerTrace, MaxListenersWarning, MutAsyncMode, MutSyncMode, NewListenerEvent, RemoveListenerEvent, SkipReason, SkippedListener, SyncMode,
  WildcardEvent,
};
pub use fiber::{Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState};
pub use futures_util::future::BoxFuture;
pub use inspect::{ContainerSnapshot, DependencyEdge, FiberInfo, ServiceDecoratorInfo, ServiceInfo, ServiceKind, ServiceTarget, ValidationIssue, ValidationOptions, ValidationReport};
pub use reflect::{Inject, RealmId};
pub use service::{CallableService, InternalServiceEvent, InternalServicePayload, MultiLifetime, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceLocator, ServiceVisibility};
pub use utils::{AbortController, AbortSignal, AbortSubscription, AggregateError, CachePadded, CoreError, FastBuildHasher, FastHasher, FastMap, FastSet, LruCache, lock, now_epoch_ms};

pub mod prelude {
  pub use crate::{
    AbortController, AbortSignal, AbortSubscription, AggregateError, AsyncCascadeMode, AsyncMode, AsyncNext, AsyncWildcardEvent, BoxFuture, CallableService, Component, ContainerSnapshot, Context,
    ContextScopeGuard, CoreError, DependencyEdge, DispatchReport, Disposable, EffectOutput, ErrorEvent, EventControl, EventKey, EventListenerKind, EventListenerObserver, EventOptions,
    EventSubscriber, EventSubscriptions, EventTraceReport, EventTraceSession, Fiber, FiberErrorReport, FiberInfo, FiberOptions, FiberSnapshot, FiberState, Inject, InternalFiberEvent,
    InternalFiberPayload, InternalReplaceEvent, InternalReplacePayload, InternalServiceEvent, InternalServicePayload, InternalStatusEvent, InternalStatusPayload, ListenerEvent, ListenerInfo,
    ListenerTrace, MaxListenersWarning, MultiLifetime, MutAsyncMode, MutSyncMode, NewListenerEvent, Plugin, RealmId, RemoveListenerEvent, RootHandle, Scoped, Service, ServiceChangePayload,
    ServiceDecoratorInfo, ServiceEvent, ServiceInfo, ServiceKind, ServiceLocator, ServiceTarget, ServiceVisibility, SkipReason, SkippedListener, SyncMode, ValidationIssue, ValidationOptions,
    ValidationReport, WildcardEvent, event_key, impl_service,
  };
}
