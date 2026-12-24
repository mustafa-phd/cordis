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
pub use context::Context;
pub use events::{
  AsyncCascadeMode, AsyncMode, AsyncNext, ErrorEvent, EventControl, EventKey, EventListenerKind, EventMode, EventOptions, EventSubscriber, EventSubscriptions, FiberErrorReport, ListenerInfo,
  MutAsyncMode, MutSyncMode, SyncMode,
};
pub use fiber::{Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState};
pub use futures_util::future::BoxFuture;
pub use reflect::{Inject, RealmId};
pub use service::{CallableService, Scoped, Service, ServiceChangePayload, ServiceEvent};
pub use utils::{AbortController, AbortSignal, AbortSubscription, AggregateError, CoreError, LruCache, chain, civil_from_days, lock, now_epoch_ms, sleep_ms};

pub mod prelude {
  pub use crate::{
    AbortController, AbortSignal, AbortSubscription, AggregateError, AsyncCascadeMode, AsyncMode, AsyncNext, BoxFuture, CallableService, Component, Context, CoreError, Disposable, EffectOutput,
    ErrorEvent, EventControl, EventKey, EventListenerKind, EventOptions, EventSubscriber, EventSubscriptions, Fiber, FiberErrorReport, FiberOptions, FiberSnapshot, FiberState, Inject, ListenerInfo,
    MutAsyncMode, MutSyncMode, Plugin, RealmId, Scoped, Service, ServiceChangePayload, ServiceEvent, SyncMode, event_key, impl_service,
  };
}
