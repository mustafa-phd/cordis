#![forbid(unsafe_code)]

//! Native Rust core runtime for Cordis.
//!
//! Replaces JavaScript `Proxy`, `Reflect`, and prototype-chain context propagation
//! with explicit [`Scoped<T>`] handles, `Arc`-linked immutable [`Context`] scope
//! chains, a typed [`ServiceRegistry`], the 7-state [`Fiber`] lifecycle machine,
//! [`ComponentRegistry`], and [`EventEmitter`].

pub mod component;
pub mod context;
pub mod diagnostics;
pub mod error;
pub mod events;
pub mod fiber;
pub mod reflect;
pub mod scheduler;
pub mod scoped;
pub mod service;

pub use component::{
    Component, ComponentExecutor, ComponentRegistry, ComponentRuntime, ConfigValidator, ErrorEvent,
    FiberErrorReport, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
pub use context::{
    Context, ContextFilter, RealmId, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT,
};
pub use diagnostics::{format_pending_details, PendingDiagnostic};
pub use error::{
    AccessError, AccessErrorKind, AggregateError, CoreError, FiberError, FiberErrorCode,
    FiberTimeoutDetails, UpdateSupersededError, ValidationError, ValidationIssue,
};
pub use events::{
    AsyncCascadeMode, AsyncMode, CascadeMode, CascadeOptions, EventEmitter, EventKey, EventMode,
    EventOptions, SupportsSyncListener, SyncMode,
};
pub use fiber::{
    AbortController, AbortSignal, Disposable, DisposerFn, EffectMetadata, EffectOutput, Fiber,
    FiberConfigHook, FiberOptions, FiberSnapshot, FiberState, FiberUpdateEvent, SleepFn,
    TimeoutPolicy,
};
pub use reflect::{
    locate, CheckFn, Located, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry,
};
pub use scheduler::Spawner;
pub use scoped::Scoped;
pub use service::{CallableService, Service};
