#![forbid(unsafe_code)]

//! Native Rust core runtime for Cordis.
//!
//! Replaces JavaScript `Proxy`, `Reflect`, and prototype-chain context propagation
//! with explicit [`Scoped<T>`] handles, `Arc`-linked immutable [`Context`] scope
//! chains, a typed [`ServiceRegistry`], the 7-state [`Fiber`] lifecycle machine,
//! [`ComponentRegistry`], and [`EventEmitter`].

pub mod codec;
pub mod component;
pub mod context;
pub mod diagnostics;
pub mod error;
pub mod events;
pub mod fiber;
pub mod http_util;
pub mod lock;
pub mod reflect;
pub mod scheduler;
pub mod scoped;
pub mod service;
pub mod wasm_bridge;
pub mod wasm_policy;

pub use codec::{decode_postcard, decode_postcard_lenient, encode_postcard, PostcardCodec};
pub use component::{
    Component, ComponentExecutor, ComponentRegistry, ComponentRuntime, ConfigValidator, ErrorEvent,
    FiberErrorReport, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
pub use context::{
    Context, ContextFilter, RealmId, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT,
};
pub use diagnostics::{format_pending_details, format_utc, PendingDiagnostic, Place, Timestamp};
pub use error::{
    AccessError, AccessErrorKind, AggregateError, CoreError, ErrorOrigin, FiberError,
    FiberErrorCode, FiberErrorDetails, FiberTimeoutDetails, UpdateSupersededError, ValidationError,
    ValidationIssue,
};
pub use events::{
    AsyncCascadeMode, AsyncMode, CascadeMode, CascadeOptions, EventEmitter, EventKey, EventMode,
    EventOptions, SupportsSyncListener, SyncMode,
};
pub use fiber::{
    AbortController, AbortSignal, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn,
    EffectMetadata, EffectOutput, Fiber, FiberConfigHook, FiberOptions, FiberSnapshot, FiberState,
    FiberUpdateEvent, SleepFn, TimeoutPolicy,
};
pub use http_util::{
    collect_blocked_headers, collect_connection_tokens, decode_percent_lenient,
    decode_percent_strict, decode_query_component, hex_nibble, is_scheme_only,
    is_valid_header_value, is_valid_http_token, HOP_BY_HOP_HEADERS,
};
pub use reflect::{
    locate, CheckFn, Located, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry,
};
pub use scheduler::Spawner;
pub use scoped::Scoped;
pub use service::{CallableService, Service};
pub use wasm_policy::{
    find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path,
    strip_query_and_fragment, FORBIDDEN_NATIVE_EXTENSIONS, FORBIDDEN_NATIVE_EXTENSION_STEMS,
};

/// Sleeps asynchronously for `ms` milliseconds on native targets (no-op on `wasm32`).
pub async fn sleep_ms(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = ms;
    }
}
