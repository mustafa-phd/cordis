#![forbid(unsafe_code)]

//! Native Rust core runtime for Cordis.
//!
//! Replaces JavaScript `Proxy`, `Reflect`, and prototype-chain context propagation
//! with explicit [`Scoped<T>`] handles, `Arc`-linked immutable [`Context`] scope
//! chains, a typed [`ServiceRegistry`], the 7-state [`Fiber`] lifecycle machine,
//! [`ComponentRegistry`], and [`EventEmitter`].

pub mod abort;
pub mod codec;
pub mod component;
pub mod context;
pub mod diagnostics;
pub mod disposable;
pub mod error;
pub mod events;
pub mod fiber;
#[cfg(feature = "integrity")]
pub mod integrity;
pub mod lock;
pub mod reflect;
pub mod scheduler;
pub mod scoped;
pub mod service;
pub mod shutdown;
#[cfg(feature = "testing")]
pub mod testing;

pub use codec::{
    HexDecodeError, PostcardCodec, decode_hex_array, decode_hex_bytes, decode_postcard,
    decode_postcard_lenient, encode_hex_lower, encode_postcard, hex_nibble,
};
pub use component::{
    Component, ComponentExecutor, ComponentRegistry, ComponentRuntime, ConfigValidator, ErrorEvent,
    FiberErrorReport, FiberLifecycleEvent, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
pub use context::{
    Context, ContextFilter, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId,
};
pub use diagnostics::{
    DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, PendingDiagnostic, Place,
    Timestamp, format_pending_details, format_utc,
};
pub use error::{
    AccessError, AccessErrorKind, AggregateError, CoreError, ErrorOrigin, FiberError,
    FiberErrorCode, FiberErrorDetails, FiberTimeoutDetails, UpdateSupersededError, ValidationError,
    ValidationIssue,
};
pub use events::{
    AsyncCascadeMode, AsyncMode, CascadeMode, CascadeOptions, EventEmitter, EventKey, EventMode,
    EventOptions, SupportsSyncListener, SyncMode, WaterfallMode,
};
pub use fiber::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture,
    Disposable, DisposerFn, EffectMetadata, EffectOutput, Fiber, FiberConfigHook, FiberOptions,
    FiberSnapshot, FiberState, FiberUpdateEvent, SleepFn, TimeoutPolicy,
};
#[cfg(feature = "integrity")]
pub use integrity::{
    BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher, HashChain, IntegrityError, IntegrityLedger,
    LedgerEntry, blake3_derive_key, blake3_hash, blake3_hash_postcard, blake3_hash_slices,
    blake3_keyed_hash, constant_time_eq_32, sha256_bytes, sha256_hex,
};
#[cfg(feature = "pqc")]
pub use integrity::{
    ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN,
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature,
};
pub use reflect::{
    CheckFn, Located, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate,
};
pub use scheduler::Spawner;
pub use scoped::Scoped;
pub use service::{CallableService, Service};
#[cfg(feature = "testing")]
pub use testing::{TestContext, TestContextBuilder};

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
