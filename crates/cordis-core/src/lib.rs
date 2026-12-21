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
pub mod http_envelope;
pub mod http_util;
pub mod integrity;
pub mod lock;
pub mod reflect;
pub mod scheduler;
pub mod scoped;
pub mod service;
pub mod testing;
pub mod wasm_policy;

pub use codec::{PostcardCodec, decode_postcard, decode_postcard_lenient, encode_postcard};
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
pub use http_envelope::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use http_util::{
    HOP_BY_HOP_HEADERS, HexDecodeError, collect_blocked_headers, collect_connection_tokens,
    decode_hex_array, decode_hex_bytes, decode_percent_lenient, decode_percent_strict,
    decode_query_component, encode_hex_lower, hex_nibble, is_scheme_only, is_valid_header_value,
    is_valid_http_token,
};
pub use integrity::{
    BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher, HashChain, IntegrityError, IntegrityLedger,
    LedgerEntry, ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN,
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature, blake3_derive_key, blake3_hash, blake3_hash_postcard,
    blake3_hash_slices, blake3_keyed_hash, sha256_bytes, sha256_hex,
};
pub use reflect::{
    CheckFn, Located, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate,
};
pub use scheduler::Spawner;
pub use scoped::Scoped;
pub use service::{CallableService, Service};
pub use testing::{TestContext, TestContextBuilder};
pub use wasm_policy::{
    FORBIDDEN_NATIVE_EXTENSION_STEMS, FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension,
    is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment,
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
