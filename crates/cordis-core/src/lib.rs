#![forbid(unsafe_code)]

//! Native Rust core runtime for Cordis.

macro_rules! methods {
    ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)+])? ($($sig:tt)*) $(-> $ret:ty)? $(where [$($w:tt)+])? => $body:expr;)+) => {
        $($(#[$m])* #[inline] $vis fn $name $(<$($g)+>)? ($($sig)*) $(-> $ret)? $(where $($w)+)? { $body })+
    };
}
macro_rules! impl_default_new {
    ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ };
}
macro_rules! impl_debug_fmt {
    ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&$s, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { $body }
        }
    };
}

pub mod codec;
pub mod component;
pub mod context;
pub mod diagnostics;
pub mod error;
pub mod events;
pub mod fiber;
#[cfg(feature = "integrity")]
pub mod integrity;
pub mod service;

pub mod lock {
    //! Poison-tolerant standard mutex and rwlock helpers.
    use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
    methods! {
        pub fn lock[T](m: &Mutex<T>) -> MutexGuard<'_, T> => m.lock().unwrap_or_else(PoisonError::into_inner);
        pub fn read[T](l: &RwLock<T>) -> RwLockReadGuard<'_, T> => l.read().unwrap_or_else(PoisonError::into_inner);
        pub fn write[T](l: &RwLock<T>) -> RwLockWriteGuard<'_, T> => l.write().unwrap_or_else(PoisonError::into_inner);
    }
}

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
    DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, PendingDiagnostic,
    format_pending_details, format_utc,
};
pub use error::{
    AccessError, AccessErrorKind, AggregateError, CoreError, CoreErrorKind, FiberError,
    FiberErrorCode, UpdateSupersededError, ValidationError, ValidationIssue,
};
pub use events::{
    AsyncCascadeMode, AsyncMode, CascadeMode, CascadeOptions, EventEmitter, EventKey, EventMode,
    EventOptions, SupportsSyncListener, SyncMode,
};
pub use fiber::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture,
    Disposable, DisposerFn, EffectOutput, Fiber, FiberConfigHook, FiberOptions, FiberSnapshot,
    FiberState, FiberUpdateEvent, ScheduledFuture, SleepFn, Spawner,
};
#[cfg(feature = "integrity")]
pub use integrity::{
    BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, LedgerEntry,
    blake3_derive_key, blake3_hash, blake3_hash_postcard, blake3_keyed_hash, constant_time_eq_32,
    sha256_bytes, sha256_hex,
};
#[cfg(feature = "pqc")]
pub use integrity::{
    ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN,
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature,
};
pub use service::{
    CallableService, CheckFn, Located, Scoped, Service, ServiceChangePayload, ServiceEvent,
    ServiceImpl, ServiceRegistry, locate,
};

pub async fn sleep_ms(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    #[cfg(target_arch = "wasm32")]
    let _ = ms;
}
