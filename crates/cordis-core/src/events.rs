//! Typed event emitter, dispatch modes, hook storage, and middleware pipelines.

use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{FastHashMap, lock, read, write};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, join_all};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

mod sealed {
    pub trait Sealed {}
}

/// Sealed trait implemented by the five event dispatch mode markers:
/// [`SyncMode`], [`AsyncMode`], [`CascadeMode`], [`AsyncCascadeMode`], and [`WaterfallMode`].
///
/// Every [`EventKey`] declares exactly one `Mode`, allowing the compiler to
/// reject mismatched listener registrations and dispatches at compile time.
pub trait EventMode: sealed::Sealed + 'static {}

/// Sealed trait for event dispatch modes that accept synchronous listeners via
/// [`EventEmitter::on`] and [`EventEmitter::once`] (and [`Context::on`] / [`Context::once`]).
///
/// Implemented for [`SyncMode`] and [`AsyncMode`].
pub trait SupportsSyncListener: EventMode {}

/// Dispatch mode marker for synchronous events.
///
/// - **Registration**: [`EventEmitter::on`], [`EventEmitter::once`], [`Context::on`], [`Context::once`]
/// - **Dispatch**: [`EventEmitter::emit`], [`EventEmitter::emit_with`], [`EventEmitter::emit_filtered`],
///   [`EventEmitter::bail`], [`EventEmitter::bail_filtered`], [`Context::emit`], [`Context::emit_with`]
///
/// Asynchronous and cascade registration or dispatch methods are rejected at compile time:
///
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_async::<SyncOnly, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade::<SyncOnly, _>(|_, next| next(), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{Context, EventKey, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// async fn bad() {
///     let ctx = Context::new();
///     let _ = ctx.events().emit_async::<SyncOnly>(Arc::new(())).await;
/// }
/// ```
pub struct SyncMode;

impl sealed::Sealed for SyncMode {}
impl EventMode for SyncMode {}
impl SupportsSyncListener for SyncMode {}

/// Dispatch mode marker for asynchronous events.
///
/// - **Registration**: [`EventEmitter::on`], [`EventEmitter::once`], [`Context::on`], [`Context::once`],
///   [`EventEmitter::on_async`], [`EventEmitter::once_async`]
/// - **Dispatch**: [`EventEmitter::emit_async`], [`EventEmitter::emit_async_with`],
///   [`EventEmitter::emit_async_filtered`], [`EventEmitter::bail_async`], [`EventEmitter::bail_async_filtered`]
///
/// Both synchronous (`on`/`once`) and asynchronous (`on_async`/`once_async`) listeners
/// may be registered on an [`AsyncMode`] event; `emit_async` and `bail_async` invoke both.
/// Synchronous dispatch (`emit`, `bail`) and cascade methods are rejected at compile time
/// so async listeners cannot be silently dropped:
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
///
/// struct AsyncOnly;
/// impl EventKey for AsyncOnly {
///     const NAME: &'static str = "example/async";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.emit::<AsyncOnly>(&());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
///
/// struct AsyncBail;
/// impl EventKey for AsyncBail {
///     const NAME: &'static str = "example/async-bail";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = Option<i32>;
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().bail::<AsyncBail, _>(&());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey, EventOptions};
///
/// struct AsyncOnly;
/// impl EventKey for AsyncOnly {
///     const NAME: &'static str = "example/async";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade_async::<AsyncOnly, _>(|_, next| next(), EventOptions::default());
/// ```
pub struct AsyncMode;

impl sealed::Sealed for AsyncMode {}
impl EventMode for AsyncMode {}
impl SupportsSyncListener for AsyncMode {}

/// Dispatch mode marker for synchronous cascade middleware events.
///
/// - **Registration**: [`EventEmitter::on_cascade`]
/// - **Dispatch**: [`EventEmitter::cascade`], [`EventEmitter::cascade_filtered`]
///
/// Non-cascade and async cascade methods are rejected at compile time:
///
/// ```compile_fail,E0277
/// use cordis_core::{CascadeMode, Context, EventKey, EventOptions};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.on::<SyncCascade, _>(|_| Ok(()), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{CascadeMode, Context, EventKey};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.emit::<SyncCascade>(&());
/// ```
///
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{CascadeMode, Context, EventKey};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// async fn bad() {
///     let ctx = Context::new();
///     let _ = ctx.events().cascade_async::<SyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(()) })).await;
/// }
/// ```
pub struct CascadeMode;

impl sealed::Sealed for CascadeMode {}
impl EventMode for CascadeMode {}

/// Dispatch mode marker for asynchronous cascade middleware events.
///
/// - **Registration**: [`EventEmitter::on_cascade_async`]
/// - **Dispatch**: [`EventEmitter::cascade_async`], [`EventEmitter::cascade_async_filtered`]
///
/// Non-cascade and synchronous cascade methods are rejected at compile time:
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade::<AsyncCascade, _>(|_, next| next(), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_async::<AsyncCascade, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().cascade::<AsyncCascade, _>(&(), || Ok(()));
/// ```
pub struct AsyncCascadeMode;

impl sealed::Sealed for AsyncCascadeMode {}
impl EventMode for AsyncCascadeMode {}

/// Dispatch mode marker for owned-value waterfall transform pipelines.
///
/// - **Registration**: [`EventEmitter::on_map`], [`EventEmitter::on_map_async`]
/// - **Dispatch**: [`EventEmitter::waterfall`], [`EventEmitter::waterfall_filtered`],
///   [`EventEmitter::waterfall_async`], [`EventEmitter::waterfall_async_filtered`]
///
/// Each matching stage receives the owned `E::Payload` returned by the previous stage and
/// returns the next transformed `E::Payload`, short-circuiting on the first error.
pub struct WaterfallMode;

impl sealed::Sealed for WaterfallMode {}
impl EventMode for WaterfallMode {}

/// Trait defining a strongly-typed event key for [`EventEmitter`].
///
/// Each event key specifies its dispatch [`Mode`](Self::Mode) using one of the four
/// sealed mode markers:
///
/// - [`SyncMode`]: synchronous `on`/`once` with `emit*` and `bail*`.
/// - [`AsyncMode`]: synchronous `on`/`once` and asynchronous `on_async`/`once_async`
///   with `emit_async*` and `bail_async*`.
/// - [`CascadeMode`]: synchronous middleware `on_cascade` with `cascade*`.
/// - [`AsyncCascadeMode`]: asynchronous middleware `on_cascade_async` with `cascade_async*`.
///
/// # Example
///
/// ```
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct PingEvent;
/// impl EventKey for PingEvent {
///     const NAME: &'static str = "example/ping";
///     type Mode = SyncMode;
///     type Payload = u32;
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _disp = ctx.on::<PingEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
/// ctx.emit::<PingEvent>(&42).unwrap();
/// ```
pub trait EventKey: 'static {
    /// Event name used for routing and diagnostics.
    const NAME: &'static str;
    /// Dispatch mode restricting which registration and dispatch methods accept this event.
    type Mode: EventMode;
    /// Event payload passed to listeners.
    type Payload: Send + Sync + 'static;
    /// Return type produced by listeners (e.g. `()` for `emit`, `Option<T>` for `bail`).
    type Output: Send + Sync + 'static;
}

/// Options controlling listener registration order and filter behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOptions {
    /// Insert the listener before existing listeners for the same event.
    pub prepend: bool,
    /// Receive dispatches regardless of the source context's filter predicate.
    pub global: bool,
}

impl EventOptions {
    pub fn prepend() -> Self {
        Self {
            prepend: true,
            global: false,
        }
    }

    pub fn global() -> Self {
        Self {
            prepend: false,
            global: true,
        }
    }
}

/// Options controlling cascade middleware dispatch.
#[derive(Clone, Default)]
pub struct CascadeOptions {
    /// Optional [`AbortSignal`] checked before dispatch, before each `next()`
    /// step, and before invoking the inner handler.
    pub signal: Option<AbortSignal>,
}

impl CascadeOptions {
    /// Creates [`CascadeOptions`] configured with the given [`AbortSignal`].
    pub fn with_signal(signal: AbortSignal) -> Self {
        Self {
            signal: Some(signal),
        }
    }
}

enum AsyncDispatchSlot<P, O> {
    Async {
        fut: BoxFuture<'static, Result<O, CoreError>>,
        event_name: &'static str,
    },
    Sync {
        cb: Option<TypedSyncFn<P, O>>,
        payload: Option<Arc<P>>,
        event_name: &'static str,
    },
}

impl<P, O> Unpin for AsyncDispatchSlot<P, O> {}

impl<P, O> std::future::Future for AsyncDispatchSlot<P, O> {
    type Output = Result<(), CoreError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Async { fut, event_name } => {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(res.map(|_| ())),
                    Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                    Err(panic_payload) => std::task::Poll::Ready(Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async listener for event {:?}", *event_name),
                    ))),
                }
            }
            Self::Sync {
                cb,
                payload,
                event_name,
            } => {
                let (Some(cb), Some(payload)) = (cb.take(), payload.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                    Ok(res) => res.map(|_| ()),
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("sync listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
        }
    }
}

enum ErasedAsyncDispatchSlot<'a> {
    Async {
        fut: BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>,
        event_name: &'a str,
    },
    Sync {
        cb: Option<SyncCallback>,
        payload: Option<Arc<dyn Any + Send + Sync>>,
        event_name: &'a str,
    },
    Raw {
        cb: Option<RawCallback>,
        bytes: Option<Arc<[u8]>>,
        event_name: &'a str,
    },
}

impl Unpin for ErasedAsyncDispatchSlot<'_> {}

impl std::future::Future for ErasedAsyncDispatchSlot<'_> {
    type Output = Result<(), CoreError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Async { fut, event_name } => {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(res.map(|_| ())),
                    Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                    Err(panic_payload) => std::task::Poll::Ready(Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async listener for event {:?}", *event_name),
                    ))),
                }
            }
            Self::Sync {
                cb,
                payload,
                event_name,
            } => {
                let (Some(cb), Some(payload)) = (cb.take(), payload.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                    Ok(res) => res.map(|_| ()),
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("sync listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
            Self::Raw {
                cb,
                bytes,
                event_name,
            } => {
                let (Some(cb), Some(bytes)) = (cb.take(), bytes.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(bytes))) {
                    Ok(res) => res,
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("raw listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
        }
    }
}

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

type SyncCallback =
    Arc<dyn Fn(&dyn Any) -> Result<Box<dyn Any + Send + Sync>, CoreError> + Send + Sync>;

type AsyncCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

type CascadeNextFn<'a> = &'a mut dyn FnMut() -> Result<Box<dyn Any + Send + Sync>, CoreError>;
type CascadeCallback = Arc<
    dyn Fn(&dyn Any, CascadeNextFn<'_>) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;
type CascadeSignalCallback = Arc<
    dyn Fn(
            &dyn Any,
            Option<&AbortSignal>,
            CascadeNextFn<'_>,
        ) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;

type AsyncCascadeNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>> + Send + Sync,
>;
type AsyncCascadeCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
            AsyncCascadeNext,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;
type AsyncCascadeSignalCallback = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
            Option<AbortSignal>,
            AsyncCascadeNext,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

type MapCallback = Arc<
    dyn Fn(Box<dyn Any + Send + Sync>) -> Result<Box<dyn Any + Send + Sync>, CoreError>
        + Send
        + Sync,
>;

type MapAsyncCallback = Arc<
    dyn Fn(
            Box<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

type RawCallback = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;

type TypedSyncFn<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncFn<P, O> =
    Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;

struct SyncHook {
    erased: SyncCallback,
    typed: Arc<dyn Any + Send + Sync>,
    payload_type: TypeId,
    output_type: TypeId,
}

struct AsyncHook {
    erased: AsyncCallback,
    typed: Arc<dyn Any + Send + Sync>,
    payload_type: TypeId,
    output_type: TypeId,
}

struct TypedSyncEntry<P, O> {
    hook: Arc<HookEntry>,
    callback: TypedSyncFn<P, O>,
}

struct TypedSyncSnapshot<P, O> {
    entries: Arc<[TypedSyncEntry<P, O>]>,
}

enum TypedAsyncItem<P, O> {
    Sync(TypedSyncFn<P, O>),
    Async(TypedAsyncFn<P, O>),
}

struct TypedAsyncEntry<P, O> {
    hook: Arc<HookEntry>,
    callback: TypedAsyncItem<P, O>,
}

struct TypedAsyncSnapshot<P, O> {
    entries: Arc<[TypedAsyncEntry<P, O>]>,
    has_async: bool,
}

type TypedSyncSnapshotLookup<E> =
    Result<Arc<TypedSyncSnapshot<<E as EventKey>::Payload, <E as EventKey>::Output>>, HookSnapshot>;
type TypedAsyncSnapshotLookup<E> = Result<
    Arc<TypedAsyncSnapshot<<E as EventKey>::Payload, <E as EventKey>::Output>>,
    HookSnapshot,
>;

enum HookCallback {
    Sync(SyncHook),
    Async(AsyncHook),
    Cascade(CascadeCallback),
    CascadeWithSignal(CascadeSignalCallback),
    CascadeAsync(AsyncCascadeCallback),
    CascadeAsyncWithSignal(AsyncCascadeSignalCallback),
    Map(MapCallback),
    MapAsync(MapAsyncCallback),
    Raw(RawCallback),
}

impl HookCallback {
    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Sync(_) => "sync",
            Self::Async(_) => "async",
            Self::Cascade(_) | Self::CascadeWithSignal(_) => "cascade",
            Self::CascadeAsync(_) | Self::CascadeAsyncWithSignal(_) => "cascade_async",
            Self::Map(_) => "map",
            Self::MapAsync(_) => "map_async",
            Self::Raw(_) => "raw",
        }
    }

    const fn is_raw(&self) -> bool {
        matches!(self, Self::Raw(_))
    }
}

type EventEncodeFn = fn(&dyn Any) -> Result<Vec<u8>, CoreError>;
type EventDecodeFn = fn(&[u8]) -> Result<Arc<dyn Any + Send + Sync>, CoreError>;

#[derive(Clone, Copy)]
struct EventCodec {
    encode: EventEncodeFn,
    decode: EventDecodeFn,
}

fn encode_any_postcard<E>(payload: &dyn Any) -> Result<Vec<u8>, CoreError>
where
    E: EventKey,
    E::Payload: Serialize,
{
    let typed = payload
        .downcast_ref::<E::Payload>()
        .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
    crate::codec::encode_postcard(typed).map_err(|err| {
        CoreError::custom(format!("event {:?} postcard encode error: {err}", E::NAME))
    })
}

fn decode_any_postcard<E>(bytes: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, CoreError>
where
    E: EventKey,
    E::Payload: DeserializeOwned,
{
    let typed: E::Payload = crate::codec::decode_postcard(bytes).map_err(|err| {
        CoreError::custom(format!("event {:?} postcard decode error: {err}", E::NAME))
    })?;
    Ok(Arc::new(typed))
}

fn incompatible_listener_message(
    event_name: &str,
    dispatch_mode: &str,
    callback: &HookCallback,
) -> String {
    format!(
        "event {event_name:?} dispatched in {dispatch_mode} mode encountered incompatible {} listener",
        callback.kind_name()
    )
}

#[cold]
#[inline(never)]
fn event_type_mismatch<T>(event_name: &'static str, role: &'static str) -> CoreError {
    CoreError::custom(format!(
        "event \"{event_name}\" {role} does not match expected type `{}`",
        std::any::type_name::<T>()
    ))
}

fn is_once_skip(err: &CoreError) -> bool {
    matches!(err, CoreError::Custom(msg) if msg == "__cordis_once_skip__")
}

struct HookEntry {
    id: u64,
    ctx: Context,
    options: EventOptions,
    removed: AtomicBool,
    callback: HookCallback,
}

#[derive(Clone)]
struct HookSnapshot {
    entries: Arc<[Arc<HookEntry>]>,
    raw_count: usize,
    typed_count: usize,
}

struct HookBucket {
    entries: BTreeMap<i64, Arc<HookEntry>>,
    index: HashMap<u64, i64>,
    next_prepend_key: i64,
    next_append_key: i64,
    raw_count: usize,
    typed_count: usize,
    snapshot: Option<HookSnapshot>,
    typed_sync_fast: Option<((TypeId, TypeId), Arc<dyn Any + Send + Sync>)>,
    typed_sync_snapshots: HashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
    typed_async_fast: Option<((TypeId, TypeId), Arc<dyn Any + Send + Sync>)>,
    typed_async_snapshots: HashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
}

impl HookBucket {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            index: HashMap::new(),
            next_prepend_key: -1,
            next_append_key: 1,
            raw_count: 0,
            typed_count: 0,
            snapshot: None,
            typed_sync_fast: None,
            typed_sync_snapshots: HashMap::new(),
            typed_async_fast: None,
            typed_async_snapshots: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn insert(&mut self, entry: Arc<HookEntry>, prepend: bool) {
        let key = if prepend {
            let k = self.next_prepend_key;
            self.next_prepend_key -= 1;
            k
        } else {
            let k = self.next_append_key;
            self.next_append_key += 1;
            k
        };
        let id = entry.id;
        if entry.callback.is_raw() {
            self.raw_count += 1;
        } else {
            self.typed_count += 1;
        }
        self.entries.insert(key, entry);
        self.index.insert(id, key);
        self.snapshot = None;
        self.typed_sync_fast = None;
        self.typed_sync_snapshots.clear();
        self.typed_async_fast = None;
        self.typed_async_snapshots.clear();
    }

    fn remove(&mut self, id: u64) -> bool {
        if let Some(key) = self.index.remove(&id) {
            if let Some(entry) = self.entries.remove(&key) {
                if entry.callback.is_raw() {
                    self.raw_count = self.raw_count.saturating_sub(1);
                } else {
                    self.typed_count = self.typed_count.saturating_sub(1);
                }
            }
            self.snapshot = None;
            self.typed_sync_fast = None;
            self.typed_sync_snapshots.clear();
            self.typed_async_fast = None;
            self.typed_async_snapshots.clear();
            true
        } else {
            false
        }
    }

    fn get_or_build_snapshot(&mut self) -> HookSnapshot {
        if let Some(snap) = &self.snapshot {
            return snap.clone();
        }
        let entries: Arc<[Arc<HookEntry>]> = self.entries.values().cloned().collect();
        let snap = HookSnapshot {
            entries,
            raw_count: self.raw_count,
            typed_count: self.typed_count,
        };
        self.snapshot = Some(snap.clone());
        snap
    }

    fn try_get_or_build_typed_sync<P: 'static, O: 'static>(
        &mut self,
    ) -> Option<Arc<TypedSyncSnapshot<P, O>>> {
        if self.raw_count > 0 {
            return None;
        }
        let key = (TypeId::of::<P>(), TypeId::of::<O>());
        if let Some((cached_key, cached)) = &self.typed_sync_fast
            && *cached_key == key
        {
            return Arc::clone(cached)
                .downcast::<TypedSyncSnapshot<P, O>>()
                .ok();
        }
        if !self.typed_sync_snapshots.is_empty()
            && let Some(cached) = self.typed_sync_snapshots.get(&key)
        {
            return Arc::clone(cached)
                .downcast::<TypedSyncSnapshot<P, O>>()
                .ok();
        }
        let mut items = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            let HookCallback::Sync(sync_hook) = &entry.callback else {
                return None;
            };
            if sync_hook.payload_type != key.0 || sync_hook.output_type != key.1 {
                return None;
            }
            let cb = sync_hook.typed.downcast_ref::<TypedSyncFn<P, O>>()?;
            items.push(TypedSyncEntry {
                hook: Arc::clone(entry),
                callback: Arc::clone(cb),
            });
        }
        let snap = Arc::new(TypedSyncSnapshot {
            entries: Arc::from(items),
        });
        let erased = Arc::clone(&snap) as Arc<dyn Any + Send + Sync>;
        if self.typed_sync_fast.is_none() {
            self.typed_sync_fast = Some((key, erased));
        } else {
            self.typed_sync_snapshots.insert(key, erased);
        }
        Some(snap)
    }

    fn try_get_or_build_typed_async<P: 'static, O: 'static>(
        &mut self,
    ) -> Option<Arc<TypedAsyncSnapshot<P, O>>> {
        if self.raw_count > 0 {
            return None;
        }
        let key = (TypeId::of::<P>(), TypeId::of::<O>());
        if let Some((cached_key, cached)) = &self.typed_async_fast
            && *cached_key == key
        {
            return Arc::clone(cached)
                .downcast::<TypedAsyncSnapshot<P, O>>()
                .ok();
        }
        if !self.typed_async_snapshots.is_empty()
            && let Some(cached) = self.typed_async_snapshots.get(&key)
        {
            return Arc::clone(cached)
                .downcast::<TypedAsyncSnapshot<P, O>>()
                .ok();
        }
        let mut items = Vec::with_capacity(self.entries.len());
        let mut has_async = false;
        for entry in self.entries.values() {
            match &entry.callback {
                HookCallback::Sync(sync_hook) => {
                    if sync_hook.payload_type != key.0 || sync_hook.output_type != key.1 {
                        return None;
                    }
                    let cb = sync_hook.typed.downcast_ref::<TypedSyncFn<P, O>>()?;
                    items.push(TypedAsyncEntry {
                        hook: Arc::clone(entry),
                        callback: TypedAsyncItem::Sync(Arc::clone(cb)),
                    });
                }
                HookCallback::Async(async_hook) => {
                    if async_hook.payload_type != key.0 || async_hook.output_type != key.1 {
                        return None;
                    }
                    let cb = async_hook.typed.downcast_ref::<TypedAsyncFn<P, O>>()?;
                    has_async = true;
                    items.push(TypedAsyncEntry {
                        hook: Arc::clone(entry),
                        callback: TypedAsyncItem::Async(Arc::clone(cb)),
                    });
                }
                _ => return None,
            }
        }
        let snap = Arc::new(TypedAsyncSnapshot {
            entries: Arc::from(items),
            has_async,
        });
        let erased = Arc::clone(&snap) as Arc<dyn Any + Send + Sync>;
        if self.typed_async_fast.is_none() {
            self.typed_async_fast = Some((key, erased));
        } else {
            self.typed_async_snapshots.insert(key, erased);
        }
        Some(snap)
    }
}

#[inline]
fn hook_matches<F>(
    hook: &HookEntry,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&F>,
) -> bool
where
    F: Fn(&Context) -> bool + ?Sized,
{
    if hook.removed.load(Ordering::Acquire) {
        return false;
    }
    if hook.options.global {
        return true;
    }
    if let Some(f) = custom_filter
        && !f(&hook.ctx)
    {
        return false;
    }
    if let Some(f) = source_filter
        && !f(&hook.ctx)
    {
        return false;
    }
    true
}

pub(crate) struct EventEmitterInner {
    label: Cow<'static, str>,
    total_hooks: AtomicUsize,
    hooks: RwLock<FastHashMap<String, HookBucket>>,
    codecs: RwLock<HashMap<String, EventCodec>>,
}

impl EventEmitterInner {
    pub(crate) fn new(label: impl Into<Cow<'static, str>>) -> Self {
        Self {
            label: label.into(),
            total_hooks: AtomicUsize::new(0),
            hooks: RwLock::new(FastHashMap::default()),
            codecs: RwLock::new(HashMap::new()),
        }
    }

    #[inline]
    pub(crate) fn has_any_hooks(&self) -> bool {
        self.total_hooks.load(Ordering::Acquire) > 0
    }

    fn register_codec<E>(&self)
    where
        E: EventKey,
        E::Payload: Serialize + DeserializeOwned,
    {
        write(&self.codecs).insert(
            E::NAME.to_owned(),
            EventCodec {
                encode: encode_any_postcard::<E>,
                decode: decode_any_postcard::<E>,
            },
        );
    }

    fn has_codec(&self, name: &str) -> bool {
        read(&self.codecs).contains_key(name)
    }

    fn encode_for_raw(
        &self,
        name: &str,
        snap: &HookSnapshot,
        payload: &dyn Any,
    ) -> Result<Option<Arc<[u8]>>, CoreError> {
        if snap.raw_count == 0 {
            return Ok(None);
        }
        let codec = read(&self.codecs).get(name).copied();
        match codec {
            Some(c) => Ok(Some(Arc::from((c.encode)(payload)?))),
            None => Ok(None),
        }
    }

    fn decode_for_typed(
        &self,
        name: &str,
        snap: &HookSnapshot,
        bytes: &[u8],
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, CoreError> {
        if snap.typed_count == 0 {
            return Ok(None);
        }
        let codec = read(&self.codecs).get(name).copied();
        match codec {
            Some(c) => Ok(Some((c.decode)(bytes)?)),
            None => Ok(None),
        }
    }

    pub(crate) fn has_hooks(&self, name: &str) -> bool {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return false;
        }
        let hooks = read(&self.hooks);
        hooks.get(name).is_some_and(|bucket| !bucket.is_empty())
    }

    pub(crate) fn bucket_count(&self, name: &str) -> usize {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let hooks = read(&self.hooks);
        hooks.get(name).map_or(0, HookBucket::len)
    }

    pub(crate) fn has_bucket(&self, name: &str) -> bool {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return false;
        }
        let hooks = read(&self.hooks);
        hooks.contains_key(name)
    }

    fn snapshot_hooks(&self, name: &str) -> Option<HookSnapshot> {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(name)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(snap.clone());
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(name)?;
        Some(bucket.get_or_build_snapshot())
    }

    #[inline]
    fn snapshot_typed_sync<E: EventKey>(&self) -> Option<TypedSyncSnapshotLookup<E>> {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(E::NAME)?;
            if let Some((cached_key, cached)) = &bucket.typed_sync_fast
                && *cached_key == key
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedSyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if !bucket.typed_sync_snapshots.is_empty()
                && let Some(cached) = bucket.typed_sync_snapshots.get(&key)
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedSyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if bucket.raw_count > 0
                && let Some(snap) = &bucket.snapshot
            {
                return Some(Err(snap.clone()));
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(E::NAME)?;
        if let Some(typed) = bucket.try_get_or_build_typed_sync::<E::Payload, E::Output>() {
            return Some(Ok(typed));
        }
        Some(Err(bucket.get_or_build_snapshot()))
    }

    #[inline]
    fn snapshot_typed_async<E: EventKey>(&self) -> Option<TypedAsyncSnapshotLookup<E>> {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get(E::NAME)?;
            if let Some((cached_key, cached)) = &bucket.typed_async_fast
                && *cached_key == key
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedAsyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if !bucket.typed_async_snapshots.is_empty()
                && let Some(cached) = bucket.typed_async_snapshots.get(&key)
                && let Ok(typed) =
                    Arc::clone(cached).downcast::<TypedAsyncSnapshot<E::Payload, E::Output>>()
            {
                return Some(Ok(typed));
            }
            if bucket.raw_count > 0
                && let Some(snap) = &bucket.snapshot
            {
                return Some(Err(snap.clone()));
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_mut(E::NAME)?;
        if let Some(typed) = bucket.try_get_or_build_typed_async::<E::Payload, E::Output>() {
            return Some(Ok(typed));
        }
        Some(Err(bucket.get_or_build_snapshot()))
    }

    fn unregister(&self, name: &str, hook: &Arc<HookEntry>) {
        hook.removed.store(true, Ordering::Release);
        let mut hooks = write(&self.hooks);
        if let Some(bucket) = hooks.get_mut(name) {
            if bucket.remove(hook.id) {
                self.total_hooks.fetch_sub(1, Ordering::Release);
            }
            if bucket.is_empty() {
                hooks.remove(name);
            }
        }
    }

    fn register_entry(
        self: &Arc<Self>,
        ctx: &Context,
        name: &str,
        options: EventOptions,
        callback: HookCallback,
    ) -> Result<Disposable, CoreError> {
        let owner = ctx.use_site();
        owner
            .fiber()
            .assert_running_generation(owner.generation())?;
        let label = format!("{}.on({name:?})", self.label);
        let name_owned = name.to_owned();
        let inner = Arc::clone(self);
        let owner_for_check = owner.clone();
        owner_for_check.fiber().effect_in_context_owned(
            &owner_for_check,
            move || {
                let entry = Arc::new(HookEntry {
                    id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
                    ctx: owner.clone(),
                    options,
                    removed: AtomicBool::new(false),
                    callback,
                });
                {
                    let mut hooks = write(&inner.hooks);
                    let bucket = hooks
                        .entry(name_owned.clone())
                        .or_insert_with(HookBucket::new);
                    bucket.insert(Arc::clone(&entry), options.prepend);
                    inner.total_hooks.fetch_add(1, Ordering::Release);
                }
                let inner_dispose = Arc::clone(&inner);
                let name_dispose = name_owned.clone();
                Ok(EffectOutput::sync(move || {
                    inner_dispose.unregister(&name_dispose, &entry);
                    Ok(())
                }))
            },
            Some(label),
        )
    }

    #[inline]
    pub(crate) fn emit_sync_filtered<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let (_, result) = self.emit_sync_filtered_with_count::<E>(source, filter, payload);
        result
    }

    #[inline]
    pub(crate) fn emit_sync_filtered_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return (0, Ok(()));
        }
        let Some(snap_res) = self.snapshot_typed_sync::<E>() else {
            return (0, Ok(()));
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut matched = 0usize;
        let mut errors = Vec::new();
        match snap_res {
            Ok(typed_snap) => {
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (entry.callback)(payload)
                    })) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for event {:?}", E::NAME),
                        )),
                    };
                    match res {
                        Ok(_) => {
                            matched += 1;
                        }
                        Err(err) => {
                            if !is_once_skip(&err) {
                                matched += 1;
                                errors.push(err.to_string());
                            }
                        }
                    }
                }
            }
            Err(snap) => {
                let raw_bytes = match self.encode_for_raw(E::NAME, &snap, payload) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        errors.push(err.to_string());
                        None
                    }
                };
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (cb.erased)(payload)
                            })) {
                                Ok(res) => res,
                                Err(panic_payload) => Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("sync listener for event {:?}", E::NAME),
                                )),
                            };
                            match res {
                                Ok(_) => {
                                    matched += 1;
                                }
                                Err(err) => {
                                    if !is_once_skip(&err) {
                                        matched += 1;
                                        errors.push(err.to_string());
                                    }
                                }
                            }
                        }
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref() else {
                                continue;
                            };
                            let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                cb(Arc::clone(bytes))
                            })) {
                                Ok(res) => res,
                                Err(panic_payload) => Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("raw listener for event {:?}", E::NAME),
                                )),
                            };
                            matched += 1;
                            if let Err(err) = res {
                                errors.push(err.to_string());
                            }
                        }
                        other => {
                            errors.push(incompatible_listener_message(E::NAME, "sync", other));
                        }
                    }
                }
            }
        }
        let result = if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        };
        (matched, result)
    }
}

/// Typed event subscription and dispatch with automatic listener cleanup when a
/// component fiber unloads.
#[derive(Clone)]
pub struct EventEmitter {
    ctx: Context,
    inner: Arc<EventEmitterInner>,
}

impl EventEmitter {
    pub(crate) fn new(ctx: Context, inner: Arc<EventEmitterInner>) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner,
        }
    }

    /// Creates a standalone [`EventEmitter`] scoped to `ctx` with a diagnostic label.
    pub fn standalone(ctx: &Context, label: impl Into<String>) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::new(EventEmitterInner::new(label.into())),
        }
    }

    /// Returns a view of this emitter bound to a different owner context (e.g. a child fiber).
    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns whether any listeners are registered for `name`.
    pub fn has_hooks(&self, name: &str) -> bool {
        self.inner.has_hooks(name)
    }

    /// Returns whether an internal bucket exists for `name` (empty buckets are deleted on disposal).
    pub fn has_bucket(&self, name: &str) -> bool {
        self.inner.has_bucket(name)
    }

    /// Returns the number of registered listeners for `name`.
    pub fn listener_count(&self, name: &str) -> usize {
        self.inner.bucket_count(name)
    }

    /// Registers a synchronous typed event listener, removed automatically when
    /// the owner context's fiber unloads.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`] events.
    pub fn on<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let typed_cb: TypedSyncFn<E::Payload, E::Output> = Arc::new(listener);
        let erased_src = Arc::clone(&typed_cb);
        let erased: SyncCallback = Arc::new(move |payload: &dyn Any| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let out = erased_src(typed)?;
            Ok(Box::new(out))
        });
        let hook = SyncHook {
            erased,
            typed: Arc::new(typed_cb),
            payload_type: TypeId::of::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
        };
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Sync(hook))
    }

    /// Registers an asynchronous typed event listener for an [`AsyncMode`] event.
    pub fn on_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncMode>,
        F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let typed_cb: TypedAsyncFn<E::Payload, E::Output> = Arc::new(listener);
        let erased_src = Arc::clone(&typed_cb);
        let erased: AsyncCallback = Arc::new(move |payload: Arc<dyn Any + Send + Sync>| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let fut = erased_src(typed);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        let hook = AsyncHook {
            erased,
            typed: Arc::new(typed_cb),
            payload_type: TypeId::of::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
        };
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Async(hook))
    }

    /// Registers a one-shot synchronous typed event listener that unregisters
    /// itself upon its first invocation (safe under recursion and concurrent dispatches).
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`] events.
    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let called = Arc::new(AtomicBool::new(false));
        let holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let called_clone = Arc::clone(&called);
        let holder_clone = Arc::clone(&holder);

        let dispose = self.on::<E, _>(
            move |payload| {
                if called_clone.swap(true, Ordering::SeqCst) {
                    return Err(CoreError::custom("__cordis_once_skip__"));
                }
                if let Some(d) = lock(&holder_clone).take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *lock(&holder) = Some(dispose.clone());
        }
        Ok(dispose)
    }

    /// Registers a one-shot asynchronous typed event listener for an [`AsyncMode`] event.
    pub fn once_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncMode>,
        F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let called = Arc::new(AtomicBool::new(false));
        let holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let called_clone = Arc::clone(&called);
        let holder_clone = Arc::clone(&holder);
        let listener = Arc::new(listener);

        let dispose = self.on_async::<E, _>(
            move |payload| {
                if called_clone.swap(true, Ordering::SeqCst) {
                    return Box::pin(async { Err(CoreError::custom("__cordis_once_skip__")) });
                }
                if let Some(d) = lock(&holder_clone).take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *lock(&holder) = Some(dispose.clone());
        }
        Ok(dispose)
    }

    /// Registers a synchronous cascade middleware listener for a [`CascadeMode`] event `E`.
    pub fn on_cascade<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: Fn(
                &E::Payload,
                &mut dyn FnMut() -> Result<E::Output, CoreError>,
            ) -> Result<E::Output, CoreError>
            + Send
            + Sync
            + 'static,
    {
        let cb: CascadeCallback = Arc::new(move |payload, next| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let mut typed_next = || -> Result<E::Output, CoreError> {
                let boxed = next()?;
                boxed
                    .downcast::<E::Output>()
                    .map(|b| *b)
                    .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
            };
            let out = listener(typed, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Cascade(cb))
    }

    /// Registers a signal-aware synchronous cascade middleware listener for a [`CascadeMode`] event `E`.
    ///
    /// Composes seamlessly in the same middleware chain as listeners registered with
    /// [`EventEmitter::on_cascade`].
    pub fn on_cascade_with_signal<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: Fn(
                &E::Payload,
                Option<&AbortSignal>,
                &mut dyn FnMut() -> Result<E::Output, CoreError>,
            ) -> Result<E::Output, CoreError>
            + Send
            + Sync
            + 'static,
    {
        let cb: CascadeSignalCallback = Arc::new(move |payload, signal, next| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let mut typed_next = || -> Result<E::Output, CoreError> {
                let boxed = next()?;
                boxed
                    .downcast::<E::Output>()
                    .map(|b| *b)
                    .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
            };
            let out = listener(typed, signal, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            options,
            HookCallback::CascadeWithSignal(cb),
        )
    }

    /// Registers an asynchronous cascade middleware listener for an [`AsyncCascadeMode`] event `E`.
    pub fn on_cascade_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: Fn(
                Arc<E::Payload>,
                Arc<dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: AsyncCascadeCallback = Arc::new(move |payload, next| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let typed_next: Arc<
                dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync,
            > = Arc::new(move || {
                let fut = next();
                Box::pin(async move {
                    let boxed = fut.await?;
                    boxed
                        .downcast::<E::Output>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
                })
            });
            let fut = listener(typed, typed_next);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::CascadeAsync(cb))
    }

    /// Registers a signal-aware asynchronous cascade middleware listener for an
    /// [`AsyncCascadeMode`] event `E`.
    ///
    /// Composes seamlessly in the same middleware chain as listeners registered with
    /// [`EventEmitter::on_cascade_async`].
    pub fn on_cascade_async_with_signal<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: Fn(
                Arc<E::Payload>,
                Option<AbortSignal>,
                Arc<dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: AsyncCascadeSignalCallback = Arc::new(move |payload, signal, next| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let typed_next: Arc<
                dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync,
            > = Arc::new(move || {
                let fut = next();
                Box::pin(async move {
                    let boxed = fut.await?;
                    boxed
                        .downcast::<E::Output>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
                })
            });
            let fut = listener(typed, signal, typed_next);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            options,
            HookCallback::CascadeAsyncWithSignal(cb),
        )
    }

    /// Registers a `postcard` binary codec for `E` so typed emits lazily bridge to
    /// [`EventEmitter::on_raw`] subscribers and [`EventEmitter::emit_raw`] /
    /// [`EventEmitter::emit_raw_async`] decode once for typed listeners.
    pub fn register_codec<E>(&self)
    where
        E: EventKey,
        E::Payload: Serialize + DeserializeOwned,
    {
        self.inner.register_codec::<E>();
    }

    /// Returns whether a binary `postcard` codec has been registered for `name`.
    pub fn has_codec(&self, name: &str) -> bool {
        self.inner.has_codec(name)
    }

    /// Registers a raw `postcard` byte listener for topic `name`, removed automatically
    /// when the owner context's fiber unloads.
    pub fn on_raw<F>(
        &self,
        name: &str,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        let cb: RawCallback = Arc::new(listener);
        self.inner
            .register_entry(&self.ctx, name, options, HookCallback::Raw(cb))
    }

    /// Registers a synchronous owned-value transform stage for a [`WaterfallMode`] event `E`.
    pub fn on_map<E, F>(&self, mapper: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = WaterfallMode>,
        F: Fn(E::Payload) -> Result<E::Payload, CoreError> + Send + Sync + 'static,
    {
        let cb: MapCallback = Arc::new(move |value: Box<dyn Any + Send + Sync>| {
            let typed = value
                .downcast::<E::Payload>()
                .map(|b| *b)
                .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall payload"))?;
            let out = mapper(typed)?;
            Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Map(cb))
    }

    /// Registers an asynchronous owned-value transform stage for a [`WaterfallMode`] event `E`.
    pub fn on_map_async<E, F>(
        &self,
        mapper: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = WaterfallMode>,
        F: Fn(E::Payload) -> BoxFuture<'static, Result<E::Payload, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: MapAsyncCallback = Arc::new(move |value: Box<dyn Any + Send + Sync>| {
            let typed = match value.downcast::<E::Payload>() {
                Ok(b) => *b,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(
                            E::NAME,
                            "waterfall payload",
                        ))
                    });
                }
            };
            let fut = mapper(typed);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::MapAsync(cb))
    }
}

impl EventEmitter {
    /// Dispatches a [`SyncMode`] event synchronously to all matching listeners.
    /// Every matching listener runs even if an earlier listener errors; errors are
    /// collected into an [`AggregateError`].
    #[inline]
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.emit_sync_filtered::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously using `source`'s context filter.
    #[inline]
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner
            .emit_sync_filtered::<E>(Some(source), None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with an optional source context and custom filter.
    #[inline]
    pub fn emit_filtered<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.emit_sync_filtered::<E>(source, filter, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously and returns the number of active
    /// listeners that handled the event alongside any [`AggregateError`].
    #[inline]
    pub(crate) fn emit_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        self.inner
            .emit_sync_filtered_with_count::<E>(None, None, payload)
    }

    /// Dispatches an [`AsyncMode`] event asynchronously to all matching listeners concurrently.
    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously using `source`'s context filter.
    pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(Some(source), None, payload)
            .await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously with an optional source context and custom filter.
    pub async fn emit_async_filtered<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        let Some(snap_res) = self.inner.snapshot_typed_async::<E>() else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        match snap_res {
            Ok(typed_snap) => {
                let mut futs: Vec<AsyncDispatchSlot<E::Payload, E::Output>> =
                    if typed_snap.has_async {
                        Vec::with_capacity(typed_snap.entries.len())
                    } else {
                        Vec::new()
                    };
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    match &entry.callback {
                        TypedAsyncItem::Sync(cb) => {
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    cb(&*payload)
                                })) {
                                    Ok(res) => res.map(|_| ()),
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("sync listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res
                                    && !is_once_skip(&err)
                                {
                                    errors.push(err.to_string());
                                }
                            } else {
                                futs.push(AsyncDispatchSlot::Sync {
                                    cb: Some(Arc::clone(cb)),
                                    payload: Some(Arc::clone(&payload)),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        TypedAsyncItem::Async(cb) => {
                            match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                cb(Arc::clone(&payload))
                            })) {
                                Ok(fut) => {
                                    futs.push(AsyncDispatchSlot::Async {
                                        fut,
                                        event_name: E::NAME,
                                    });
                                }
                                Err(panic_payload) => {
                                    let err = CoreError::from_panic(
                                        panic_payload,
                                        &format!("async listener for event {:?}", E::NAME),
                                    );
                                    errors.push(err.to_string());
                                }
                            }
                        }
                    }
                }
                if !futs.is_empty() {
                    let results = join_all(futs).await;
                    errors.extend(results.into_iter().filter_map(|r| match r {
                        Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                        _ => None,
                    }));
                }
            }
            Err(snap) => {
                let mut futs: Vec<ErasedAsyncDispatchSlot<'_>> = Vec::new();
                let raw_bytes = match self.inner.encode_for_raw(E::NAME, &snap, &*payload) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        errors.push(err.to_string());
                        None
                    }
                };
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    (cb.erased)(&*payload)
                                })) {
                                    Ok(res) => res.map(|_| ()),
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("sync listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res
                                    && !is_once_skip(&err)
                                {
                                    errors.push(err.to_string());
                                }
                            } else {
                                let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                                futs.push(ErasedAsyncDispatchSlot::Sync {
                                    cb: Some(Arc::clone(&cb.erased)),
                                    payload: Some(any_payload),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        HookCallback::Async(cb) => {
                            let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                            match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (cb.erased)(any_payload)
                            })) {
                                Ok(fut) => {
                                    futs.push(ErasedAsyncDispatchSlot::Async {
                                        fut,
                                        event_name: E::NAME,
                                    });
                                }
                                Err(panic_payload) => {
                                    let err = CoreError::from_panic(
                                        panic_payload,
                                        &format!("async listener for event {:?}", E::NAME),
                                    );
                                    errors.push(err.to_string());
                                }
                            }
                        }
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref().map(Arc::clone) else {
                                continue;
                            };
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    cb(bytes)
                                })) {
                                    Ok(res) => res,
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("raw listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res {
                                    errors.push(err.to_string());
                                }
                            } else {
                                futs.push(ErasedAsyncDispatchSlot::Raw {
                                    cb: Some(Arc::clone(cb)),
                                    bytes: Some(bytes),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        other => {
                            errors.push(incompatible_listener_message(E::NAME, "async", other));
                        }
                    }
                }
                if !futs.is_empty() {
                    let results = join_all(futs).await;
                    errors.extend(results.into_iter().filter_map(|r| match r {
                        Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                        _ => None,
                    }));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

    /// Dispatches an [`AsyncMode`] event sequentially in bucket order, awaiting each matching
    /// listener before starting the next and collecting all errors into an [`AggregateError`].
    pub async fn emit_serial<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event sequentially using `source`'s context filter.
    pub async fn emit_serial_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(Some(source), None, payload)
            .await
    }

    /// Dispatches an [`AsyncMode`] event sequentially with an optional source context and custom filter.
    pub async fn emit_serial_filtered<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let raw_bytes = match self.inner.encode_for_raw(E::NAME, &snap, &*payload) {
            Ok(bytes) => bytes,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Sync(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&*payload))) {
                        Ok(res) => res.map(|_| ()),
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(any_payload))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res.map(|_| ()),
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async listener for event {:?}", E::NAME),
                            )),
                        },
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Raw(cb) => {
                    let Some(bytes) = raw_bytes.as_ref() else {
                        continue;
                    };
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(Arc::clone(bytes)))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("raw listener for event {:?}", E::NAME),
                        )),
                    }
                }
                other => {
                    errors.push(incompatible_listener_message(E::NAME, "serial", other));
                    continue;
                }
            };
            if let Err(err) = res
                && !is_once_skip(&err)
            {
                errors.push(err.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

    /// Dispatches a raw `postcard` payload synchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to
    /// matching synchronous typed listeners.
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        self.emit_raw_filtered(name, None, None, payload)
    }

    /// Dispatches a raw `postcard` payload synchronously with optional source and custom filters.
    pub fn emit_raw_filtered(
        &self,
        name: &str,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(name) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = match self.inner.decode_for_typed(name, &snap, &payload) {
            Ok(val) => val,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Raw(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(Arc::clone(&payload)))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("raw listener for event {name:?}"),
                        )),
                    }
                }
                HookCallback::Sync(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&**typed))) {
                        Ok(res) => res.map(|_| ()),
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for raw event {name:?}"),
                        )),
                    }
                }
                _ => continue,
            };
            if let Err(err) = res
                && !is_once_skip(&err)
            {
                errors.push(err.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(name, errors))
        }
    }

    /// Dispatches a raw `postcard` payload asynchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to both
    /// synchronous and asynchronous typed listeners.
    pub async fn emit_raw_async(
        &self,
        name: &str,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        self.emit_raw_async_filtered(name, None, None, payload)
            .await
    }

    /// Dispatches a raw `postcard` payload asynchronously with optional source and custom filters.
    pub async fn emit_raw_async_filtered(
        &self,
        name: &str,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(name) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = match self.inner.decode_for_typed(name, &snap, &payload) {
            Ok(val) => val,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        let mut futs: Vec<ErasedAsyncDispatchSlot<'_>> = Vec::new();
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Raw(cb) => {
                    if futs.is_empty() {
                        let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                            cb(Arc::clone(&payload))
                        })) {
                            Ok(res) => res,
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("raw listener for event {name:?}"),
                            )),
                        };
                        if let Err(err) = res
                            && !is_once_skip(&err)
                        {
                            errors.push(err.to_string());
                        }
                    } else {
                        futs.push(ErasedAsyncDispatchSlot::Raw {
                            cb: Some(Arc::clone(cb)),
                            bytes: Some(Arc::clone(&payload)),
                            event_name: name,
                        });
                    }
                }
                HookCallback::Sync(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    if futs.is_empty() {
                        let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                            (cb.erased)(&**typed)
                        })) {
                            Ok(res) => res.map(|_| ()),
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("sync listener for event {name:?}"),
                            )),
                        };
                        if let Err(err) = res
                            && !is_once_skip(&err)
                        {
                            errors.push(err.to_string());
                        }
                    } else {
                        futs.push(ErasedAsyncDispatchSlot::Sync {
                            cb: Some(Arc::clone(&cb.erased)),
                            payload: Some(Arc::clone(typed)),
                            event_name: name,
                        });
                    }
                }
                HookCallback::Async(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (cb.erased)(Arc::clone(typed))
                    })) {
                        Ok(fut) => {
                            futs.push(ErasedAsyncDispatchSlot::Async {
                                fut,
                                event_name: name,
                            });
                        }
                        Err(panic_payload) => {
                            let err = CoreError::from_panic(
                                panic_payload,
                                &format!("async listener for event {name:?}"),
                            );
                            errors.push(err.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if !futs.is_empty() {
            let results = join_all(futs).await;
            errors.extend(results.into_iter().filter_map(|r| match r {
                Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                _ => None,
            }));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(name, errors))
        }
    }
}

impl EventEmitter {
    /// Dispatches a [`SyncMode`] event synchronously in order until a listener returns `Ok(Some(value))`.
    pub fn bail<E, R>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = SyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_filtered::<E, R>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with filtering until a listener returns `Ok(Some(value))`.
    pub fn bail_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = SyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        let Some(snap_res) = self.inner.snapshot_typed_sync::<E>() else {
            return Ok(None);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        match snap_res {
            Ok(typed_snap) => {
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (entry.callback)(payload)
                    })) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    };
                    match res {
                        Ok(Some(val)) => return Ok(Some(val)),
                        Ok(None) => {}
                        Err(err) if is_once_skip(&err) => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            Err(snap) => {
                let hooks = snap.entries;
                for hook in hooks.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (cb.erased)(payload)
                            })) {
                                Ok(res) => res,
                                Err(panic_payload) => Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("sync bail listener for event {:?}", E::NAME),
                                )),
                            };
                            match res {
                                Ok(boxed) => {
                                    let out = boxed.downcast::<Option<R>>().map(|b| *b).map_err(
                                        |_| {
                                            event_type_mismatch::<Option<R>>(E::NAME, "bail output")
                                        },
                                    )?;
                                    if out.is_some() {
                                        return Ok(out);
                                    }
                                }
                                Err(err) if is_once_skip(&err) => continue,
                                Err(err) => return Err(err),
                            }
                        }
                        other => {
                            return Err(CoreError::custom(incompatible_listener_message(
                                E::NAME,
                                "sync",
                                other,
                            )));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Dispatches an [`AsyncMode`] event asynchronously in order, awaiting each matching
    /// listener until one returns `Ok(Some(value))`.
    pub async fn bail_async<E, R>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = AsyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_async_filtered::<E, R>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously in order with filtering.
    pub async fn bail_async_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = AsyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(None);
        };
        let hooks = snap.entries;
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res = match &hook.callback {
                HookCallback::Sync(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&*payload))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(any_payload))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res,
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async bail listener for event {:?}", E::NAME),
                            )),
                        },
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async bail listener for event {:?}", E::NAME),
                        )),
                    }
                }
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "async",
                        other,
                    )));
                }
            };
            match res {
                Ok(boxed) => {
                    let out = boxed
                        .downcast::<Option<R>>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<Option<R>>(E::NAME, "bail output"))?;
                    if out.is_some() {
                        return Ok(out);
                    }
                }
                Err(err) if is_once_skip(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }
}

impl EventEmitter {
    /// Runs a synchronous [`WaterfallMode`] transform pipeline, threading owned `E::Payload`
    /// through each matching [`EventEmitter::on_map`] stage in bucket order and short-circuiting
    /// on the first error.
    pub fn waterfall<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_filtered::<E>(None, None, initial)
    }

    /// Runs a synchronous [`WaterfallMode`] transform pipeline with optional source and custom filters.
    pub fn waterfall_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(initial);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(res) => res?,
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::Raw(_) => continue,
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "waterfall",
                        other,
                    )));
                }
            }
        }
        current
            .downcast::<E::Payload>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall output"))
    }

    /// Runs an asynchronous [`WaterfallMode`] transform pipeline, threading owned `E::Payload`
    /// through each matching [`EventEmitter::on_map`] and [`EventEmitter::on_map_async`] stage
    /// in bucket order and short-circuiting on the first error.
    pub async fn waterfall_async<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_async_filtered::<E>(None, None, initial)
            .await
    }

    /// Runs an asynchronous [`WaterfallMode`] transform pipeline with optional source and custom filters.
    pub async fn waterfall_async_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(initial);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(res) => res?,
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::MapAsync(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res?,
                            Err(panic_payload) => {
                                return Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("async waterfall mapper for event {:?}", E::NAME),
                                ));
                            }
                        },
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::Raw(_) => continue,
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "waterfall_async",
                        other,
                    )));
                }
            }
        }
        current
            .downcast::<E::Payload>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall output"))
    }
}

impl EventEmitter {
    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain.
    /// Listeners wrap the remaining chain outermost-first; calling `next()` more
    /// than once in the same listener returns an error.
    pub fn cascade<E, F>(&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(
            None,
            None,
            payload,
            CascadeOptions::default(),
            inner,
        )
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with [`CascadeOptions`].
    pub fn cascade_with_signal<E, F>(
        &self,
        payload: &E::Payload,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(None, None, payload, options, inner)
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with optional filtering.
    pub fn cascade_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(
            source,
            filter,
            payload,
            CascadeOptions::default(),
            inner,
        )
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with optional
    /// filtering and [`CascadeOptions`].
    pub fn cascade_filtered_with_signal<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        let signal = options.signal.as_ref();
        if signal.is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return inner();
        };
        let hooks = snap.entries;
        if hooks.is_empty() {
            return inner();
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut inner_opt = Some(inner);
        let boxed = dispatch_cascade_sync(
            E::NAME,
            &hooks,
            0,
            source_filter,
            filter,
            payload,
            signal,
            &mut || {
                let f = inner_opt
                    .take()
                    .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
                let out = f()?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            },
        )?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain.
    pub async fn cascade_async<E, F>(
        &self,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(
            None,
            None,
            payload,
            CascadeOptions::default(),
            inner,
        )
        .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with
    /// [`CascadeOptions`].
    pub async fn cascade_async_with_signal<E, F>(
        &self,
        payload: Arc<E::Payload>,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(None, None, payload, options, inner)
            .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with optional filtering.
    pub async fn cascade_async_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(
            source,
            filter,
            payload,
            CascadeOptions::default(),
            inner,
        )
        .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with optional
    /// filtering and [`CascadeOptions`].
    pub async fn cascade_async_filtered_with_signal<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        let signal = options.signal;
        if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return inner().await;
        };
        let hooks = snap.entries;
        if hooks.is_empty() {
            return inner().await;
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate()).cloned();
        let (hooks, source_filter) = if filter.is_some() {
            let filtered: Arc<[Arc<HookEntry>]> = hooks
                .iter()
                .filter(|hook| hook_matches(hook, source_filter.as_ref(), filter))
                .cloned()
                .collect();
            if filtered.is_empty() {
                if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                return inner().await;
            }
            (filtered, None)
        } else {
            (hooks, source_filter)
        };
        let inner_cell: AsyncInnerCell = Arc::new(Mutex::new(Some(Box::new(move || {
            let fut = inner();
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        }))));
        let any_payload: Arc<dyn Any + Send + Sync> = payload;
        let boxed = dispatch_cascade_async(
            E::NAME,
            hooks,
            0,
            source_filter,
            any_payload,
            signal,
            inner_cell,
        )
        .await?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_cascade_sync(
    event_name: &'static str,
    hooks: &[Arc<HookEntry>],
    mut index: usize,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&dyn Fn(&Context) -> bool>,
    payload: &dyn Any,
    signal: Option<&AbortSignal>,
    inner: &mut dyn FnMut() -> Result<Box<dyn Any + Send + Sync>, CoreError>,
) -> Result<Box<dyn Any + Send + Sync>, CoreError> {
    if signal.is_some_and(AbortSignal::is_aborted) {
        return Err(CoreError::Aborted);
    }
    while index < hooks.len() && !hook_matches(&hooks[index], source_filter, custom_filter) {
        index += 1;
    }
    if index >= hooks.len() {
        if signal.is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        return match std::panic::catch_unwind(AssertUnwindSafe(inner)) {
            Ok(res) => res,
            Err(panic_payload) => Err(CoreError::from_panic(
                panic_payload,
                &format!("cascade inner handler for event {event_name:?}"),
            )),
        };
    }
    let hook = &hooks[index];
    match &hook.callback {
        HookCallback::Cascade(cb) => {
            let mut called = false;
            let mut next = || {
                if called {
                    return Err(CoreError::custom("next() called multiple times"));
                }
                called = true;
                if signal.is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                dispatch_cascade_sync(
                    event_name,
                    hooks,
                    index + 1,
                    source_filter,
                    custom_filter,
                    payload,
                    signal,
                    inner,
                )
            };
            match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, &mut next))) {
                Ok(res) => res,
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("sync cascade listener for event {event_name:?}"),
                )),
            }
        }
        HookCallback::CascadeWithSignal(cb) => {
            let mut called = false;
            let mut next = || {
                if called {
                    return Err(CoreError::custom("next() called multiple times"));
                }
                called = true;
                if signal.is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                dispatch_cascade_sync(
                    event_name,
                    hooks,
                    index + 1,
                    source_filter,
                    custom_filter,
                    payload,
                    signal,
                    inner,
                )
            };
            match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, signal, &mut next))) {
                Ok(res) => res,
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("sync cascade listener for event {event_name:?}"),
                )),
            }
        }
        other => Err(CoreError::custom(incompatible_listener_message(
            event_name, "cascade", other,
        ))),
    }
}

type AsyncInnerCell = Arc<
    Mutex<
        Option<
            Box<
                dyn FnOnce() -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
                    + Send,
            >,
        >,
    >,
>;

fn dispatch_cascade_async(
    event_name: &'static str,
    hooks: Arc<[Arc<HookEntry>]>,
    mut index: usize,
    source_filter: Option<ContextFilter>,
    payload: Arc<dyn Any + Send + Sync>,
    signal: Option<AbortSignal>,
    inner: AsyncInnerCell,
) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>> {
    Box::pin(async move {
        if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let no_custom: Option<&dyn Fn(&Context) -> bool> = None;
        while index < hooks.len() && !hook_matches(&hooks[index], source_filter.as_ref(), no_custom)
        {
            index += 1;
        }
        if index >= hooks.len() {
            if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
                return Err(CoreError::Aborted);
            }
            let f = lock(&inner)
                .take()
                .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
            return match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(res) => res,
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade inner handler for event {event_name:?}"),
                    )),
                },
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("async cascade inner handler for event {event_name:?}"),
                )),
            };
        }
        let hook = Arc::clone(&hooks[index]);
        match &hook.callback {
            HookCallback::CascadeAsync(cb) => {
                let called = Arc::new(AtomicBool::new(false));
                let hooks_next = Arc::clone(&hooks);
                let source_filter_next = source_filter.clone();
                let payload_next = Arc::clone(&payload);
                let signal_next = signal.clone();
                let inner_next = Arc::clone(&inner);
                let next: AsyncCascadeNext = Arc::new(move || {
                    if called.swap(true, Ordering::SeqCst) {
                        return Box::pin(async {
                            Err(CoreError::custom("next() called multiple times"))
                        });
                    }
                    if signal_next.as_ref().is_some_and(AbortSignal::is_aborted) {
                        return Box::pin(async { Err(CoreError::Aborted) });
                    }
                    dispatch_cascade_async(
                        event_name,
                        Arc::clone(&hooks_next),
                        index + 1,
                        source_filter_next.clone(),
                        Arc::clone(&payload_next),
                        signal_next.clone(),
                        Arc::clone(&inner_next),
                    )
                });
                match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, next))) {
                    Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async cascade listener for event {event_name:?}"),
                        )),
                    },
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade listener for event {event_name:?}"),
                    )),
                }
            }
            HookCallback::CascadeAsyncWithSignal(cb) => {
                let called = Arc::new(AtomicBool::new(false));
                let hooks_next = Arc::clone(&hooks);
                let source_filter_next = source_filter.clone();
                let payload_next = Arc::clone(&payload);
                let signal_next = signal.clone();
                let inner_next = Arc::clone(&inner);
                let next: AsyncCascadeNext = Arc::new(move || {
                    if called.swap(true, Ordering::SeqCst) {
                        return Box::pin(async {
                            Err(CoreError::custom("next() called multiple times"))
                        });
                    }
                    if signal_next.as_ref().is_some_and(AbortSignal::is_aborted) {
                        return Box::pin(async { Err(CoreError::Aborted) });
                    }
                    dispatch_cascade_async(
                        event_name,
                        Arc::clone(&hooks_next),
                        index + 1,
                        source_filter_next.clone(),
                        Arc::clone(&payload_next),
                        signal_next.clone(),
                        Arc::clone(&inner_next),
                    )
                });
                match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, signal, next))) {
                    Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async cascade listener for event {event_name:?}"),
                        )),
                    },
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade listener for event {event_name:?}"),
                    )),
                }
            }
            other => Err(CoreError::custom(incompatible_listener_message(
                event_name,
                "cascade_async",
                other,
            ))),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Context;
    use crate::error::CoreError;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::fiber::Disposable;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::lock::lock;
    use serde::{Deserialize, Serialize};
    use std::sync::Arc;
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Mutex;
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(not(target_arch = "wasm32"))]
    struct SerialEvent;
    #[cfg(not(target_arch = "wasm32"))]
    impl EventKey for SerialEvent {
        const NAME: &'static str = "test/serial";
        type Mode = AsyncMode;
        type Payload = u32;
        type Output = ();
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct WaterfallEvent;
    #[cfg(not(target_arch = "wasm32"))]
    impl EventKey for WaterfallEvent {
        const NAME: &'static str = "test/waterfall";
        type Mode = WaterfallMode;
        type Payload = String;
        type Output = String;
    }

    #[derive(Debug, Clone)]
    struct CountingPayload {
        value: u32,
        ser_calls: Arc<AtomicUsize>,
    }

    impl Serialize for CountingPayload {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.ser_calls.fetch_add(1, Ordering::SeqCst);
            self.value.serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for CountingPayload {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let value = u32::deserialize(deserializer)?;
            Ok(Self {
                value,
                ser_calls: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    struct CountingEvent;
    impl EventKey for CountingEvent {
        const NAME: &'static str = "test/counting";
        type Mode = SyncMode;
        type Payload = CountingPayload;
        type Output = ();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct WireNote {
        text: String,
        code: u32,
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct WireNoteSyncEvent;
    #[cfg(not(target_arch = "wasm32"))]
    impl EventKey for WireNoteSyncEvent {
        const NAME: &'static str = "test/wire-note";
        type Mode = SyncMode;
        type Payload = WireNote;
        type Output = ();
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct WireNoteAsyncEvent;
    #[cfg(not(target_arch = "wasm32"))]
    impl EventKey for WireNoteAsyncEvent {
        const NAME: &'static str = "test/wire-note-async";
        type Mode = AsyncMode;
        type Payload = WireNote;
        type Output = ();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_serial_runs_sequentially_skips_disposed_and_collects_errors() {
        let ctx = Context::new();
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let second_disposable: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

        let log1 = Arc::clone(&log);
        let disp_holder = Arc::clone(&second_disposable);
        let _d1 = ctx
            .events()
            .on_async::<SerialEvent, _>(
                move |_| {
                    let log1 = Arc::clone(&log1);
                    let disp_holder = Arc::clone(&disp_holder);
                    Box::pin(async move {
                        lock(&log1).push("first:start");
                        tokio::task::yield_now().await;
                        if let Some(d) = lock(&disp_holder).take() {
                            let _ = d.dispose_sync();
                        }
                        lock(&log1).push("first:end");
                        Ok(())
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        let log2 = Arc::clone(&log);
        let d2 = ctx
            .events()
            .on_async::<SerialEvent, _>(
                move |_| {
                    let log2 = Arc::clone(&log2);
                    Box::pin(async move {
                        lock(&log2).push("second:should-not-run");
                        Ok(())
                    })
                },
                EventOptions::default(),
            )
            .unwrap();
        *lock(&second_disposable) = Some(d2);

        let log3 = Arc::clone(&log);
        let _d3 = ctx
            .events()
            .on_async::<SerialEvent, _>(
                move |_| {
                    let log3 = Arc::clone(&log3);
                    Box::pin(async move {
                        lock(&log3).push("third:err");
                        Err(CoreError::custom("third failed"))
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        let log4 = Arc::clone(&log);
        let _d4 = ctx
            .events()
            .on::<SerialEvent, _>(
                move |_| {
                    lock(&log4).push("fourth:panic");
                    panic!("boom in serial");
                },
                EventOptions::default(),
            )
            .unwrap();

        let err = ctx
            .events()
            .emit_serial::<SerialEvent>(Arc::new(7))
            .await
            .expect_err("should collect errors from third and fourth listeners");
        assert_eq!(err.errors.len(), 2);
        assert!(err.errors[0].contains("third failed"));
        assert!(err.errors[1].contains("boom in serial"));
        assert_eq!(
            *lock(&log),
            vec!["first:start", "first:end", "third:err", "fourth:panic"]
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn waterfall_sync_and_async_respects_order_prepend_filter_disposal_and_short_circuit() {
        let root = Context::new();
        let child_a = root.extend();
        let child_b = root.extend();
        let child_a_for_filter = child_a.clone();
        let filtered_source = root.with_filter(move |c| c.ptr_eq(&child_a_for_filter));

        let _d1 = child_a
            .events()
            .on_map::<WaterfallEvent, _>(|v| Ok(format!("{v}+a")), EventOptions::default())
            .unwrap();
        let _d2 = child_a
            .events()
            .on_map::<WaterfallEvent, _>(|v| Ok(format!("pre:{v}")), EventOptions::prepend())
            .unwrap();
        let _d_filtered_out = child_b
            .events()
            .on_map::<WaterfallEvent, _>(|v| Ok(format!("{v}+b")), EventOptions::default())
            .unwrap();

        let sync_res = root
            .events()
            .waterfall_filtered::<WaterfallEvent>(Some(&filtered_source), None, "init".to_owned())
            .unwrap();
        assert_eq!(sync_res, "pre:init+a");

        // Async waterfall composes sync `on_map` and async `on_map_async`, and short-circuits on error.
        let _d_async = child_a
            .events()
            .on_map_async::<WaterfallEvent, _>(
                |v| {
                    Box::pin(async move {
                        tokio::task::yield_now().await;
                        Ok(format!("{v}+async"))
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        let async_res = root
            .events()
            .waterfall_async_filtered::<WaterfallEvent>(
                Some(&filtered_source),
                None,
                "init".to_owned(),
            )
            .await
            .unwrap();
        assert_eq!(async_res, "pre:init+a+async");

        // Error short-circuits subsequent stages.
        let ran_after_err = Arc::new(AtomicBool::new(false));
        let _d_err = child_a
            .events()
            .on_map::<WaterfallEvent, _>(
                |_| Err(CoreError::custom("stop pipeline")),
                EventOptions::default(),
            )
            .unwrap();
        let ran_flag = Arc::clone(&ran_after_err);
        let _d_after = child_a
            .events()
            .on_map::<WaterfallEvent, _>(
                move |v| {
                    ran_flag.store(true, Ordering::SeqCst);
                    Ok(v)
                },
                EventOptions::default(),
            )
            .unwrap();

        let err = root
            .events()
            .waterfall_async_filtered::<WaterfallEvent>(
                Some(&filtered_source),
                None,
                "init".to_owned(),
            )
            .await
            .expect_err("waterfall must short-circuit on first error");
        assert!(err.to_string().contains("stop pipeline"));
        assert!(!ran_after_err.load(Ordering::SeqCst));
    }

    #[test]
    fn lazy_codec_zero_overhead_when_no_raw_listeners_and_single_encode_for_multiple_raw() {
        let ctx = Context::new();
        ctx.events().register_codec::<CountingEvent>();
        assert!(ctx.events().has_codec(CountingEvent::NAME));

        let typed_hits = Arc::new(AtomicUsize::new(0));
        let typed_hits_clone = Arc::clone(&typed_hits);
        let _typed = ctx
            .events()
            .on::<CountingEvent, _>(
                move |p| {
                    assert_eq!(p.value, 99);
                    typed_hits_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();

        // With zero raw listeners, `emit` must perform ZERO serialization calls.
        let ser_calls = Arc::new(AtomicUsize::new(0));
        let payload = CountingPayload {
            value: 99,
            ser_calls: Arc::clone(&ser_calls),
        };
        ctx.events().emit::<CountingEvent>(&payload).unwrap();
        assert_eq!(typed_hits.load(Ordering::SeqCst), 1);
        assert_eq!(ser_calls.load(Ordering::SeqCst), 0);

        // Attach two raw listeners: `emit` must encode exactly ONCE and share `Arc<[u8]>`.
        let raw_hits = Arc::new(AtomicUsize::new(0));
        let r1 = Arc::clone(&raw_hits);
        let d_raw1 = ctx
            .events()
            .on_raw(
                CountingEvent::NAME,
                move |bytes| {
                    let decoded: u32 = crate::codec::decode_postcard(&bytes)
                        .map_err(|err| CoreError::custom(err.to_string()))?;
                    assert_eq!(decoded, 99);
                    r1.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();
        let r2 = Arc::clone(&raw_hits);
        let d_raw2 = ctx
            .events()
            .on_raw(
                CountingEvent::NAME,
                move |bytes| {
                    let decoded: u32 = crate::codec::decode_postcard(&bytes)
                        .map_err(|err| CoreError::custom(err.to_string()))?;
                    assert_eq!(decoded, 99);
                    r2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();

        ctx.events().emit::<CountingEvent>(&payload).unwrap();
        assert_eq!(typed_hits.load(Ordering::SeqCst), 2);
        assert_eq!(raw_hits.load(Ordering::SeqCst), 2);
        assert_eq!(ser_calls.load(Ordering::SeqCst), 1);

        // Dispose both raw listeners -> back to ZERO serialization overhead.
        d_raw1.dispose_sync().unwrap();
        d_raw2.dispose_sync().unwrap();
        ctx.events().emit::<CountingEvent>(&payload).unwrap();
        assert_eq!(ser_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_raw_and_emit_raw_async_decode_once_and_deliver_to_unregistered_topics() {
        let ctx = Context::new();
        ctx.events().register_codec::<WireNoteSyncEvent>();
        ctx.events().register_codec::<WireNoteAsyncEvent>();

        let sync_seen = Arc::new(Mutex::new(Vec::<WireNote>::new()));
        let s1 = Arc::clone(&sync_seen);
        let _l1 = ctx
            .events()
            .on::<WireNoteSyncEvent, _>(
                move |note| {
                    lock(&s1).push(note.clone());
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();
        let s2 = Arc::clone(&sync_seen);
        let _l2 = ctx
            .events()
            .on::<WireNoteSyncEvent, _>(
                move |note| {
                    lock(&s2).push(note.clone());
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();

        let note = WireNote {
            text: "hello-wire".to_owned(),
            code: 200,
        };
        let encoded: Arc<[u8]> = Arc::from(crate::codec::encode_postcard(&note).unwrap());
        ctx.events()
            .emit_raw(WireNoteSyncEvent::NAME, Arc::clone(&encoded))
            .unwrap();
        assert_eq!(lock(&sync_seen).len(), 2);
        assert_eq!(lock(&sync_seen)[0], note);

        // Async typed listener receives `emit_raw_async`.
        let async_seen = Arc::new(Mutex::new(Vec::<WireNote>::new()));
        let a1 = Arc::clone(&async_seen);
        let _la = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |note| {
                    let a1 = Arc::clone(&a1);
                    Box::pin(async move {
                        lock(&a1).push((*note).clone());
                        Ok(())
                    })
                },
                EventOptions::default(),
            )
            .unwrap();
        ctx.events()
            .emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded))
            .await
            .unwrap();
        assert_eq!(*lock(&async_seen), vec![note]);

        // Unregistered topic delivers raw bytes directly to `on_raw` without error.
        let raw_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let r1 = Arc::clone(&raw_seen);
        let _lr = ctx
            .events()
            .on_raw(
                "unregistered/topic",
                move |bytes| {
                    lock(&r1).push(bytes.to_vec());
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap();
        ctx.events()
            .emit_raw("unregistered/topic", Arc::from(&b"raw-bytes"[..]))
            .unwrap();
        assert_eq!(*lock(&raw_seen), vec![b"raw-bytes".to_vec()]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_raw_async_runs_async_listeners_concurrently() {
        let ctx = Context::new();
        ctx.events().register_codec::<WireNoteAsyncEvent>();

        let listener_count = 4usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(listener_count));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let mut disposables = Vec::with_capacity(listener_count);

        for _ in 0..listener_count {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            disposables.push(
                ctx.events()
                    .on_async::<WireNoteAsyncEvent, _>(
                        move |_| {
                            let barrier = Arc::clone(&barrier);
                            let in_flight = Arc::clone(&in_flight);
                            let max_in_flight = Arc::clone(&max_in_flight);
                            Box::pin(async move {
                                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                                max_in_flight.fetch_max(current, Ordering::SeqCst);
                                // A barrier wait can only complete if all listeners are polled
                                // concurrently by `join_all`; sequential awaiting would time out.
                                barrier.wait().await;
                                in_flight.fetch_sub(1, Ordering::SeqCst);
                                Ok(())
                            })
                        },
                        EventOptions::default(),
                    )
                    .unwrap(),
            );
        }

        let note = WireNote {
            text: "concurrent".to_owned(),
            code: 201,
        };
        let encoded: Arc<[u8]> = Arc::from(crate::codec::encode_postcard(&note).unwrap());
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            ctx.events()
                .emit_raw_async(WireNoteAsyncEvent::NAME, encoded),
        )
        .await
        .expect("emit_raw_async must fan out async listeners concurrently")
        .unwrap();

        assert_eq!(max_in_flight.load(Ordering::SeqCst), listener_count);
        assert_eq!(in_flight.load(Ordering::SeqCst), 0);
        drop(disposables);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_raw_async_mixed_dispatch_error_order_and_inline_disposal() {
        let ctx = Context::new();
        ctx.events().register_codec::<WireNoteAsyncEvent>();

        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let victim_disposable: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

        // 1. Pre-async Raw listener (runs inline) disposes listener #4 and returns an error.
        let log1 = Arc::clone(&log);
        let victim_holder = Arc::clone(&victim_disposable);
        let _d1 = ctx
            .events()
            .on_raw(
                WireNoteAsyncEvent::NAME,
                move |_| {
                    lock(&log1).push("raw-before");
                    if let Some(d) = lock(&victim_holder).take() {
                        let _ = d.dispose_sync();
                    }
                    Err(CoreError::custom("err-1-raw-before"))
                },
                EventOptions::default(),
            )
            .unwrap();

        // 2. Pre-async Sync listener (runs inline) returns an error.
        let log2 = Arc::clone(&log);
        let _d2 = ctx
            .events()
            .on::<WireNoteAsyncEvent, _>(
                move |note| {
                    assert_eq!(note.code, 42);
                    lock(&log2).push("sync-before");
                    Err(CoreError::custom("err-2-sync-before"))
                },
                EventOptions::default(),
            )
            .unwrap();

        // 3. First Async listener yields before returning an error.
        let log3 = Arc::clone(&log);
        let _d3 = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |note| {
                    let log3 = Arc::clone(&log3);
                    Box::pin(async move {
                        assert_eq!(note.text, "mixed");
                        tokio::task::yield_now().await;
                        lock(&log3).push("async-1");
                        Err(CoreError::custom("err-3-async-1"))
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        // 4. Victim Async listener disposed by #1 before its slot is constructed.
        let log4 = Arc::clone(&log);
        let victim = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    let log4 = Arc::clone(&log4);
                    Box::pin(async move {
                        lock(&log4).push("victim-should-not-run");
                        Err(CoreError::custom("err-victim"))
                    })
                },
                EventOptions::default(),
            )
            .unwrap();
        *lock(&victim_disposable) = Some(victim);

        // 5. Post-async Raw listener (queued into `futs`) returns an error.
        let log5 = Arc::clone(&log);
        let _d5 = ctx
            .events()
            .on_raw(
                WireNoteAsyncEvent::NAME,
                move |_| {
                    lock(&log5).push("raw-after");
                    Err(CoreError::custom("err-4-raw-after"))
                },
                EventOptions::default(),
            )
            .unwrap();

        // 6. Post-async Sync listener (queued into `futs`) returns an error.
        let log6 = Arc::clone(&log);
        let _d6 = ctx
            .events()
            .on::<WireNoteAsyncEvent, _>(
                move |note| {
                    assert_eq!(note.code, 42);
                    lock(&log6).push("sync-after");
                    Err(CoreError::custom("err-5-sync-after"))
                },
                EventOptions::default(),
            )
            .unwrap();

        // 7. Second Async listener completes immediately with an error.
        let log7 = Arc::clone(&log);
        let _d7 = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    let log7 = Arc::clone(&log7);
                    Box::pin(async move {
                        lock(&log7).push("async-2");
                        Err(CoreError::custom("err-6-async-2"))
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        let note = WireNote {
            text: "mixed".to_owned(),
            code: 42,
        };
        let encoded: Arc<[u8]> = Arc::from(crate::codec::encode_postcard(&note).unwrap());
        let agg = ctx
            .events()
            .emit_raw_async(WireNoteAsyncEvent::NAME, encoded)
            .await
            .unwrap_err();

        let recorded = lock(&log).clone();
        assert!(!recorded.contains(&"victim-should-not-run"));
        assert_eq!(recorded.len(), 6);
        assert_eq!(recorded[0], "raw-before");
        assert_eq!(recorded[1], "sync-before");

        // Error order follows deterministic registration order regardless of async completion timing.
        assert_eq!(agg.event, WireNoteAsyncEvent::NAME);
        let expected_prefixes = [
            "err-1-raw-before",
            "err-2-sync-before",
            "err-3-async-1",
            "err-4-raw-after",
            "err-5-sync-after",
            "err-6-async-2",
        ];
        assert_eq!(agg.errors.len(), expected_prefixes.len());
        for (actual, prefix) in agg.errors.iter().zip(expected_prefixes) {
            assert!(
                actual.starts_with(prefix),
                "expected error starting with {prefix:?}, got {actual:?}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_raw_async_isolates_creation_and_poll_panics() {
        let ctx = Context::new();
        ctx.events().register_codec::<WireNoteAsyncEvent>();

        let survivor_ran = Arc::new(AtomicBool::new(false));

        // 1. Panics while constructing the future.
        let _d1 = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| -> BoxFuture<'static, Result<(), CoreError>> {
                    panic!("raw-async-create-panic");
                },
                EventOptions::default(),
            )
            .unwrap();

        // 2. Panics while polling the future after a yield.
        let _d2 = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    Box::pin(async move {
                        tokio::task::yield_now().await;
                        panic!("raw-async-poll-panic");
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        // 3. Sibling listener must still run to completion.
        let survivor = Arc::clone(&survivor_ran);
        let _d3 = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    let survivor = Arc::clone(&survivor);
                    Box::pin(async move {
                        tokio::task::yield_now().await;
                        survivor.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        let note = WireNote {
            text: "panic".to_owned(),
            code: 500,
        };
        let encoded: Arc<[u8]> = Arc::from(crate::codec::encode_postcard(&note).unwrap());
        let agg = ctx
            .events()
            .emit_raw_async(WireNoteAsyncEvent::NAME, encoded)
            .await
            .unwrap_err();

        assert!(survivor_ran.load(Ordering::SeqCst));
        assert_eq!(agg.errors.len(), 2);
        assert!(agg.errors[0].contains("raw-async-create-panic"));
        assert!(agg.errors[1].contains("raw-async-poll-panic"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn emit_raw_async_ignores_once_skip_errors() {
        let ctx = Context::new();
        ctx.events().register_codec::<WireNoteAsyncEvent>();

        let once_count = Arc::new(AtomicUsize::new(0));
        let once_count_clone = Arc::clone(&once_count);
        let _d_once = ctx
            .events()
            .once_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    let once_count_clone = Arc::clone(&once_count_clone);
                    Box::pin(async move {
                        once_count_clone.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                },
                EventOptions::default(),
            )
            .unwrap();

        // Explicit `__cordis_once_skip__` sentinel from both async and queued sync listeners
        // must be filtered out rather than aggregated as errors.
        let _d_skip_async = ctx
            .events()
            .on_async::<WireNoteAsyncEvent, _>(
                move |_| {
                    Box::pin(async { Err(CoreError::Custom("__cordis_once_skip__".to_owned())) })
                },
                EventOptions::default(),
            )
            .unwrap();
        let _d_skip_sync = ctx
            .events()
            .on::<WireNoteAsyncEvent, _>(
                move |_| Err(CoreError::Custom("__cordis_once_skip__".to_owned())),
                EventOptions::default(),
            )
            .unwrap();

        let note = WireNote {
            text: "once".to_owned(),
            code: 1,
        };
        let encoded: Arc<[u8]> = Arc::from(crate::codec::encode_postcard(&note).unwrap());
        let events = ctx.events();
        let (r1, r2) = tokio::join!(
            events.emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded)),
            events.emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded)),
        );
        r1.unwrap();
        r2.unwrap();
        assert_eq!(once_count.load(Ordering::SeqCst), 1);
    }
}
