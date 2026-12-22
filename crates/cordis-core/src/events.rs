//! Typed event emitter, dispatch modes, hook storage, and middleware pipelines.

use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{FastHashMap, lock, read, write};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, join_all};
#[cfg(feature = "raw-events")]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

#[inline]
fn invoke_catching<T, F>(kind: &str, event_name: &str, f: F) -> Result<T, CoreError>
where
    F: FnOnce() -> Result<T, CoreError>,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(panic_payload) => Err(CoreError::from_panic(
            panic_payload,
            &format!("{kind} event {event_name:?}"),
        )),
    }
}

#[inline]
async fn invoke_async_catching<T, F>(kind: &str, event_name: &str, f: F) -> Result<T, CoreError>
where
    F: FnOnce() -> BoxFuture<'static, Result<T, CoreError>>,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(res) => res,
            Err(panic_payload) => Err(CoreError::from_panic(
                panic_payload,
                &format!("{kind} event {event_name:?}"),
            )),
        },
        Err(panic_payload) => Err(CoreError::from_panic(
            panic_payload,
            &format!("{kind} event {event_name:?}"),
        )),
    }
}

#[inline]
fn poll_async_slot<O>(
    fut: &mut BoxFuture<'static, Result<O, CoreError>>,
    cx: &mut std::task::Context<'_>,
    event_name: &str,
) -> std::task::Poll<Result<(), CoreError>> {
    match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
        Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(res.map(|_| ())),
        Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
        Err(panic_payload) => std::task::Poll::Ready(Err(CoreError::from_panic(
            panic_payload,
            &format!("async listener for event {event_name:?}"),
        ))),
    }
}

#[inline]
fn poll_sync_slot<F, A, O>(
    cb: &mut Option<F>,
    arg: &mut Option<A>,
    kind: &str,
    event_name: &str,
    invoke: impl FnOnce(F, A) -> Result<O, CoreError>,
) -> std::task::Poll<Result<(), CoreError>> {
    let (Some(cb), Some(arg)) = (cb.take(), arg.take()) else {
        return std::task::Poll::Ready(Ok(()));
    };
    std::task::Poll::Ready(invoke_catching(kind, event_name, || invoke(cb, arg)).map(|_| ()))
}

#[inline]
fn record_listener_result<T>(errors: &mut Vec<String>, res: Result<T, CoreError>, skip_once: bool) {
    if let Err(err) = res
        && (!skip_once || !is_once_skip(&err))
    {
        errors.push(err.to_string());
    }
}

#[inline]
fn record_counted_listener_result<T>(
    matched: &mut usize,
    errors: &mut Vec<String>,
    res: Result<T, CoreError>,
) {
    match res {
        Ok(_) => {
            *matched += 1;
        }
        Err(err) => {
            if !is_once_skip(&err) {
                *matched += 1;
                errors.push(err.to_string());
            }
        }
    }
}

#[inline]
fn push_async_slot<O, S>(
    futs: &mut Vec<S>,
    errors: &mut Vec<String>,
    event_name: &str,
    build_fut: impl FnOnce() -> BoxFuture<'static, Result<O, CoreError>>,
    wrap: impl FnOnce(BoxFuture<'static, Result<O, CoreError>>) -> S,
) {
    match std::panic::catch_unwind(AssertUnwindSafe(build_fut)) {
        Ok(fut) => futs.push(wrap(fut)),
        Err(panic_payload) => {
            let err = CoreError::from_panic(
                panic_payload,
                &format!("async listener for event {event_name:?}"),
            );
            errors.push(err.to_string());
        }
    }
}

#[inline]
fn collect_join_errors(errors: &mut Vec<String>, results: Vec<Result<(), CoreError>>) {
    errors.extend(results.into_iter().filter_map(|r| match r {
        Err(err) if !is_once_skip(&err) => Some(err.to_string()),
        _ => None,
    }));
}

#[inline]
fn finish_aggregate(event_name: &str, errors: Vec<String>) -> Result<(), AggregateError> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AggregateError::new(event_name, errors))
    }
}

#[inline]
fn downcast_event_output<T: 'static>(
    boxed: Box<dyn Any + Send + Sync>,
    event_name: &'static str,
    label: &'static str,
) -> Result<T, CoreError> {
    boxed
        .downcast::<T>()
        .map(|b| *b)
        .map_err(|_| event_type_mismatch::<T>(event_name, label))
}

#[inline]
fn wrap_async_cascade_next<O: Send + Sync + 'static>(
    event_name: &'static str,
    next: AsyncCascadeNext,
) -> Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync> {
    Arc::new(move || {
        let fut = next();
        Box::pin(async move {
            let boxed = fut.await?;
            downcast_event_output::<O>(boxed, event_name, "cascade output")
        })
    })
}

#[inline]
fn claim_once_guard(called: &AtomicBool, holder: &Mutex<Option<Disposable>>) -> bool {
    if called.swap(true, Ordering::SeqCst) {
        return false;
    }
    if let Some(d) = lock(holder).take() {
        let _ = d.dispose_sync();
    }
    true
}

#[inline]
fn finalize_once_disposable(
    called: &AtomicBool,
    holder: &Mutex<Option<Disposable>>,
    dispose: Disposable,
) -> Disposable {
    if called.load(Ordering::SeqCst) {
        let _ = dispose.dispose_sync();
    } else {
        *lock(holder) = Some(dispose.clone());
    }
    dispose
}

#[inline]
fn matching_hooks<'a>(
    snap: &'a HookSnapshot,
    source: Option<&'a Context>,
    filter: Option<&'a dyn Fn(&Context) -> bool>,
) -> impl Iterator<Item = &'a Arc<HookEntry>> + 'a {
    let source_filter = source.and_then(|ctx| ctx.filter_predicate());
    snap.entries
        .iter()
        .filter(move |hook| hook_matches(hook, source_filter, filter))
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
            Self::Async { fut, event_name } => poll_async_slot(fut, cx, event_name),
            Self::Sync {
                cb,
                payload,
                event_name,
            } => poll_sync_slot(cb, payload, "sync listener for", event_name, |cb, p| {
                cb(&*p)
            }),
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
    #[cfg(feature = "raw-events")]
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
            Self::Async { fut, event_name } => poll_async_slot(fut, cx, event_name),
            Self::Sync {
                cb,
                payload,
                event_name,
            } => poll_sync_slot(cb, payload, "sync listener for", event_name, |cb, p| {
                cb(&*p)
            }),
            #[cfg(feature = "raw-events")]
            Self::Raw {
                cb,
                bytes,
                event_name,
            } => poll_sync_slot(cb, bytes, "raw listener for", event_name, |cb, b| cb(b)),
        }
    }
}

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

#[cfg(feature = "raw-events")]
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
    #[cfg(feature = "raw-events")]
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
            #[cfg(feature = "raw-events")]
            Self::Raw(_) => "raw",
        }
    }

    #[cfg(feature = "raw-events")]
    const fn is_raw(&self) -> bool {
        matches!(self, Self::Raw(_))
    }
}

#[cfg(feature = "raw-events")]
type EventEncodeFn = fn(&dyn Any) -> Result<Vec<u8>, CoreError>;
#[cfg(feature = "raw-events")]
type EventDecodeFn = fn(&[u8]) -> Result<Arc<dyn Any + Send + Sync>, CoreError>;

#[cfg(feature = "raw-events")]
#[derive(Clone, Copy)]
struct EventCodec {
    encode: EventEncodeFn,
    decode: EventDecodeFn,
}

#[cfg(feature = "raw-events")]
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

#[cfg(feature = "raw-events")]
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
    ctx: Context,
    options: EventOptions,
    removed: AtomicBool,
    callback: HookCallback,
}

#[derive(Clone)]
struct HookSnapshot {
    entries: Arc<[Arc<HookEntry>]>,
    #[cfg(feature = "raw-events")]
    raw_count: usize,
    #[cfg(feature = "raw-events")]
    typed_count: usize,
}

struct HookNode {
    generation: u64,
    entry: Option<Arc<HookEntry>>,
    prev: Option<usize>,
    next: Option<usize>,
}

struct HookBucket {
    name: String,
    bound_types: Vec<TypeId>,
    nodes: Vec<HookNode>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    next_generation: u64,
    #[cfg(feature = "raw-events")]
    raw_count: usize,
    #[cfg(feature = "raw-events")]
    typed_count: usize,
    snapshot: Option<HookSnapshot>,
    typed_sync_fast: Option<((TypeId, TypeId), Arc<dyn Any + Send + Sync>)>,
    typed_sync_snapshots: FastHashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
    typed_async_fast: Option<((TypeId, TypeId), Arc<dyn Any + Send + Sync>)>,
    typed_async_snapshots: FastHashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
}

struct HookBucketIter<'a> {
    nodes: &'a [HookNode],
    cursor: Option<usize>,
}

impl<'a> Iterator for HookBucketIter<'a> {
    type Item = &'a Arc<HookEntry>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(idx) = self.cursor {
            let node = &self.nodes[idx];
            self.cursor = node.next;
            if let Some(entry) = node.entry.as_ref() {
                return Some(entry);
            }
        }
        None
    }
}

impl HookBucket {
    fn new(name: String) -> Self {
        Self {
            name,
            bound_types: Vec::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            len: 0,
            next_generation: 1,
            #[cfg(feature = "raw-events")]
            raw_count: 0,
            #[cfg(feature = "raw-events")]
            typed_count: 0,
            snapshot: None,
            typed_sync_fast: None,
            typed_sync_snapshots: FastHashMap::default(),
            typed_async_fast: None,
            typed_async_snapshots: FastHashMap::default(),
        }
    }

    #[inline]
    fn bind_type(&mut self, type_id: TypeId) {
        if !self.bound_types.contains(&type_id) {
            self.bound_types.push(type_id);
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn iter(&self) -> HookBucketIter<'_> {
        HookBucketIter {
            nodes: &self.nodes,
            cursor: self.head,
        }
    }

    #[inline]
    fn invalidate_caches(&mut self) {
        self.snapshot = None;
        self.typed_sync_fast = None;
        self.typed_sync_snapshots.clear();
        self.typed_async_fast = None;
        self.typed_async_snapshots.clear();
    }

    fn insert(&mut self, entry: Arc<HookEntry>, prepend: bool) -> (usize, u64) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        #[cfg(feature = "raw-events")]
        if entry.callback.is_raw() {
            self.raw_count += 1;
        } else {
            self.typed_count += 1;
        }

        let (prev, next) = if prepend {
            (None, self.head)
        } else {
            (self.tail, None)
        };

        let idx = if let Some(slot) = self.free.pop() {
            let node = &mut self.nodes[slot];
            node.generation = generation;
            node.entry = Some(entry);
            node.prev = prev;
            node.next = next;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(HookNode {
                generation,
                entry: Some(entry),
                prev,
                next,
            });
            slot
        };

        if prepend {
            if let Some(old_head) = self.head {
                self.nodes[old_head].prev = Some(idx);
            } else {
                self.tail = Some(idx);
            }
            self.head = Some(idx);
        } else {
            if let Some(old_tail) = self.tail {
                self.nodes[old_tail].next = Some(idx);
            } else {
                self.head = Some(idx);
            }
            self.tail = Some(idx);
        }

        self.len += 1;
        self.invalidate_caches();
        (idx, generation)
    }

    fn remove(&mut self, idx: usize, generation: u64) -> bool {
        let Some(node) = self.nodes.get_mut(idx) else {
            return false;
        };
        if node.generation != generation {
            return false;
        }
        let Some(entry) = node.entry.take() else {
            return false;
        };
        let prev = node.prev.take();
        let next = node.next.take();

        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }

        self.len -= 1;
        self.free.push(idx);
        #[cfg(feature = "raw-events")]
        if entry.callback.is_raw() {
            self.raw_count = self.raw_count.saturating_sub(1);
        } else {
            self.typed_count = self.typed_count.saturating_sub(1);
        }
        #[cfg(not(feature = "raw-events"))]
        let _ = entry;
        self.invalidate_caches();
        true
    }

    fn get_or_build_snapshot(&mut self) -> HookSnapshot {
        if let Some(snap) = &self.snapshot {
            return snap.clone();
        }
        let mut items = Vec::with_capacity(self.len);
        for entry in self.iter() {
            items.push(Arc::clone(entry));
        }
        let entries: Arc<[Arc<HookEntry>]> = Arc::from(items);
        let snap = HookSnapshot {
            entries,
            #[cfg(feature = "raw-events")]
            raw_count: self.raw_count,
            #[cfg(feature = "raw-events")]
            typed_count: self.typed_count,
        };
        self.snapshot = Some(snap.clone());
        snap
    }

    fn try_get_or_build_typed_sync<P: 'static, O: 'static>(
        &mut self,
    ) -> Option<Arc<TypedSyncSnapshot<P, O>>> {
        #[cfg(feature = "raw-events")]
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
        let mut items = Vec::with_capacity(self.len);
        for entry in self.iter() {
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
        #[cfg(feature = "raw-events")]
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
        let mut items = Vec::with_capacity(self.len);
        let mut has_async = false;
        for entry in self.iter() {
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

struct BucketSlot {
    generation: u64,
    bucket: Option<HookBucket>,
}

struct EventHookTables {
    buckets: Vec<BucketSlot>,
    free_buckets: Vec<usize>,
    by_name: FastHashMap<String, usize>,
    by_type: FastHashMap<TypeId, usize>,
    next_bucket_generation: u64,
}

impl EventHookTables {
    fn new() -> Self {
        Self {
            buckets: Vec::new(),
            free_buckets: Vec::new(),
            by_name: FastHashMap::default(),
            by_type: FastHashMap::default(),
            next_bucket_generation: 1,
        }
    }

    #[inline]
    fn get_by_name(&self, name: &str) -> Option<&HookBucket> {
        let &idx = self.by_name.get(name)?;
        self.buckets[idx].bucket.as_ref()
    }

    #[cfg(feature = "raw-events")]
    #[inline]
    fn get_by_name_mut(&mut self, name: &str) -> Option<&mut HookBucket> {
        let &idx = self.by_name.get(name)?;
        self.buckets[idx].bucket.as_mut()
    }

    #[inline]
    fn get_by_type_or_name(&self, type_id: TypeId, name: &str) -> Option<&HookBucket> {
        if let Some(&idx) = self.by_type.get(&type_id) {
            return self.buckets[idx].bucket.as_ref();
        }
        let &idx = self.by_name.get(name)?;
        self.buckets[idx].bucket.as_ref()
    }

    #[inline]
    fn get_by_type_or_name_mut(&mut self, type_id: TypeId, name: &str) -> Option<&mut HookBucket> {
        if let Some(&idx) = self.by_type.get(&type_id) {
            return self.buckets[idx].bucket.as_mut();
        }
        let &idx = self.by_name.get(name)?;
        self.by_type.insert(type_id, idx);
        let bucket = self.buckets[idx].bucket.as_mut()?;
        bucket.bind_type(type_id);
        Some(bucket)
    }

    fn get_or_create_bucket(
        &mut self,
        name: String,
        event_type: Option<TypeId>,
    ) -> (usize, u64, &mut HookBucket) {
        if let Some(&idx) = self.by_name.get(&name) {
            let slot = &mut self.buckets[idx];
            let generation = slot.generation;
            let bucket = slot
                .bucket
                .as_mut()
                .expect("indexed bucket slot must be occupied");
            if let Some(tid) = event_type {
                self.by_type.insert(tid, idx);
                bucket.bind_type(tid);
            }
            return (idx, generation, bucket);
        }

        let generation = self.next_bucket_generation;
        self.next_bucket_generation = self.next_bucket_generation.wrapping_add(1).max(1);
        let mut new_bucket = HookBucket::new(name.clone());
        if let Some(tid) = event_type {
            new_bucket.bind_type(tid);
        }

        let idx = if let Some(slot_idx) = self.free_buckets.pop() {
            let slot = &mut self.buckets[slot_idx];
            slot.generation = generation;
            slot.bucket = Some(new_bucket);
            slot_idx
        } else {
            let slot_idx = self.buckets.len();
            self.buckets.push(BucketSlot {
                generation,
                bucket: Some(new_bucket),
            });
            slot_idx
        };

        self.by_name.insert(name, idx);
        if let Some(tid) = event_type {
            self.by_type.insert(tid, idx);
        }

        let bucket = self.buckets[idx]
            .bucket
            .as_mut()
            .expect("newly inserted bucket must exist");
        (idx, generation, bucket)
    }

    fn remove_entry(
        &mut self,
        bucket_idx: usize,
        bucket_gen: u64,
        slot_idx: usize,
        slot_gen: u64,
    ) -> bool {
        let Some(slot) = self.buckets.get_mut(bucket_idx) else {
            return false;
        };
        if slot.generation != bucket_gen {
            return false;
        }
        let Some(bucket) = slot.bucket.as_mut() else {
            return false;
        };
        let removed = bucket.remove(slot_idx, slot_gen);
        if removed && bucket.is_empty() {
            let empty_bucket = slot.bucket.take().expect("bucket checked above");
            self.by_name.remove(&empty_bucket.name);
            for tid in empty_bucket.bound_types {
                self.by_type.remove(&tid);
            }
            self.free_buckets.push(bucket_idx);
        }
        removed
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
    hooks: RwLock<EventHookTables>,
    #[cfg(feature = "raw-events")]
    codecs: RwLock<FastHashMap<String, EventCodec>>,
}

impl EventEmitterInner {
    pub(crate) fn new(label: impl Into<Cow<'static, str>>) -> Self {
        Self {
            label: label.into(),
            total_hooks: AtomicUsize::new(0),
            hooks: RwLock::new(EventHookTables::new()),
            #[cfg(feature = "raw-events")]
            codecs: RwLock::new(FastHashMap::default()),
        }
    }

    #[inline]
    pub(crate) fn has_any_hooks(&self) -> bool {
        self.total_hooks.load(Ordering::Acquire) > 0
    }

    #[cfg(feature = "raw-events")]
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

    #[cfg(feature = "raw-events")]
    fn has_codec(&self, name: &str) -> bool {
        read(&self.codecs).contains_key(name)
    }

    #[cfg(feature = "raw-events")]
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

    #[cfg(feature = "raw-events")]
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
        hooks
            .get_by_name(name)
            .is_some_and(|bucket| !bucket.is_empty())
    }

    pub(crate) fn bucket_count(&self, name: &str) -> usize {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let hooks = read(&self.hooks);
        hooks.get_by_name(name).map_or(0, HookBucket::len)
    }

    pub(crate) fn has_bucket(&self, name: &str) -> bool {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return false;
        }
        let hooks = read(&self.hooks);
        hooks.by_name.contains_key(name)
    }

    #[cfg(feature = "raw-events")]
    fn snapshot_hooks(&self, name: &str) -> Option<HookSnapshot> {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get_by_name(name)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(snap.clone());
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_by_name_mut(name)?;
        Some(bucket.get_or_build_snapshot())
    }

    fn snapshot_hooks_typed<E: EventKey>(&self) -> Option<HookSnapshot> {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        let event_type = TypeId::of::<E>();
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get_by_type_or_name(event_type, E::NAME)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(snap.clone());
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_by_type_or_name_mut(event_type, E::NAME)?;
        Some(bucket.get_or_build_snapshot())
    }

    #[inline]
    fn snapshot_typed_cached<T, FRead, FBuild>(
        &self,
        event_type: TypeId,
        event_name: &'static str,
        key: (TypeId, TypeId),
        read_cache: FRead,
        build_cache: FBuild,
    ) -> Option<Result<Arc<T>, HookSnapshot>>
    where
        T: Any + Send + Sync + 'static,
        FRead: FnOnce(
            &HookBucket,
        ) -> (
            &Option<((TypeId, TypeId), Arc<dyn Any + Send + Sync>)>,
            &FastHashMap<(TypeId, TypeId), Arc<dyn Any + Send + Sync>>,
        ),
        FBuild: FnOnce(&mut HookBucket) -> Option<Arc<T>>,
    {
        if self.total_hooks.load(Ordering::Acquire) == 0 {
            return None;
        }
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get_by_type_or_name(event_type, event_name)?;
            let (fast, map) = read_cache(bucket);
            if let Some((cached_key, cached)) = fast
                && *cached_key == key
                && let Ok(typed) = Arc::clone(cached).downcast::<T>()
            {
                return Some(Ok(typed));
            }
            if !map.is_empty()
                && let Some(cached) = map.get(&key)
                && let Ok(typed) = Arc::clone(cached).downcast::<T>()
            {
                return Some(Ok(typed));
            }
            #[cfg(feature = "raw-events")]
            if bucket.raw_count > 0
                && let Some(snap) = &bucket.snapshot
            {
                return Some(Err(snap.clone()));
            }
        }
        let mut hooks = write(&self.hooks);
        let bucket = hooks.get_by_type_or_name_mut(event_type, event_name)?;
        if let Some(typed) = build_cache(bucket) {
            return Some(Ok(typed));
        }
        Some(Err(bucket.get_or_build_snapshot()))
    }

    #[inline]
    fn snapshot_typed_sync<E: EventKey>(&self) -> Option<TypedSyncSnapshotLookup<E>> {
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        self.snapshot_typed_cached(
            TypeId::of::<E>(),
            E::NAME,
            key,
            |b| (&b.typed_sync_fast, &b.typed_sync_snapshots),
            |b| b.try_get_or_build_typed_sync::<E::Payload, E::Output>(),
        )
    }

    #[inline]
    fn snapshot_typed_async<E: EventKey>(&self) -> Option<TypedAsyncSnapshotLookup<E>> {
        let key = (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>());
        self.snapshot_typed_cached(
            TypeId::of::<E>(),
            E::NAME,
            key,
            |b| (&b.typed_async_fast, &b.typed_async_snapshots),
            |b| b.try_get_or_build_typed_async::<E::Payload, E::Output>(),
        )
    }

    fn unregister(
        &self,
        bucket_idx: usize,
        bucket_gen: u64,
        slot_idx: usize,
        slot_gen: u64,
        hook: &Arc<HookEntry>,
    ) {
        if hook.removed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut hooks = write(&self.hooks);
        if hooks.remove_entry(bucket_idx, bucket_gen, slot_idx, slot_gen) {
            self.total_hooks.fetch_sub(1, Ordering::Release);
        }
    }

    fn register_entry(
        self: &Arc<Self>,
        ctx: &Context,
        name: &str,
        event_type: Option<TypeId>,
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
                    ctx: owner.clone(),
                    options,
                    removed: AtomicBool::new(false),
                    callback,
                });
                let (bucket_idx, bucket_gen, slot_idx, slot_gen) = {
                    let mut hooks = write(&inner.hooks);
                    let (bucket_idx, bucket_gen, bucket) =
                        hooks.get_or_create_bucket(name_owned, event_type);
                    let (slot_idx, slot_gen) = bucket.insert(Arc::clone(&entry), options.prepend);
                    inner.total_hooks.fetch_add(1, Ordering::Release);
                    (bucket_idx, bucket_gen, slot_idx, slot_gen)
                };
                let inner_dispose = Arc::clone(&inner);
                Ok(EffectOutput::sync(move || {
                    inner_dispose.unregister(bucket_idx, bucket_gen, slot_idx, slot_gen, &entry);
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

    #[cfg(feature = "raw-events")]
    #[inline]
    fn encode_raw_or_record<P: Any>(
        &self,
        event_name: &str,
        snap: &HookSnapshot,
        payload: &P,
        errors: &mut Vec<String>,
    ) -> Option<Arc<[u8]>> {
        match self.encode_for_raw(event_name, snap, payload) {
            Ok(bytes) => bytes,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        }
    }

    #[cfg(feature = "raw-events")]
    #[inline]
    fn decode_typed_or_record(
        &self,
        event_name: &str,
        snap: &HookSnapshot,
        payload: &[u8],
        errors: &mut Vec<String>,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        match self.decode_for_typed(event_name, snap, payload) {
            Ok(val) => val,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        }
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
                    let res =
                        invoke_catching("sync listener for", E::NAME, || (entry.callback)(payload));
                    record_counted_listener_result(&mut matched, &mut errors, res);
                }
            }
            Err(snap) => {
                #[cfg(feature = "raw-events")]
                let raw_bytes = self.encode_raw_or_record(E::NAME, &snap, payload, &mut errors);
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            let res = invoke_catching("sync listener for", E::NAME, || {
                                (cb.erased)(payload)
                            });
                            record_counted_listener_result(&mut matched, &mut errors, res);
                        }
                        #[cfg(feature = "raw-events")]
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref() else {
                                continue;
                            };
                            let res = invoke_catching("raw listener for", E::NAME, || {
                                cb(Arc::clone(bytes))
                            });
                            matched += 1;
                            record_listener_result(&mut errors, res, false);
                        }
                        other => {
                            errors.push(incompatible_listener_message(E::NAME, "sync", other));
                        }
                    }
                }
            }
        }
        (matched, finish_aggregate(E::NAME, errors))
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
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::Sync(hook),
        )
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
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::Async(hook),
        )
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
                if !claim_once_guard(&called_clone, &holder_clone) {
                    return Err(CoreError::custom("__cordis_once_skip__"));
                }
                listener(payload)
            },
            options,
        )?;

        Ok(finalize_once_disposable(&called, &holder, dispose))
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
                if !claim_once_guard(&called_clone, &holder_clone) {
                    return Box::pin(async { Err(CoreError::custom("__cordis_once_skip__")) });
                }
                listener(payload)
            },
            options,
        )?;

        Ok(finalize_once_disposable(&called, &holder, dispose))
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
                downcast_event_output::<E::Output>(next()?, E::NAME, "cascade output")
            };
            let out = listener(typed, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::Cascade(cb),
        )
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
                downcast_event_output::<E::Output>(next()?, E::NAME, "cascade output")
            };
            let out = listener(typed, signal, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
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
            let Ok(typed) = payload.downcast::<E::Payload>() else {
                return Box::pin(async {
                    Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                });
            };
            let fut = listener(typed, wrap_async_cascade_next::<E::Output>(E::NAME, next));
            Box::pin(async move { Ok(Box::new(fut.await?) as Box<dyn Any + Send + Sync>) })
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::CascadeAsync(cb),
        )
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
            let Ok(typed) = payload.downcast::<E::Payload>() else {
                return Box::pin(async {
                    Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                });
            };
            let fut = listener(
                typed,
                signal,
                wrap_async_cascade_next::<E::Output>(E::NAME, next),
            );
            Box::pin(async move { Ok(Box::new(fut.await?) as Box<dyn Any + Send + Sync>) })
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::CascadeAsyncWithSignal(cb),
        )
    }

    /// Registers a `postcard` binary codec for `E` so typed emits lazily bridge to
    /// [`EventEmitter::on_raw`] subscribers and [`EventEmitter::emit_raw`] /
    /// [`EventEmitter::emit_raw_async`] decode once for typed listeners.
    #[cfg(feature = "raw-events")]
    pub fn register_codec<E>(&self)
    where
        E: EventKey,
        E::Payload: Serialize + DeserializeOwned,
    {
        self.inner.register_codec::<E>();
    }

    /// Returns whether a binary `postcard` codec has been registered for `name`.
    #[cfg(feature = "raw-events")]
    pub fn has_codec(&self, name: &str) -> bool {
        self.inner.has_codec(name)
    }

    /// Registers a raw `postcard` byte listener for topic `name`, removed automatically
    /// when the owner context's fiber unloads.
    #[cfg(feature = "raw-events")]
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
            .register_entry(&self.ctx, name, None, options, HookCallback::Raw(cb))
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
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::Map(cb),
        )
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
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            Some(TypeId::of::<E>()),
            options,
            HookCallback::MapAsync(cb),
        )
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
                                let res =
                                    invoke_catching("sync listener for", E::NAME, || cb(&*payload));
                                record_listener_result(&mut errors, res, true);
                            } else {
                                futs.push(AsyncDispatchSlot::Sync {
                                    cb: Some(Arc::clone(cb)),
                                    payload: Some(Arc::clone(&payload)),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        TypedAsyncItem::Async(cb) => {
                            push_async_slot(
                                &mut futs,
                                &mut errors,
                                E::NAME,
                                || cb(Arc::clone(&payload)),
                                |fut| AsyncDispatchSlot::Async {
                                    fut,
                                    event_name: E::NAME,
                                },
                            );
                        }
                    }
                }
                if !futs.is_empty() {
                    collect_join_errors(&mut errors, join_all(futs).await);
                }
            }
            Err(snap) => {
                let mut futs: Vec<ErasedAsyncDispatchSlot<'_>> = Vec::new();
                #[cfg(feature = "raw-events")]
                let raw_bytes =
                    self.inner
                        .encode_raw_or_record(E::NAME, &snap, &*payload, &mut errors);
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            if futs.is_empty() {
                                let res = invoke_catching("sync listener for", E::NAME, || {
                                    (cb.erased)(&*payload)
                                });
                                record_listener_result(&mut errors, res, true);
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
                            push_async_slot(
                                &mut futs,
                                &mut errors,
                                E::NAME,
                                || (cb.erased)(any_payload),
                                |fut| ErasedAsyncDispatchSlot::Async {
                                    fut,
                                    event_name: E::NAME,
                                },
                            );
                        }
                        #[cfg(feature = "raw-events")]
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref().map(Arc::clone) else {
                                continue;
                            };
                            if futs.is_empty() {
                                let res =
                                    invoke_catching("raw listener for", E::NAME, || cb(bytes));
                                record_listener_result(&mut errors, res, false);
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
                    collect_join_errors(&mut errors, join_all(futs).await);
                }
            }
        }
        finish_aggregate(E::NAME, errors)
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(());
        };
        let mut errors: Vec<String> = Vec::new();
        #[cfg(feature = "raw-events")]
        let raw_bytes = self
            .inner
            .encode_raw_or_record(E::NAME, &snap, &*payload, &mut errors);
        let filter_ref = filter.map(|f| f as &dyn Fn(&Context) -> bool);
        for hook in matching_hooks(&snap, source, filter_ref) {
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Sync(cb) => {
                    invoke_catching("sync listener for", E::NAME, || (cb.erased)(&*payload))
                        .map(|_| ())
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    invoke_async_catching("async listener for", E::NAME, || {
                        (cb.erased)(any_payload)
                    })
                    .await
                    .map(|_| ())
                }
                #[cfg(feature = "raw-events")]
                HookCallback::Raw(cb) => {
                    let Some(bytes) = raw_bytes.as_ref() else {
                        continue;
                    };
                    invoke_catching("raw listener for", E::NAME, || cb(Arc::clone(bytes)))
                }
                other => {
                    errors.push(incompatible_listener_message(E::NAME, "serial", other));
                    continue;
                }
            };
            record_listener_result(&mut errors, res, true);
        }
        finish_aggregate(E::NAME, errors)
    }

    /// Dispatches a raw `postcard` payload synchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to
    /// matching synchronous typed listeners.
    #[cfg(feature = "raw-events")]
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        self.emit_raw_filtered(name, None, None, payload)
    }

    /// Dispatches a raw `postcard` payload synchronously with optional source and custom filters.
    #[cfg(feature = "raw-events")]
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
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = self
            .inner
            .decode_typed_or_record(name, &snap, &payload, &mut errors);
        for hook in matching_hooks(&snap, source, filter) {
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Raw(cb) => {
                    invoke_catching("raw listener for", name, || cb(Arc::clone(&payload)))
                }
                HookCallback::Sync(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    invoke_catching("sync listener for raw", name, || (cb.erased)(&**typed))
                        .map(|_| ())
                }
                _ => continue,
            };
            record_listener_result(&mut errors, res, true);
        }
        finish_aggregate(name, errors)
    }

    /// Dispatches a raw `postcard` payload asynchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to both
    /// synchronous and asynchronous typed listeners.
    #[cfg(feature = "raw-events")]
    pub async fn emit_raw_async(
        &self,
        name: &str,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        self.emit_raw_async_filtered(name, None, None, payload)
            .await
    }

    /// Dispatches a raw `postcard` payload asynchronously with optional source and custom filters.
    #[cfg(feature = "raw-events")]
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
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = self
            .inner
            .decode_typed_or_record(name, &snap, &payload, &mut errors);
        let mut futs: Vec<ErasedAsyncDispatchSlot<'_>> = Vec::new();
        let filter_ref = filter.map(|f| f as &dyn Fn(&Context) -> bool);
        for hook in matching_hooks(&snap, source, filter_ref) {
            match &hook.callback {
                HookCallback::Raw(cb) => {
                    if futs.is_empty() {
                        let res =
                            invoke_catching("raw listener for", name, || cb(Arc::clone(&payload)));
                        record_listener_result(&mut errors, res, true);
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
                        let res =
                            invoke_catching("sync listener for", name, || (cb.erased)(&**typed));
                        record_listener_result(&mut errors, res, true);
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
                    push_async_slot(
                        &mut futs,
                        &mut errors,
                        name,
                        || (cb.erased)(Arc::clone(typed)),
                        |fut| ErasedAsyncDispatchSlot::Async {
                            fut,
                            event_name: name,
                        },
                    );
                }
                _ => {}
            }
        }
        if !futs.is_empty() {
            collect_join_errors(&mut errors, join_all(futs).await);
        }
        finish_aggregate(name, errors)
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
                    let res = invoke_catching("sync bail listener for", E::NAME, || {
                        (entry.callback)(payload)
                    });
                    match res {
                        Ok(Some(val)) => return Ok(Some(val)),
                        Ok(None) => {}
                        Err(err) if is_once_skip(&err) => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            Err(snap) => {
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            let res = invoke_catching("sync bail listener for", E::NAME, || {
                                (cb.erased)(payload)
                            });
                            match res {
                                Ok(boxed) => {
                                    let out = downcast_event_output::<Option<R>>(
                                        boxed,
                                        E::NAME,
                                        "bail output",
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(None);
        };
        let filter_ref = filter.map(|f| f as &dyn Fn(&Context) -> bool);
        for hook in matching_hooks(&snap, source, filter_ref) {
            let res = match &hook.callback {
                HookCallback::Sync(cb) => {
                    invoke_catching("sync bail listener for", E::NAME, || (cb.erased)(&*payload))
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    invoke_async_catching("async bail listener for", E::NAME, || {
                        (cb.erased)(any_payload)
                    })
                    .await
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
                    let out = downcast_event_output::<Option<R>>(boxed, E::NAME, "bail output")?;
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(initial);
        };
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        for hook in matching_hooks(&snap, source, filter) {
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = invoke_catching("waterfall mapper for", E::NAME, || cb(current))?;
                }
                #[cfg(feature = "raw-events")]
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
        downcast_event_output::<E::Payload>(current, E::NAME, "waterfall output")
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(initial);
        };
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        let filter_ref = filter.map(|f| f as &dyn Fn(&Context) -> bool);
        for hook in matching_hooks(&snap, source, filter_ref) {
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = invoke_catching("waterfall mapper for", E::NAME, || cb(current))?;
                }
                HookCallback::MapAsync(cb) => {
                    current = invoke_async_catching("async waterfall mapper for", E::NAME, || {
                        cb(current)
                    })
                    .await?;
                }
                #[cfg(feature = "raw-events")]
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
        downcast_event_output::<E::Payload>(current, E::NAME, "waterfall output")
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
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
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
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
        return invoke_catching("cascade inner handler for", event_name, inner);
    }
    let hook = &hooks[index];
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
    match &hook.callback {
        HookCallback::Cascade(cb) => {
            invoke_catching("sync cascade listener for", event_name, || {
                cb(payload, &mut next)
            })
        }
        HookCallback::CascadeWithSignal(cb) => {
            invoke_catching("sync cascade listener for", event_name, || {
                cb(payload, signal, &mut next)
            })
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
            return invoke_async_catching("async cascade inner handler for", event_name, f).await;
        }
        let hook = Arc::clone(&hooks[index]);
        let make_next = || -> AsyncCascadeNext {
            let called = Arc::new(AtomicBool::new(false));
            let hooks_next = Arc::clone(&hooks);
            let source_filter_next = source_filter.clone();
            let payload_next = Arc::clone(&payload);
            let signal_next = signal.clone();
            let inner_next = Arc::clone(&inner);
            Arc::new(move || {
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
            })
        };
        match &hook.callback {
            HookCallback::CascadeAsync(cb) => {
                let next = make_next();
                invoke_async_catching("async cascade listener for", event_name, || {
                    cb(payload, next)
                })
                .await
            }
            HookCallback::CascadeAsyncWithSignal(cb) => {
                let next = make_next();
                invoke_async_catching("async cascade listener for", event_name, || {
                    cb(payload, signal, next)
                })
                .await
            }
            other => Err(CoreError::custom(incompatible_listener_message(
                event_name,
                "cascade_async",
                other,
            ))),
        }
    })
}
