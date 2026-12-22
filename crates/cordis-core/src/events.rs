//! Typed event emitter, dispatch modes, hook storage, and middleware pipelines.

use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{FastHashMap, IntrusiveList, lock, read, write};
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

/// Sealed trait implemented by the five event dispatch mode markers.
pub trait EventMode: sealed::Sealed + 'static {}

/// Sealed trait for modes accepting synchronous listeners (`SyncMode`, `AsyncMode`).
pub trait SupportsSyncListener: EventMode {}

macro_rules! impl_event_modes {
    ($($ty:ident),+ $(,)?) => {
        $(
            impl sealed::Sealed for $ty {}
            impl EventMode for $ty {}
        )+
    };
}

/// Dispatch mode marker for synchronous events.
///
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = SyncMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().on_async::<E, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = SyncMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().on_cascade::<E, _>(|_, next| next(), EventOptions::default());
/// ```
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{Context, EventKey, SyncMode};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = SyncMode; type Payload = (); type Output = (); }
/// async fn bad() { let _ = Context::new().events().emit_async::<E>(Arc::new(())).await; }
/// ```
pub struct SyncMode;

/// Dispatch mode marker for asynchronous events.
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncMode; type Payload = (); type Output = (); }
/// let _ = Context::new().emit::<E>(&());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncMode; type Payload = (); type Output = Option<i32>; }
/// let _ = Context::new().events().bail::<E, _>(&());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey, EventOptions};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().on_cascade_async::<E, _>(|_, next| next(), EventOptions::default());
/// ```
pub struct AsyncMode;

/// Dispatch mode marker for synchronous cascade middleware events.
///
/// ```compile_fail,E0277
/// use cordis_core::{CascadeMode, Context, EventKey, EventOptions};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = CascadeMode; type Payload = (); type Output = (); }
/// let _ = Context::new().on::<E, _>(|_| Ok(()), EventOptions::default());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{CascadeMode, Context, EventKey};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = CascadeMode; type Payload = (); type Output = (); }
/// let _ = Context::new().emit::<E>(&());
/// ```
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{CascadeMode, Context, EventKey};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = CascadeMode; type Payload = (); type Output = (); }
/// async fn bad() { let _ = Context::new().events().cascade_async::<E, _>(Arc::new(()), || Box::pin(async { Ok(()) })).await; }
/// ```
pub struct CascadeMode;

/// Dispatch mode marker for asynchronous cascade middleware events.
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncCascadeMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().on_cascade::<E, _>(|_, next| next(), EventOptions::default());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncCascadeMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().on_async::<E, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey};
/// struct E;
/// impl EventKey for E { const NAME: &'static str = "e"; type Mode = AsyncCascadeMode; type Payload = (); type Output = (); }
/// let _ = Context::new().events().cascade::<E, _>(&(), || Ok(()));
/// ```
pub struct AsyncCascadeMode;

/// Dispatch mode marker for owned-value waterfall transform pipelines.
pub struct WaterfallMode;

impl_event_modes!(
    SyncMode,
    AsyncMode,
    CascadeMode,
    AsyncCascadeMode,
    WaterfallMode
);
impl SupportsSyncListener for SyncMode {}
impl SupportsSyncListener for AsyncMode {}

/// Strongly-typed event key for [`EventEmitter`].
///
/// ```
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
/// struct Ping;
/// impl EventKey for Ping { const NAME: &'static str = "example/ping"; type Mode = SyncMode; type Payload = u32; type Output = (); }
/// let ctx = Context::new();
/// let _d = ctx.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
/// ctx.emit::<Ping>(&42).unwrap();
/// ```
pub trait EventKey: 'static {
    const NAME: &'static str;
    type Mode: EventMode;
    type Payload: Send + Sync + 'static;
    type Output: Send + Sync + 'static;
}

/// Options controlling listener registration order and filter behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOptions {
    pub prepend: bool,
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
    pub signal: Option<AbortSignal>,
}

impl CascadeOptions {
    pub fn with_signal(signal: AbortSignal) -> Self {
        Self {
            signal: Some(signal),
        }
    }
}

type AnyBox = Box<dyn Any + Send + Sync>;
type AnyArc = Arc<dyn Any + Send + Sync>;
type SyncCallback = Arc<dyn Fn(&dyn Any) -> Result<AnyBox, CoreError> + Send + Sync>;
type AsyncCallback =
    Arc<dyn Fn(AnyArc) -> BoxFuture<'static, Result<AnyBox, CoreError>> + Send + Sync>;
type CascadeNextFn<'a> = &'a mut dyn FnMut() -> Result<AnyBox, CoreError>;
type CascadeCallback =
    Arc<dyn Fn(&dyn Any, CascadeNextFn<'_>) -> Result<AnyBox, CoreError> + Send + Sync>;
type CascadeSignalCallback = Arc<
    dyn Fn(&dyn Any, Option<&AbortSignal>, CascadeNextFn<'_>) -> Result<AnyBox, CoreError>
        + Send
        + Sync,
>;
type AsyncCascadeNext =
    Arc<dyn Fn() -> BoxFuture<'static, Result<AnyBox, CoreError>> + Send + Sync>;
type AsyncCascadeCallback = Arc<
    dyn Fn(AnyArc, AsyncCascadeNext) -> BoxFuture<'static, Result<AnyBox, CoreError>> + Send + Sync,
>;
type AsyncCascadeSignalCallback = Arc<
    dyn Fn(
            AnyArc,
            Option<AbortSignal>,
            AsyncCascadeNext,
        ) -> BoxFuture<'static, Result<AnyBox, CoreError>>
        + Send
        + Sync,
>;
type MapCallback = Arc<dyn Fn(AnyBox) -> Result<AnyBox, CoreError> + Send + Sync>;
type MapAsyncCallback =
    Arc<dyn Fn(AnyBox) -> BoxFuture<'static, Result<AnyBox, CoreError>> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawCallback = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;
type TypedSyncFn<P, O> = Arc<dyn Fn(&P) -> Result<O, CoreError> + Send + Sync>;
type TypedAsyncFn<P, O> =
    Arc<dyn Fn(Arc<P>) -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type AsyncInnerCell =
    Arc<Mutex<Option<Box<dyn FnOnce() -> BoxFuture<'static, Result<AnyBox, CoreError>> + Send>>>>;

#[inline]
fn invoke_catching<T, F: FnOnce() -> Result<T, CoreError>>(
    kind: &str,
    event_name: &str,
    f: F,
) -> Result<T, CoreError> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(p) => Err(CoreError::from_panic(
            p,
            &format!("{kind} event {event_name:?}"),
        )),
    }
}

#[inline]
async fn invoke_async_catching<T, F: FnOnce() -> BoxFuture<'static, Result<T, CoreError>>>(
    kind: &str,
    event_name: &str,
    f: F,
) -> Result<T, CoreError> {
    let ctx = || format!("{kind} event {event_name:?}");
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(fut) => AssertUnwindSafe(fut)
            .catch_unwind()
            .await
            .unwrap_or_else(|p| Err(CoreError::from_panic(p, &ctx()))),
        Err(p) => Err(CoreError::from_panic(p, &ctx())),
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
        Err(p) => std::task::Poll::Ready(Err(CoreError::from_panic(
            p,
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
        Ok(_) => *matched += 1,
        Err(err) if !is_once_skip(&err) => {
            *matched += 1;
            errors.push(err.to_string());
        }
        Err(_) => {}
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
        Err(p) => errors.push(
            CoreError::from_panic(p, &format!("async listener for event {event_name:?}"))
                .to_string(),
        ),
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

#[cold]
#[inline(never)]
fn event_type_mismatch<T>(event_name: &'static str, role: &'static str) -> CoreError {
    CoreError::custom(format!(
        "event \"{event_name}\" {role} does not match expected type `{}`",
        std::any::type_name::<T>()
    ))
}

#[inline]
fn downcast_event_output<T: 'static>(
    boxed: AnyBox,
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
        Box::pin(
            async move { downcast_event_output::<O>(fut.await?, event_name, "cascade output") },
        )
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

fn is_once_skip(err: &CoreError) -> bool {
    matches!(err, CoreError::Custom(msg) if msg == "__cordis_once_skip__")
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

#[inline]
fn handle_bail_erased<R: 'static>(
    res: Result<AnyBox, CoreError>,
    event_name: &'static str,
) -> Result<Option<R>, CoreError> {
    match res {
        Ok(boxed) => downcast_event_output::<Option<R>>(boxed, event_name, "bail output"),
        Err(err) if is_once_skip(&err) => Ok(None),
        Err(err) => Err(err),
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
        fut: BoxFuture<'static, Result<AnyBox, CoreError>>,
        event_name: &'a str,
    },
    Sync {
        cb: Option<SyncCallback>,
        payload: Option<AnyArc>,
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

struct TypedHook<C> {
    erased: C,
    typed: AnyArc,
    payload_type: TypeId,
    output_type: TypeId,
}

impl<C> TypedHook<C> {
    fn new<E: EventKey, F: Send + Sync + 'static>(erased: C, typed: F) -> Self {
        Self {
            erased,
            typed: Arc::new(typed),
            payload_type: TypeId::of::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
        }
    }

    fn downcast_typed<T: 'static>(&self, key: (TypeId, TypeId)) -> Option<&T> {
        (self.payload_type == key.0 && self.output_type == key.1)
            .then(|| self.typed.downcast_ref::<T>())?
    }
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
    Sync(TypedHook<SyncCallback>),
    Async(TypedHook<AsyncCallback>),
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
#[derive(Clone, Copy)]
struct EventCodec {
    encode: fn(&dyn Any) -> Result<Vec<u8>, CoreError>,
    decode: fn(&[u8]) -> Result<AnyArc, CoreError>,
}

#[cfg(feature = "raw-events")]
fn encode_any_postcard<E: EventKey>(payload: &dyn Any) -> Result<Vec<u8>, CoreError>
where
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
fn decode_any_postcard<E: EventKey>(bytes: &[u8]) -> Result<AnyArc, CoreError>
where
    E::Payload: DeserializeOwned,
{
    let typed: E::Payload = crate::codec::decode_postcard(bytes).map_err(|err| {
        CoreError::custom(format!("event {:?} postcard decode error: {err}", E::NAME))
    })?;
    Ok(Arc::new(typed))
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

#[derive(Default)]
struct TypedSnapCache {
    fast: Option<((TypeId, TypeId), AnyArc)>,
    map: FastHashMap<(TypeId, TypeId), AnyArc>,
}

impl TypedSnapCache {
    #[inline]
    fn get<T: Any + Send + Sync + 'static>(&self, key: (TypeId, TypeId)) -> Option<Arc<T>> {
        if let Some((k, v)) = &self.fast
            && *k == key
        {
            return Arc::clone(v).downcast::<T>().ok();
        }
        if !self.map.is_empty()
            && let Some(v) = self.map.get(&key)
        {
            return Arc::clone(v).downcast::<T>().ok();
        }
        None
    }

    #[inline]
    fn insert(&mut self, key: (TypeId, TypeId), val: AnyArc) {
        if self.fast.is_none() {
            self.fast = Some((key, val));
        } else {
            self.map.insert(key, val);
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.fast = None;
        self.map.clear();
    }
}

struct HookBucket {
    name: String,
    bound_types: Vec<TypeId>,
    list: IntrusiveList<Arc<HookEntry>>,
    #[cfg(feature = "raw-events")]
    raw_count: usize,
    #[cfg(feature = "raw-events")]
    typed_count: usize,
    snapshot: Option<HookSnapshot>,
    typed_sync: TypedSnapCache,
    typed_async: TypedSnapCache,
}

impl HookBucket {
    fn new(name: String) -> Self {
        Self {
            name,
            bound_types: Vec::new(),
            list: IntrusiveList::new(),
            #[cfg(feature = "raw-events")]
            raw_count: 0,
            #[cfg(feature = "raw-events")]
            typed_count: 0,
            snapshot: None,
            typed_sync: TypedSnapCache::default(),
            typed_async: TypedSnapCache::default(),
        }
    }

    #[inline]
    fn bind_type(&mut self, type_id: TypeId) {
        if !self.bound_types.contains(&type_id) {
            self.bound_types.push(type_id);
        }
    }

    #[inline]
    fn invalidate_caches(&mut self) {
        self.snapshot = None;
        self.typed_sync.clear();
        self.typed_async.clear();
    }

    fn insert(&mut self, entry: Arc<HookEntry>, prepend: bool) -> (usize, u64) {
        #[cfg(feature = "raw-events")]
        if entry.callback.is_raw() {
            self.raw_count += 1;
        } else {
            self.typed_count += 1;
        }
        let handle = self.list.insert(entry, prepend);
        self.invalidate_caches();
        handle
    }

    fn remove(&mut self, idx: usize, generation: u64) -> bool {
        let Some(entry) = self.list.remove(idx, generation) else {
            return false;
        };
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
        let entries: Arc<[Arc<HookEntry>]> = self.list.iter().cloned().collect();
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
        if let Some(hit) = self.typed_sync.get::<TypedSyncSnapshot<P, O>>(key) {
            return Some(hit);
        }
        let mut items = Vec::with_capacity(self.list.len());
        for entry in self.list.iter() {
            let HookCallback::Sync(h) = &entry.callback else {
                return None;
            };
            let cb = h.downcast_typed::<TypedSyncFn<P, O>>(key)?;
            items.push(TypedSyncEntry {
                hook: Arc::clone(entry),
                callback: Arc::clone(cb),
            });
        }
        let snap = Arc::new(TypedSyncSnapshot {
            entries: Arc::from(items),
        });
        self.typed_sync.insert(key, Arc::clone(&snap) as AnyArc);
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
        if let Some(hit) = self.typed_async.get::<TypedAsyncSnapshot<P, O>>(key) {
            return Some(hit);
        }
        let mut items = Vec::with_capacity(self.list.len());
        let mut has_async = false;
        for entry in self.list.iter() {
            let callback = match &entry.callback {
                HookCallback::Sync(h) => {
                    TypedAsyncItem::Sync(Arc::clone(h.downcast_typed::<TypedSyncFn<P, O>>(key)?))
                }
                HookCallback::Async(h) => {
                    has_async = true;
                    TypedAsyncItem::Async(Arc::clone(h.downcast_typed::<TypedAsyncFn<P, O>>(key)?))
                }
                _ => return None,
            };
            items.push(TypedAsyncEntry {
                hook: Arc::clone(entry),
                callback,
            });
        }
        let snap = Arc::new(TypedAsyncSnapshot {
            entries: Arc::from(items),
            has_async,
        });
        self.typed_async.insert(key, Arc::clone(&snap) as AnyArc);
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
        self.buckets[*self.by_name.get(name)?].bucket.as_ref()
    }

    #[cfg(feature = "raw-events")]
    #[inline]
    fn get_by_name_mut(&mut self, name: &str) -> Option<&mut HookBucket> {
        self.buckets[*self.by_name.get(name)?].bucket.as_mut()
    }

    #[inline]
    fn get_by_type_or_name(&self, type_id: TypeId, name: &str) -> Option<&HookBucket> {
        let idx = self
            .by_type
            .get(&type_id)
            .or_else(|| self.by_name.get(name))?;
        self.buckets[*idx].bucket.as_ref()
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
            let bucket = slot
                .bucket
                .as_mut()
                .expect("indexed bucket slot must be occupied");
            if let Some(tid) = event_type {
                self.by_type.insert(tid, idx);
                bucket.bind_type(tid);
            }
            return (idx, slot.generation, bucket);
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
        if removed && bucket.list.is_empty() {
            let empty = slot.bucket.take().expect("bucket checked above");
            self.by_name.remove(&empty.name);
            for tid in empty.bound_types {
                self.by_type.remove(&tid);
            }
            self.free_buckets.push(bucket_idx);
        }
        removed
    }
}

#[inline]
fn hook_matches<F: Fn(&Context) -> bool + ?Sized>(
    hook: &HookEntry,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&F>,
) -> bool {
    if hook.removed.load(Ordering::Acquire) {
        return false;
    }
    if hook.options.global {
        return true;
    }
    if custom_filter.is_some_and(|f| !f(&hook.ctx)) {
        return false;
    }
    if source_filter.is_some_and(|f| !f(&hook.ctx)) {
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
    fn encode_raw_or_record<P: Any>(
        &self,
        event_name: &str,
        snap: &HookSnapshot,
        payload: &P,
        errors: &mut Vec<String>,
    ) -> Option<Arc<[u8]>> {
        if snap.raw_count == 0 {
            return None;
        }
        let codec = read(&self.codecs).get(event_name).copied()?;
        match (codec.encode)(payload) {
            Ok(bytes) => Some(Arc::from(bytes)),
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        }
    }

    #[cfg(feature = "raw-events")]
    fn decode_typed_or_record(
        &self,
        event_name: &str,
        snap: &HookSnapshot,
        payload: &[u8],
        errors: &mut Vec<String>,
    ) -> Option<AnyArc> {
        if snap.typed_count == 0 {
            return None;
        }
        let codec = read(&self.codecs).get(event_name).copied()?;
        match (codec.decode)(payload) {
            Ok(val) => Some(val),
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        }
    }

    pub(crate) fn has_hooks(&self, name: &str) -> bool {
        self.has_any_hooks()
            && read(&self.hooks)
                .get_by_name(name)
                .is_some_and(|b| !b.list.is_empty())
    }

    pub(crate) fn bucket_count(&self, name: &str) -> usize {
        if !self.has_any_hooks() {
            return 0;
        }
        read(&self.hooks)
            .get_by_name(name)
            .map_or(0, |b| b.list.len())
    }

    pub(crate) fn has_bucket(&self, name: &str) -> bool {
        self.has_any_hooks() && read(&self.hooks).by_name.contains_key(name)
    }

    #[cfg(feature = "raw-events")]
    fn snapshot_hooks(&self, name: &str) -> Option<HookSnapshot> {
        if !self.has_any_hooks() {
            return None;
        }
        if let Some(snap) = read(&self.hooks)
            .get_by_name(name)?
            .snapshot
            .as_ref()
            .cloned()
        {
            return Some(snap);
        }
        Some(
            write(&self.hooks)
                .get_by_name_mut(name)?
                .get_or_build_snapshot(),
        )
    }

    fn snapshot_hooks_typed<E: EventKey>(&self) -> Option<HookSnapshot> {
        if !self.has_any_hooks() {
            return None;
        }
        let tid = TypeId::of::<E>();
        if let Some(snap) = read(&self.hooks)
            .get_by_type_or_name(tid, E::NAME)?
            .snapshot
            .as_ref()
            .cloned()
        {
            return Some(snap);
        }
        Some(
            write(&self.hooks)
                .get_by_type_or_name_mut(tid, E::NAME)?
                .get_or_build_snapshot(),
        )
    }

    #[inline]
    fn snapshot_typed_cached<T: Any + Send + Sync + 'static>(
        &self,
        event_type: TypeId,
        event_name: &'static str,
        key: (TypeId, TypeId),
        read_cache: impl FnOnce(&HookBucket) -> &TypedSnapCache,
        build_cache: impl FnOnce(&mut HookBucket) -> Option<Arc<T>>,
    ) -> Option<Result<Arc<T>, HookSnapshot>> {
        if !self.has_any_hooks() {
            return None;
        }
        {
            let hooks = read(&self.hooks);
            let bucket = hooks.get_by_type_or_name(event_type, event_name)?;
            if let Some(typed) = read_cache(bucket).get::<T>(key) {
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
        self.snapshot_typed_cached(
            TypeId::of::<E>(),
            E::NAME,
            (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>()),
            |b| &b.typed_sync,
            |b| b.try_get_or_build_typed_sync::<E::Payload, E::Output>(),
        )
    }

    #[inline]
    fn snapshot_typed_async<E: EventKey>(&self) -> Option<TypedAsyncSnapshotLookup<E>> {
        self.snapshot_typed_cached(
            TypeId::of::<E>(),
            E::NAME,
            (TypeId::of::<E::Payload>(), TypeId::of::<E::Output>()),
            |b| &b.typed_async,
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
        if write(&self.hooks).remove_entry(bucket_idx, bucket_gen, slot_idx, slot_gen) {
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
                let (b_idx, b_gen, s_idx, s_gen) = {
                    let mut hooks = write(&inner.hooks);
                    let (b_idx, b_gen, bucket) = hooks.get_or_create_bucket(name_owned, event_type);
                    let (s_idx, s_gen) = bucket.insert(Arc::clone(&entry), options.prepend);
                    inner.total_hooks.fetch_add(1, Ordering::Release);
                    (b_idx, b_gen, s_idx, s_gen)
                };
                let inner_dispose = Arc::clone(&inner);
                Ok(EffectOutput::sync(move || {
                    inner_dispose.unregister(b_idx, b_gen, s_idx, s_gen, &entry);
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
        self.emit_sync_filtered_with_count::<E>(source, filter, payload)
            .1
    }

    #[inline]
    pub(crate) fn emit_sync_filtered_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        if !self.has_any_hooks() {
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
                        other => errors.push(incompatible_listener_message(E::NAME, "sync", other)),
                    }
                }
            }
        }
        (matched, finish_aggregate(E::NAME, errors))
    }
}

/// Typed event subscription and dispatch with automatic listener cleanup on fiber unload.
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

    pub fn standalone(ctx: &Context, label: impl Into<String>) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::new(EventEmitterInner::new(label.into())),
        }
    }

    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn has_hooks(&self, name: &str) -> bool {
        self.inner.has_hooks(name)
    }

    pub fn has_bucket(&self, name: &str) -> bool {
        self.inner.has_bucket(name)
    }

    pub fn listener_count(&self, name: &str) -> usize {
        self.inner.bucket_count(name)
    }

    #[inline]
    fn register_typed<E: EventKey>(
        &self,
        options: EventOptions,
        cb: HookCallback,
    ) -> Result<Disposable, CoreError> {
        self.inner
            .register_entry(&self.ctx, E::NAME, Some(TypeId::of::<E>()), options, cb)
    }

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
            Ok(Box::new(erased_src(typed)?))
        });
        self.register_typed::<E>(
            options,
            HookCallback::Sync(TypedHook::new::<E, _>(erased, typed_cb)),
        )
    }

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
        let erased: AsyncCallback = Arc::new(move |payload: AnyArc| {
            let Ok(typed) = payload.downcast::<E::Payload>() else {
                return Box::pin(async {
                    Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                });
            };
            let fut = erased_src(typed);
            Box::pin(async move { Ok(Box::new(fut.await?) as AnyBox) })
        });
        self.register_typed::<E>(
            options,
            HookCallback::Async(TypedHook::new::<E, _>(erased, typed_cb)),
        )
    }

    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let called = Arc::new(AtomicBool::new(false));
        let holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let (c, h) = (Arc::clone(&called), Arc::clone(&holder));
        let dispose = self.on::<E, _>(
            move |payload| {
                if !claim_once_guard(&c, &h) {
                    return Err(CoreError::custom("__cordis_once_skip__"));
                }
                listener(payload)
            },
            options,
        )?;
        Ok(finalize_once_disposable(&called, &holder, dispose))
    }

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
        let (c, h) = (Arc::clone(&called), Arc::clone(&holder));
        let listener = Arc::new(listener);
        let dispose = self.on_async::<E, _>(
            move |payload| {
                if !claim_once_guard(&c, &h) {
                    return Box::pin(async { Err(CoreError::custom("__cordis_once_skip__")) });
                }
                listener(payload)
            },
            options,
        )?;
        Ok(finalize_once_disposable(&called, &holder, dispose))
    }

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
            let mut typed_next =
                || downcast_event_output::<E::Output>(next()?, E::NAME, "cascade output");
            Ok(Box::new(listener(typed, &mut typed_next)?))
        });
        self.register_typed::<E>(options, HookCallback::Cascade(cb))
    }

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
            let mut typed_next =
                || downcast_event_output::<E::Output>(next()?, E::NAME, "cascade output");
            Ok(Box::new(listener(typed, signal, &mut typed_next)?))
        });
        self.register_typed::<E>(options, HookCallback::CascadeWithSignal(cb))
    }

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
            Box::pin(async move { Ok(Box::new(fut.await?) as AnyBox) })
        });
        self.register_typed::<E>(options, HookCallback::CascadeAsync(cb))
    }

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
            Box::pin(async move { Ok(Box::new(fut.await?) as AnyBox) })
        });
        self.register_typed::<E>(options, HookCallback::CascadeAsyncWithSignal(cb))
    }

    #[cfg(feature = "raw-events")]
    pub fn register_codec<E: EventKey>(&self)
    where
        E::Payload: Serialize + DeserializeOwned,
    {
        write(&self.inner.codecs).insert(
            E::NAME.to_owned(),
            EventCodec {
                encode: encode_any_postcard::<E>,
                decode: decode_any_postcard::<E>,
            },
        );
    }

    #[cfg(feature = "raw-events")]
    pub fn has_codec(&self, name: &str) -> bool {
        read(&self.inner.codecs).contains_key(name)
    }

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
        self.inner.register_entry(
            &self.ctx,
            name,
            None,
            options,
            HookCallback::Raw(Arc::new(listener)),
        )
    }

    pub fn on_map<E, F>(&self, mapper: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = WaterfallMode>,
        F: Fn(E::Payload) -> Result<E::Payload, CoreError> + Send + Sync + 'static,
    {
        let cb: MapCallback = Arc::new(move |value: AnyBox| {
            let typed = downcast_event_output::<E::Payload>(value, E::NAME, "waterfall payload")?;
            Ok(Box::new(mapper(typed)?) as AnyBox)
        });
        self.register_typed::<E>(options, HookCallback::Map(cb))
    }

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
        let cb: MapAsyncCallback = Arc::new(move |value: AnyBox| {
            let Ok(typed) = value.downcast::<E::Payload>() else {
                return Box::pin(async {
                    Err(event_type_mismatch::<E::Payload>(
                        E::NAME,
                        "waterfall payload",
                    ))
                });
            };
            let fut = mapper(*typed);
            Box::pin(async move { Ok(Box::new(fut.await?) as AnyBox) })
        });
        self.register_typed::<E>(options, HookCallback::MapAsync(cb))
    }

    #[inline]
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.emit_sync_filtered::<E>(None, None, payload)
    }

    #[inline]
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner
            .emit_sync_filtered::<E>(Some(source), None, payload)
    }

    #[inline]
    pub fn emit_filtered<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.inner.emit_sync_filtered::<E>(source, filter, payload)
    }

    #[inline]
    pub(crate) fn emit_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        self.inner
            .emit_sync_filtered_with_count::<E>(None, None, payload)
    }

    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(None, None, payload).await
    }

    pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(Some(source), None, payload)
            .await
    }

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
        let mut errors = Vec::new();
        match snap_res {
            Ok(typed_snap) => {
                let mut futs = if typed_snap.has_async {
                    Vec::with_capacity(typed_snap.entries.len())
                } else {
                    Vec::new()
                };
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    match &entry.callback {
                        TypedAsyncItem::Sync(cb) if futs.is_empty() => {
                            let res =
                                invoke_catching("sync listener for", E::NAME, || cb(&*payload));
                            record_listener_result(&mut errors, res, true);
                        }
                        TypedAsyncItem::Sync(cb) => futs.push(AsyncDispatchSlot::Sync {
                            cb: Some(Arc::clone(cb)),
                            payload: Some(Arc::clone(&payload)),
                            event_name: E::NAME,
                        }),
                        TypedAsyncItem::Async(cb) => push_async_slot(
                            &mut futs,
                            &mut errors,
                            E::NAME,
                            || cb(Arc::clone(&payload)),
                            |fut| AsyncDispatchSlot::Async {
                                fut,
                                event_name: E::NAME,
                            },
                        ),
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
                        HookCallback::Sync(cb) if futs.is_empty() => {
                            let res = invoke_catching("sync listener for", E::NAME, || {
                                (cb.erased)(&*payload)
                            });
                            record_listener_result(&mut errors, res, true);
                        }
                        HookCallback::Sync(cb) => futs.push(ErasedAsyncDispatchSlot::Sync {
                            cb: Some(Arc::clone(&cb.erased)),
                            payload: Some(payload.clone()),
                            event_name: E::NAME,
                        }),
                        HookCallback::Async(cb) => {
                            let any_payload: AnyArc = payload.clone();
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

    pub async fn emit_serial<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(None, None, payload).await
    }

    pub async fn emit_serial_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(Some(source), None, payload)
            .await
    }

    pub async fn emit_serial_filtered<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(());
        };
        let mut errors = Vec::new();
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
                    let any_payload: AnyArc = payload.clone();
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

    #[cfg(feature = "raw-events")]
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        self.emit_raw_filtered(name, None, None, payload)
    }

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
        let mut errors = Vec::new();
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

    #[cfg(feature = "raw-events")]
    pub async fn emit_raw_async(
        &self,
        name: &str,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        self.emit_raw_async_filtered(name, None, None, payload)
            .await
    }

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
        let mut errors = Vec::new();
        let typed_payload = self
            .inner
            .decode_typed_or_record(name, &snap, &payload, &mut errors);
        let mut futs: Vec<ErasedAsyncDispatchSlot<'_>> = Vec::new();
        let filter_ref = filter.map(|f| f as &dyn Fn(&Context) -> bool);
        for hook in matching_hooks(&snap, source, filter_ref) {
            match &hook.callback {
                HookCallback::Raw(cb) if futs.is_empty() => {
                    let res =
                        invoke_catching("raw listener for", name, || cb(Arc::clone(&payload)));
                    record_listener_result(&mut errors, res, true);
                }
                HookCallback::Raw(cb) => futs.push(ErasedAsyncDispatchSlot::Raw {
                    cb: Some(Arc::clone(cb)),
                    bytes: Some(Arc::clone(&payload)),
                    event_name: name,
                }),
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

    pub fn bail<E, R>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = SyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_filtered::<E, R>(None, None, payload)
    }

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
                    match invoke_catching("sync bail listener for", E::NAME, || {
                        (entry.callback)(payload)
                    }) {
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
                    let HookCallback::Sync(cb) = &hook.callback else {
                        return Err(CoreError::custom(incompatible_listener_message(
                            E::NAME,
                            "sync",
                            &hook.callback,
                        )));
                    };
                    let res =
                        invoke_catching("sync bail listener for", E::NAME, || (cb.erased)(payload));
                    if let Some(val) = handle_bail_erased::<R>(res, E::NAME)? {
                        return Ok(Some(val));
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn bail_async<E, R>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = AsyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_async_filtered::<E, R>(None, None, payload).await
    }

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
                    let any_payload: AnyArc = payload.clone();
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
            if let Some(val) = handle_bail_erased::<R>(res, E::NAME)? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    pub fn waterfall<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_filtered::<E>(None, None, initial)
    }

    pub fn waterfall_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(initial);
        };
        let mut current: AnyBox = Box::new(initial);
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

    pub async fn waterfall_async<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_async_filtered::<E>(None, None, initial)
            .await
    }

    pub async fn waterfall_async_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks_typed::<E>() else {
            return Ok(initial);
        };
        let mut current: AnyBox = Box::new(initial);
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
        if snap.entries.is_empty() {
            return inner();
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut inner_opt = Some(inner);
        let boxed = dispatch_cascade_sync(
            E::NAME,
            &snap.entries,
            0,
            source_filter,
            filter,
            payload,
            signal,
            &mut || {
                let f = inner_opt
                    .take()
                    .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
                Ok(Box::new(f()?) as AnyBox)
            },
        )?;
        downcast_event_output::<E::Output>(boxed, E::NAME, "cascade output")
    }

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
        if snap.entries.is_empty() {
            return inner().await;
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate()).cloned();
        let (hooks, source_filter) = if filter.is_some() {
            let filtered: Arc<[Arc<HookEntry>]> = snap
                .entries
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
            (snap.entries, source_filter)
        };
        let inner_cell: AsyncInnerCell = Arc::new(Mutex::new(Some(Box::new(move || {
            let fut = inner();
            Box::pin(async move { Ok(Box::new(fut.await?) as AnyBox) })
        }))));
        let boxed = dispatch_cascade_async(
            E::NAME,
            hooks,
            0,
            source_filter,
            payload,
            signal,
            inner_cell,
        )
        .await?;
        downcast_event_output::<E::Output>(boxed, E::NAME, "cascade output")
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
    inner: &mut dyn FnMut() -> Result<AnyBox, CoreError>,
) -> Result<AnyBox, CoreError> {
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
    match &hooks[index].callback {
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

fn dispatch_cascade_async(
    event_name: &'static str,
    hooks: Arc<[Arc<HookEntry>]>,
    mut index: usize,
    source_filter: Option<ContextFilter>,
    payload: AnyArc,
    signal: Option<AbortSignal>,
    inner: AsyncInnerCell,
) -> BoxFuture<'static, Result<AnyBox, CoreError>> {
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
            let (hooks_n, sf_n, p_n, sig_n, in_n) = (
                Arc::clone(&hooks),
                source_filter.clone(),
                Arc::clone(&payload),
                signal.clone(),
                Arc::clone(&inner),
            );
            Arc::new(move || {
                if called.swap(true, Ordering::SeqCst) {
                    return Box::pin(async {
                        Err(CoreError::custom("next() called multiple times"))
                    });
                }
                if sig_n.as_ref().is_some_and(AbortSignal::is_aborted) {
                    return Box::pin(async { Err(CoreError::Aborted) });
                }
                dispatch_cascade_async(
                    event_name,
                    Arc::clone(&hooks_n),
                    index + 1,
                    sf_n.clone(),
                    Arc::clone(&p_n),
                    sig_n.clone(),
                    Arc::clone(&in_n),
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
