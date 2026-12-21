use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use futures_util::future::{join_all, BoxFuture};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

mod sealed {
    pub trait Sealed {}
}

/// Sealed trait implemented by the four event dispatch mode markers:
/// [`SyncMode`], [`AsyncMode`], [`CascadeMode`], and [`AsyncCascadeMode`].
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

enum HookCallback {
    Sync(SyncCallback),
    Async(AsyncCallback),
    Cascade(CascadeCallback),
    CascadeWithSignal(CascadeSignalCallback),
    CascadeAsync(AsyncCascadeCallback),
    CascadeAsyncWithSignal(AsyncCascadeSignalCallback),
}

impl HookCallback {
    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Sync(_) => "sync",
            Self::Async(_) => "async",
            Self::Cascade(_) | Self::CascadeWithSignal(_) => "cascade",
            Self::CascadeAsync(_) | Self::CascadeAsyncWithSignal(_) => "cascade_async",
        }
    }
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

struct HookEntry {
    id: u64,
    ctx: Context,
    options: EventOptions,
    removed: AtomicBool,
    callback: HookCallback,
}

struct HookBucket {
    entries: BTreeMap<i64, Arc<HookEntry>>,
    index: HashMap<u64, i64>,
    next_prepend_key: i64,
    next_append_key: i64,
    snapshot: Option<Arc<[Arc<HookEntry>]>>,
}

impl HookBucket {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            index: HashMap::new(),
            next_prepend_key: -1,
            next_append_key: 1,
            snapshot: None,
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
        self.entries.insert(key, entry);
        self.index.insert(id, key);
        self.snapshot = None;
    }

    fn remove(&mut self, id: u64) {
        if let Some(key) = self.index.remove(&id) {
            self.entries.remove(&key);
            self.snapshot = None;
        }
    }

    fn get_or_build_snapshot(&mut self) -> Arc<[Arc<HookEntry>]> {
        if let Some(snap) = &self.snapshot {
            return Arc::clone(snap);
        }
        let snap: Arc<[Arc<HookEntry>]> = self.entries.values().cloned().collect();
        self.snapshot = Some(Arc::clone(&snap));
        snap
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
    if hook.removed.load(Ordering::SeqCst) {
        return false;
    }
    if hook.options.global {
        return true;
    }
    if let Some(f) = custom_filter {
        if !f(&hook.ctx) {
            return false;
        }
    }
    if let Some(f) = source_filter {
        if !f(&hook.ctx) {
            return false;
        }
    }
    true
}

pub(crate) struct EventEmitterInner {
    label: String,
    hooks: RwLock<HashMap<String, HookBucket>>,
}

impl EventEmitterInner {
    pub(crate) fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hooks: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) fn has_hooks(&self, name: &str) -> bool {
        let hooks = self.hooks.read().unwrap();
        hooks.get(name).is_some_and(|bucket| !bucket.is_empty())
    }

    pub(crate) fn bucket_count(&self, name: &str) -> usize {
        let hooks = self.hooks.read().unwrap();
        hooks.get(name).map_or(0, HookBucket::len)
    }

    pub(crate) fn has_bucket(&self, name: &str) -> bool {
        let hooks = self.hooks.read().unwrap();
        hooks.contains_key(name)
    }

    fn snapshot_hooks(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
        {
            let hooks = self.hooks.read().unwrap();
            let bucket = hooks.get(name)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(Arc::clone(snap));
            }
        }
        let mut hooks = self.hooks.write().unwrap();
        let bucket = hooks.get_mut(name)?;
        Some(bucket.get_or_build_snapshot())
    }

    fn unregister(&self, name: &str, hook: &Arc<HookEntry>) {
        hook.removed.store(true, Ordering::SeqCst);
        let mut hooks = self.hooks.write().unwrap();
        if let Some(bucket) = hooks.get_mut(name) {
            bucket.remove(hook.id);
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
        owner_for_check.fiber().effect_in_context(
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
                    let mut hooks = inner.hooks.write().unwrap();
                    let bucket = hooks
                        .entry(name_owned.clone())
                        .or_insert_with(HookBucket::new);
                    bucket.insert(Arc::clone(&entry), options.prepend);
                }
                let inner_dispose = Arc::clone(&inner);
                let name_dispose = name_owned.clone();
                Ok(EffectOutput::sync(move || {
                    inner_dispose.unregister(&name_dispose, &entry);
                    Ok(())
                }))
            },
            Some(&label),
        )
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
            inner: Arc::new(EventEmitterInner::new(label)),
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
        let cb: SyncCallback = Arc::new(move |payload: &dyn Any| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let out = listener(typed)?;
            Ok(Box::new(out))
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Sync(cb))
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
        let cb: AsyncCallback = Arc::new(move |payload: Arc<dyn Any + Send + Sync>| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let fut = listener(typed);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Async(cb))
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
                if let Some(d) = holder_clone.lock().unwrap().take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *holder.lock().unwrap() = Some(dispose.clone());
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
                if let Some(d) = holder_clone.lock().unwrap().take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *holder.lock().unwrap() = Some(dispose.clone());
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

    /// Dispatches a [`SyncMode`] event synchronously to all matching listeners.
    /// Every matching listener runs even if an earlier listener errors; errors are
    /// collected into an [`AggregateError`].
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously using `source`'s context filter.
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(Some(source), None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with an optional source context and custom filter.
    pub fn emit_filtered<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let (_, result) = self.emit_filtered_with_count::<E>(source, filter, payload);
        result
    }

    /// Dispatches a [`SyncMode`] event synchronously and returns the number of active
    /// listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        self.emit_filtered_with_count::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with optional filtering, returning
    /// the number of active listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_filtered_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return (0, Ok(()));
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut matched = 0usize;
        let mut errors = Vec::new();
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Sync(cb) => {
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload))) {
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
                other => {
                    errors.push(incompatible_listener_message(E::NAME, "sync", other));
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
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut futs: Vec<BoxFuture<'static, Result<(), CoreError>>> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Sync(cb) => {
                    let hook = Arc::clone(hook);
                    let cb = Arc::clone(cb);
                    let payload = Arc::clone(&payload);
                    futs.push(Box::pin(async move {
                        if hook.removed.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                            Ok(res) => res.map(|_| ()),
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("sync listener for event {:?}", E::NAME),
                            )),
                        }
                    }));
                }
                HookCallback::Async(cb) => {
                    let hook = Arc::clone(hook);
                    let cb = Arc::clone(cb);
                    let payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    futs.push(Box::pin(async move {
                        if hook.removed.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload))) {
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
                    }));
                }
                other => {
                    errors.push(incompatible_listener_message(E::NAME, "async", other));
                }
            }
        }
        let results = join_all(futs).await;
        errors.extend(results.into_iter().filter_map(|r| match r {
            Err(err) if !is_once_skip(&err) => Some(err.to_string()),
            _ => None,
        }));
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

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
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(None);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Sync(cb) => {
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    };
                    match res {
                        Ok(boxed) => {
                            let out = boxed.downcast::<Option<R>>().map(|b| *b).map_err(|_| {
                                event_type_mismatch::<Option<R>>(E::NAME, "bail output")
                            })?;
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
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(None);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res = match &hook.callback {
                HookCallback::Sync(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(any_payload))) {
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
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return inner();
        };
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
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return inner().await;
        };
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
            let f = inner
                .lock()
                .unwrap()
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

fn is_once_skip(err: &CoreError) -> bool {
    matches!(err, CoreError::Custom(msg) if msg == "__cordis_once_skip__")
}
