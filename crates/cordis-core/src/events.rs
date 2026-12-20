use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{Disposable, EffectOutput};
use futures_util::future::{join_all, BoxFuture};
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

/// Trait defining a strongly-typed event key for [`EventEmitter`].
pub trait EventKey: 'static {
    /// Event name used for routing and diagnostics.
    const NAME: &'static str;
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

enum HookCallback {
    Sync(SyncCallback),
    Async(AsyncCallback),
    Cascade(CascadeCallback),
    CascadeAsync(AsyncCascadeCallback),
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
        owner.fiber().assert_running()?;
        let label = format!("{}.on({name:?})", self.label);
        let name_owned = name.to_owned();
        let inner = Arc::clone(self);
        owner.clone().fiber().effect(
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
    pub fn on<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let cb: SyncCallback = Arc::new(move |payload: &dyn Any| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| CoreError::custom("event payload type mismatch"))?;
            let out = listener(typed)?;
            Ok(Box::new(out))
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Sync(cb))
    }

    /// Registers an asynchronous typed event listener.
    pub fn on_async<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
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
                        Err(CoreError::custom("event payload type mismatch"))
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
    pub fn once<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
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

    /// Registers a one-shot asynchronous typed event listener.
    pub fn once_async<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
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

    /// Registers a synchronous cascade middleware listener for typed event `E`.
    pub fn on_cascade<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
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
                .ok_or_else(|| CoreError::custom("event payload type mismatch"))?;
            let mut typed_next = || -> Result<E::Output, CoreError> {
                let boxed = next()?;
                boxed
                    .downcast::<E::Output>()
                    .map(|b| *b)
                    .map_err(|_| CoreError::custom("cascade output type mismatch"))
            };
            let out = listener(typed, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Cascade(cb))
    }

    /// Registers an asynchronous cascade middleware listener for typed event `E`.
    pub fn on_cascade_async<E: EventKey, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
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
                        Err(CoreError::custom("event payload type mismatch"))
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
                        .map_err(|_| CoreError::custom("cascade output type mismatch"))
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

    /// Dispatches a typed event synchronously to all matching listeners.
    /// Every matching listener runs even if an earlier listener errors; errors are
    /// collected into an [`AggregateError`].
    pub fn emit<E: EventKey>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(None, None, payload)
    }

    /// Dispatches a typed event synchronously using `source`'s context filter.
    pub fn emit_with<E: EventKey>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(Some(source), None, payload)
    }

    /// Dispatches a typed event synchronously with an optional source context and custom filter.
    pub fn emit_filtered<E: EventKey>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let (_, result) = self.emit_filtered_with_count::<E>(source, filter, payload);
        result
    }

    /// Dispatches a typed event synchronously and returns the number of active
    /// listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_with_count<E: EventKey>(
        &self,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        self.emit_filtered_with_count::<E>(None, None, payload)
    }

    /// Dispatches a typed event synchronously with optional filtering, returning
    /// the number of active listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_filtered_with_count<E: EventKey>(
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
            if let HookCallback::Sync(cb) = &hook.callback {
                match cb(payload) {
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
        let result = if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        };
        (matched, result)
    }

    /// Dispatches a typed event asynchronously to all matching listeners concurrently.
    pub async fn emit_async<E: EventKey>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(None, None, payload).await
    }

    /// Dispatches a typed event asynchronously using `source`'s context filter.
    pub async fn emit_async_with<E: EventKey>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(Some(source), None, payload)
            .await
    }

    /// Dispatches a typed event asynchronously with an optional source context and custom filter.
    pub async fn emit_async_filtered<E: EventKey>(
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
                        cb(&*payload).map(|_| ())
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
                        cb(payload).await.map(|_| ())
                    }));
                }
                _ => {}
            }
        }
        let results = join_all(futs).await;
        let errors: Vec<String> = results
            .into_iter()
            .filter_map(|r| match r {
                Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                _ => None,
            })
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

    /// Dispatches a typed event synchronously in order until a listener returns `Ok(Some(value))`.
    pub fn bail<E, R>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_filtered::<E, R>(None, None, payload)
    }

    /// Dispatches a typed event synchronously with filtering until a listener returns `Ok(Some(value))`.
    pub fn bail_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Output = Option<R>>,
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
            if let HookCallback::Sync(cb) = &hook.callback {
                match cb(payload) {
                    Ok(boxed) => {
                        let out = boxed
                            .downcast::<Option<R>>()
                            .map(|b| *b)
                            .map_err(|_| CoreError::custom("bail output type mismatch"))?;
                        if out.is_some() {
                            return Ok(out);
                        }
                    }
                    Err(err) if is_once_skip(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(None)
    }

    /// Dispatches a typed event asynchronously in order, awaiting each matching
    /// listener until one returns `Ok(Some(value))`.
    pub async fn bail_async<E, R>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_async_filtered::<E, R>(None, None, payload).await
    }

    /// Dispatches a typed event asynchronously in order with filtering.
    pub async fn bail_async_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Output = Option<R>>,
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
                HookCallback::Sync(cb) => cb(&*payload),
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    cb(any_payload).await
                }
                _ => continue,
            };
            match res {
                Ok(boxed) => {
                    let out = boxed
                        .downcast::<Option<R>>()
                        .map(|b| *b)
                        .map_err(|_| CoreError::custom("bail_async output type mismatch"))?;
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

    /// Dispatches a synchronous cascade middleware chain.
    /// Listeners wrap the remaining chain outermost-first; calling `next()` more
    /// than once in the same listener returns an error.
    pub fn cascade<E, F>(&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError>
    where
        E: EventKey,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered::<E, F>(None, None, payload, inner)
    }

    /// Dispatches a synchronous cascade middleware chain with optional filtering.
    pub fn cascade_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        let Some(hooks) = self.inner.snapshot_hooks(E::NAME) else {
            return inner();
        };
        if hooks.is_empty() {
            return inner();
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut inner_opt = Some(inner);
        let boxed = dispatch_cascade_sync(&hooks, 0, source_filter, filter, payload, &mut || {
            let f = inner_opt
                .take()
                .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
            let out = f()?;
            Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
        })?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| CoreError::custom("cascade output type mismatch"))
    }

    /// Dispatches an asynchronous cascade middleware chain.
    pub async fn cascade_async<E, F>(
        &self,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered::<E, F>(None, None, payload, inner)
            .await
    }

    /// Dispatches an asynchronous cascade middleware chain with optional filtering.
    pub async fn cascade_async_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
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
        let boxed =
            dispatch_cascade_async(hooks, 0, source_filter, any_payload, inner_cell).await?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| CoreError::custom("cascade_async output type mismatch"))
    }
}

fn dispatch_cascade_sync(
    hooks: &[Arc<HookEntry>],
    mut index: usize,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&dyn Fn(&Context) -> bool>,
    payload: &dyn Any,
    inner: &mut dyn FnMut() -> Result<Box<dyn Any + Send + Sync>, CoreError>,
) -> Result<Box<dyn Any + Send + Sync>, CoreError> {
    while index < hooks.len() && !hook_matches(&hooks[index], source_filter, custom_filter) {
        index += 1;
    }
    if index >= hooks.len() {
        return inner();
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
                dispatch_cascade_sync(
                    hooks,
                    index + 1,
                    source_filter,
                    custom_filter,
                    payload,
                    inner,
                )
            };
            cb(payload, &mut next)
        }
        _ => dispatch_cascade_sync(
            hooks,
            index + 1,
            source_filter,
            custom_filter,
            payload,
            inner,
        ),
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
    hooks: Arc<[Arc<HookEntry>]>,
    mut index: usize,
    source_filter: Option<ContextFilter>,
    payload: Arc<dyn Any + Send + Sync>,
    inner: AsyncInnerCell,
) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>> {
    Box::pin(async move {
        let no_custom: Option<&dyn Fn(&Context) -> bool> = None;
        while index < hooks.len() && !hook_matches(&hooks[index], source_filter.as_ref(), no_custom)
        {
            index += 1;
        }
        if index >= hooks.len() {
            let f = inner
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
            return f().await;
        }
        let hook = Arc::clone(&hooks[index]);
        match &hook.callback {
            HookCallback::CascadeAsync(cb) => {
                let called = Arc::new(AtomicBool::new(false));
                let hooks_next = Arc::clone(&hooks);
                let source_filter_next = source_filter.clone();
                let payload_next = Arc::clone(&payload);
                let inner_next = Arc::clone(&inner);
                let next: AsyncCascadeNext = Arc::new(move || {
                    if called.swap(true, Ordering::SeqCst) {
                        return Box::pin(async {
                            Err(CoreError::custom("next() called multiple times"))
                        });
                    }
                    dispatch_cascade_async(
                        Arc::clone(&hooks_next),
                        index + 1,
                        source_filter_next.clone(),
                        Arc::clone(&payload_next),
                        Arc::clone(&inner_next),
                    )
                });
                cb(payload, next).await
            }
            _ => dispatch_cascade_async(hooks, index + 1, source_filter, payload, inner).await,
        }
    })
}

fn is_once_skip(err: &CoreError) -> bool {
    matches!(err, CoreError::Custom(msg) if msg == "__cordis_once_skip__")
}
