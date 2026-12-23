//! Typed, scoped event bus supporting sync, bail, cascade, and raw modes.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::context::Context;
use crate::error::{AggregateError, CoreError};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Disposable, EffectOutput};
use crate::lock::{lock, read, write};
use futures_util::future::BoxFuture;
#[cfg(feature = "raw-events")]
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

mod sealed {
    pub trait Sealed {}
}

pub trait EventMode: sealed::Sealed + 'static {}
pub struct SyncMode;
pub struct CascadeMode;
pub struct AsyncCascadeMode;

macro_rules! impl_modes {
    ($($m:ty),+) => {
        $(
            impl sealed::Sealed for $m {}
            impl EventMode for $m {}
        )+
    };
}
impl_modes!(SyncMode, CascadeMode, AsyncCascadeMode);

pub trait EventKey: 'static {
    const NAME: &'static str;
    type Mode: EventMode;
    type Payload: Send + Sync + 'static;
    type Output: Send + Sync + 'static;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

type BoxAny = Box<dyn Any + Send>;
type ArcAny = Arc<dyn Any + Send + Sync>;
type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type SyncVoidFn = Arc<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
type SyncFn = Arc<dyn Fn(&dyn Any) -> Result<BoxAny, CoreError> + Send + Sync>;
type SyncCascadeFn =
    Arc<dyn Fn(&dyn Any, SyncNext<'_, BoxAny>) -> Result<BoxAny, CoreError> + Send + Sync>;
type AsyncCascadeFn = Arc<
    dyn Fn(ArcAny, AsyncNext<BoxAny>) -> BoxFuture<'static, Result<BoxAny, CoreError>>
        + Send
        + Sync,
>;
#[cfg(feature = "raw-events")]
type RawFn = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;

fn catch_sync_void(name: &str, f: impl FnOnce() -> Result<(), CoreError>) -> Result<(), CoreError> {
    std::panic::catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

fn catch_sync<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> Result<T, CoreError>,
) -> Result<BoxAny, CoreError> {
    std::panic::catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
        .map(|v| Box::new(v) as BoxAny)
}

fn type_mismatch<T>(ev: &str, role: &str) -> CoreError {
    CoreError::custom(format!(
        "event \"{ev}\" {role} type mismatch: expected {}",
        std::any::type_name::<T>()
    ))
}

fn incompatible(ev: &str, h: &Handler) -> CoreError {
    let kind = match h {
        Handler::SyncVoid(_) | Handler::Sync(_) => "sync",
        Handler::SyncCascade(_) | Handler::AsyncCascade(_) => "cascade",
        #[cfg(feature = "raw-events")]
        Handler::Raw(_) => "raw",
    };
    CoreError::custom(format!("event \"{ev}\" has incompatible {kind} listener"))
}

fn downcast_box<T: 'static>(b: BoxAny, ev: &str, role: &str) -> Result<T, CoreError> {
    b.downcast::<T>()
        .map(|v| *v)
        .map_err(|_| type_mismatch::<T>(ev, role))
}

enum Handler {
    SyncVoid(SyncVoidFn),
    Sync(SyncFn),
    SyncCascade(SyncCascadeFn),
    AsyncCascade(AsyncCascadeFn),
    #[cfg(feature = "raw-events")]
    Raw(RawFn),
}

struct HookEntry {
    key: OnceLock<Key>,
    once: bool,
    alive: AtomicBool,
    handler: Handler,
}

impl HookEntry {
    #[inline]
    fn claim(&self, bus: &EventBus, name: &str) -> bool {
        if !self.once {
            self.alive.load(Ordering::Acquire)
        } else if self.alive.swap(false, Ordering::AcqRel) {
            if let Some(&key) = self.key.get() {
                bus.remove(name, key);
            }
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct EventBucket {
    entries: Chain<Arc<HookEntry>>,
    snapshot: Option<Arc<[Arc<HookEntry>]>>,
}

#[cfg(feature = "raw-events")]
type RawEncodeFn = Arc<dyn Fn(&dyn Any) -> Result<Arc<[u8]>, CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
type RawDecodeFn = Arc<dyn Fn(&[u8]) -> Result<ArcAny, CoreError> + Send + Sync>;

#[cfg(feature = "raw-events")]
struct CodecEntry {
    encode: RawEncodeFn,
    decode: RawDecodeFn,
}

pub(crate) struct EventBus {
    buckets: RwLock<FastHashMap<String, EventBucket>>,
    #[cfg(feature = "raw-events")]
    codecs: RwLock<FastHashMap<String, CodecEntry>>,
}

impl EventBus {
    pub(crate) fn new() -> Self {
        Self {
            buckets: RwLock::new(FastHashMap::default()),
            #[cfg(feature = "raw-events")]
            codecs: RwLock::new(FastHashMap::default()),
        }
    }

    #[inline]
    fn snapshot(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
        {
            let buckets = read(&self.buckets);
            let bucket = buckets.get(name)?;
            if let Some(snap) = &bucket.snapshot {
                return Some(Arc::clone(snap));
            }
        }
        let mut buckets = write(&self.buckets);
        let bucket = buckets.get_mut(name)?;
        if let Some(snap) = &bucket.snapshot {
            return Some(Arc::clone(snap));
        }
        let snap: Arc<[Arc<HookEntry>]> = bucket
            .entries
            .iter()
            .map(|(_, entry)| Arc::clone(entry))
            .collect::<Vec<_>>()
            .into();
        bucket.snapshot = Some(Arc::clone(&snap));
        Some(snap)
    }

    fn insert(&self, name: &str, entry: Arc<HookEntry>, prepend: bool) -> Key {
        let mut buckets = write(&self.buckets);
        let bucket = buckets.entry(name.to_owned()).or_default();
        let key = if prepend {
            bucket.entries.push_front(Arc::clone(&entry))
        } else {
            bucket.entries.push_back(Arc::clone(&entry))
        };
        let _ = entry.key.set(key);
        bucket.snapshot = None;
        key
    }

    fn remove(&self, name: &str, key: Key) {
        let mut buckets = write(&self.buckets);
        let should_remove = if let Some(bucket) = buckets.get_mut(name) {
            if bucket.entries.remove(key).is_some() {
                bucket.snapshot = None;
            }
            bucket.entries.is_empty()
        } else {
            false
        };
        if should_remove {
            buckets.remove(name);
        }
    }

    fn collect_layers<T>(
        &self,
        name: &str,
        mut extract: impl FnMut(&Handler) -> Option<T>,
    ) -> Result<Vec<T>, CoreError> {
        let mut out = Vec::new();
        if let Some(entries) = self.snapshot(name) {
            for h in entries.iter().filter(|h| h.alive.load(Ordering::Acquire)) {
                out.push(extract(&h.handler).ok_or_else(|| incompatible(name, &h.handler))?);
            }
        }
        Ok(out)
    }

    #[cfg(feature = "raw-events")]
    fn cached<T: Clone>(
        cache: &mut Option<T>,
        f: impl FnOnce() -> Option<Result<T, CoreError>>,
    ) -> Option<Result<T, CoreError>> {
        if let Some(v) = cache {
            Some(Ok(v.clone()))
        } else {
            match f()? {
                Ok(v) => {
                    *cache = Some(v.clone());
                    Some(Ok(v))
                }
                Err(e) => Some(Err(e)),
            }
        }
    }

    #[cold]
    fn run_sync_fallback(
        &self,
        name: &str,
        h: &Handler,
        _payload: &dyn Any,
        #[cfg(feature = "raw-events")] enc: &mut Option<Arc<[u8]>>,
        errors: &mut Vec<String>,
    ) {
        let res: Result<(), CoreError> = match h {
            #[cfg(feature = "raw-events")]
            Handler::Raw(f) => {
                match EventBus::cached(enc, || {
                    read(&self.codecs).get(name).map(|c| (c.encode)(_payload))
                }) {
                    Some(r) => r.and_then(|b| f(b)),
                    None => return,
                }
            }
            other => Err(incompatible(name, other)),
        };
        if let Err(e) = res {
            errors.push(e.to_string());
        }
    }

    #[inline]
    pub(crate) fn emit_sync<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let Some(entries) = self.snapshot(E::NAME) else {
            return Ok(());
        };
        let mut errors = Vec::new();
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in entries.iter() {
            if h.claim(self, E::NAME) {
                match &h.handler {
                    Handler::SyncVoid(f) => {
                        if let Err(e) = f(payload) {
                            errors.push(e.to_string());
                        }
                    }
                    Handler::Sync(f) => {
                        if let Err(e) = f(payload) {
                            errors.push(e.to_string());
                        }
                    }
                    other => self.run_sync_fallback(
                        E::NAME,
                        other,
                        payload,
                        #[cfg(feature = "raw-events")]
                        &mut enc,
                        &mut errors,
                    ),
                }
            }
        }
        EventEmitter::finish(E::NAME, errors)
    }
}

#[derive(Clone)]
pub struct EventEmitter {
    ctx: Context,
    bus: Arc<EventBus>,
}

impl EventEmitter {
    pub(crate) fn new(ctx: Context, bus: Arc<EventBus>) -> Self {
        Self { ctx, bus }
    }

    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.clone(),
            bus: Arc::clone(&self.bus),
        }
    }

    pub fn has_hooks(&self, name: &str) -> bool {
        read(&self.bus.buckets)
            .get(name)
            .is_some_and(|b| !b.entries.is_empty())
    }

    pub fn listener_count(&self, name: &str) -> usize {
        read(&self.bus.buckets)
            .get(name)
            .map_or(0, |b| b.entries.len())
    }

    pub fn on<
        E: EventKey<Mode = SyncMode>,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    >(
        &self,
        l: F,
        o: EventOptions,
    ) -> Result<Disposable, CoreError> {
        self.reg_sync::<E, F>(l, o, false)
    }

    pub fn once<
        E: EventKey<Mode = SyncMode>,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    >(
        &self,
        l: F,
        o: EventOptions,
    ) -> Result<Disposable, CoreError> {
        self.reg_sync::<E, F>(l, o, true)
    }

    #[cfg(feature = "raw-events")]
    pub fn on_raw<F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static>(
        &self,
        name: &str,
        l: F,
        o: EventOptions,
    ) -> Result<Disposable, CoreError> {
        let lbl = name.to_owned();
        self.register(
            name,
            Handler::Raw(Arc::new(move |b| catch_sync_void(&lbl, || l(b)))),
            o,
            false,
        )
    }

    #[inline]
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.bus.emit_sync::<E>(payload)
    }

    #[inline]
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        _source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.bus.emit_sync::<E>(payload)
    }

    fn finish(name: &str, errors: Vec<String>) -> Result<(), AggregateError> {
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(name, errors))
        }
    }

    fn reg_sync<
        E: EventKey<Mode = SyncMode>,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    >(
        &self,
        listener: F,
        options: EventOptions,
        once: bool,
    ) -> Result<Disposable, CoreError> {
        let h = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
            Handler::SyncVoid(Arc::new(move |p| {
                catch_sync_void(E::NAME, || {
                    let typed = p
                        .downcast_ref::<E::Payload>()
                        .ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?;
                    listener(typed).map(|_| ())
                })
            }))
        } else {
            Handler::Sync(Arc::new(move |p| {
                catch_sync(E::NAME, || {
                    let typed = p
                        .downcast_ref::<E::Payload>()
                        .ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?;
                    listener(typed)
                })
            }))
        };
        self.register(E::NAME, h, options, once)
    }

    pub fn on_cascade<
        E: EventKey<Mode = CascadeMode>,
        F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError>
            + Send
            + Sync
            + 'static,
    >(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError> {
        let handler = Handler::SyncCascade(Arc::new(move |payload, next| {
            let p = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
            let mut tn = || downcast_box::<E::Output>(next()?, E::NAME, "cascade output");
            catch_sync(E::NAME, || listener(p, &mut tn))
        }));
        self.register(E::NAME, handler, options, false)
    }

    pub fn on_cascade_async<
        E: EventKey<Mode = AsyncCascadeMode>,
        F: Fn(
                Arc<E::Payload>,
                AsyncNext<E::Output>,
            ) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    >(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError> {
        let l = Arc::new(listener);
        let handler = Handler::AsyncCascade(Arc::new(move |payload, next| {
            let l = Arc::clone(&l);
            Box::pin(async move {
                let p = payload
                    .downcast::<E::Payload>()
                    .map_err(|_| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?;
                let tn: AsyncNext<E::Output> = Arc::new(move || {
                    let n = Arc::clone(&next);
                    Box::pin(async move {
                        downcast_box::<E::Output>(n().await?, E::NAME, "cascade output")
                    })
                });
                catch_async_res(E::NAME, || l(p, tn))
                    .await
                    .map(|v| Box::new(v) as BoxAny)
            })
        }));
        self.register(E::NAME, handler, options, false)
    }

    fn register(
        &self,
        name: &str,
        handler: Handler,
        options: EventOptions,
        once: bool,
    ) -> Result<Disposable, CoreError> {
        let owner = self.ctx.use_site();
        let bus = Arc::clone(&self.bus);
        let entry = Arc::new(HookEntry {
            key: OnceLock::new(),
            once,
            alive: AtomicBool::new(true),
            handler,
        });
        let name_owned = name.to_owned();
        let label = format!("on({name})");
        owner.fiber().effect_in_context(
            &owner,
            move || {
                let key = bus.insert(&name_owned, Arc::clone(&entry), options.prepend);
                let bus_d = Arc::clone(&bus);
                let name_d = name_owned.clone();
                let entry_d = Arc::clone(&entry);
                Ok(EffectOutput::sync(move || {
                    if entry_d.alive.swap(false, Ordering::AcqRel) {
                        bus_d.remove(&name_d, key);
                    }
                    Ok(())
                }))
            },
            Some(&label),
        )
    }

    #[cfg(feature = "raw-events")]
    pub fn register_codec<E: EventKey>(&self)
    where
        E::Payload: Serialize + DeserializeOwned,
    {
        write(&self.bus.codecs).insert(
            E::NAME.to_owned(),
            CodecEntry {
                encode: Arc::new(|p| {
                    let typed = p
                        .downcast_ref::<E::Payload>()
                        .ok_or_else(|| CoreError::custom("codec mismatch"))?;
                    crate::codec::encode_postcard(typed)
                        .map(Arc::from)
                        .map_err(|e| CoreError::custom(e.to_string()))
                }),
                decode: Arc::new(|b| {
                    let val = crate::codec::decode_postcard::<E::Payload>(b)
                        .map_err(|e| CoreError::custom(e.to_string()))?;
                    Ok(Arc::new(val) as ArcAny)
                }),
            },
        );
    }

    #[cfg(feature = "raw-events")]
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        let Some(entries) = self.bus.snapshot(name) else {
            return Ok(());
        };
        let mut errors = Vec::new();
        let mut dec = None;
        for h in entries.iter() {
            if !h.claim(&self.bus, name) {
                continue;
            }
            let res = match &h.handler {
                Handler::Raw(f) => f(Arc::clone(&payload)),
                Handler::SyncVoid(_) | Handler::Sync(_) => {
                    let Some(r) = EventBus::cached(&mut dec, || {
                        read(&self.bus.codecs)
                            .get(name)
                            .map(|c| (c.decode)(&payload))
                    }) else {
                        continue;
                    };
                    r.and_then(|v| match &h.handler {
                        Handler::SyncVoid(f) => f(v.as_ref()),
                        Handler::Sync(f) => f(v.as_ref()).map(|_| ()),
                        _ => Ok(()),
                    })
                }
                _ => continue,
            };
            if let Err(e) = res {
                errors.push(e.to_string());
            }
        }
        Self::finish(name, errors)
    }

    pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
        &self,
        payload: &E::Payload,
    ) -> Result<Option<R>, CoreError> {
        let Some(entries) = self.bus.snapshot(E::NAME) else {
            return Ok(None);
        };
        for h in entries.iter() {
            if !h.claim(&self.bus, E::NAME) {
                continue;
            }
            match &h.handler {
                Handler::Sync(f) => {
                    let opt = downcast_box::<Option<R>>(f(payload)?, E::NAME, "bail output")?;
                    if opt.is_some() {
                        return Ok(opt);
                    }
                }
                Handler::SyncVoid(f) => {
                    f(payload)?;
                    return Err(type_mismatch::<Option<R>>(E::NAME, "bail output"));
                }
                other => return Err(incompatible(E::NAME, other)),
            }
        }
        Ok(None)
    }

    pub fn cascade<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(
        &self,
        payload: &E::Payload,
        inner: F,
    ) -> Result<E::Output, CoreError> {
        let layers = self.bus.collect_layers(E::NAME, |h| match h {
            Handler::SyncCascade(f) => Some(Arc::clone(f)),
            _ => None,
        })?;
        fn run<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(
            idx: usize,
            layers: &[SyncCascadeFn],
            p: &E::Payload,
            inner: &mut Option<F>,
        ) -> Result<BoxAny, CoreError> {
            if let Some(layer) = layers.get(idx) {
                let mut called = false;
                let mut next = || {
                    if called {
                        return Err(CoreError::custom("cascade next() called multiple times"));
                    }
                    called = true;
                    run::<E, F>(idx + 1, layers, p, inner)
                };
                layer(p, &mut next)
            } else {
                let f = inner
                    .take()
                    .ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
                catch_sync(E::NAME, f)
            }
        }
        downcast_box::<E::Output>(
            run::<E, F>(0, &layers, payload, &mut Some(inner))?,
            E::NAME,
            "cascade output",
        )
    }

    pub async fn cascade_async<
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    >(
        &self,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError> {
        let layers: Arc<[AsyncCascadeFn]> = self
            .bus
            .collect_layers(E::NAME, |h| match h {
                Handler::AsyncCascade(f) => Some(Arc::clone(f)),
                _ => None,
            })?
            .into();
        let inner_cell = Arc::new(std::sync::Mutex::new(Some(inner)));
        fn build<
            E: EventKey<Mode = AsyncCascadeMode>,
            F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
        >(
            idx: usize,
            layers: Arc<[AsyncCascadeFn]>,
            p: ArcAny,
            inner: Arc<std::sync::Mutex<Option<F>>>,
        ) -> AsyncNext<BoxAny> {
            let called = Arc::new(AtomicBool::new(false));
            Arc::new(move || {
                let layers = Arc::clone(&layers);
                let p = Arc::clone(&p);
                let inner = Arc::clone(&inner);
                let called = Arc::clone(&called);
                Box::pin(async move {
                    if called.swap(true, Ordering::AcqRel) {
                        return Err(CoreError::custom("cascade next() called multiple times"));
                    }
                    if let Some(layer) = layers.get(idx).cloned() {
                        layer(Arc::clone(&p), build::<E, F>(idx + 1, layers, p, inner)).await
                    } else {
                        let f = lock(&inner)
                            .take()
                            .ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
                        catch_async_res(E::NAME, f)
                            .await
                            .map(|v| Box::new(v) as BoxAny)
                    }
                })
            })
        }
        let out = build::<E, F>(0, layers, payload as ArcAny, inner_cell)().await?;
        downcast_box::<E::Output>(out, E::NAME, "cascade output")
    }
}
