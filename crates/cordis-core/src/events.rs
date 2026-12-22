//! Typed, scoped event bus supporting sync, async, serial, bail, cascade, and raw modes.

use crate::context::Context;
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{lock, read, write};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
#[cfg(feature = "raw-events")]
use serde::{Serialize, de::DeserializeOwned};
use std::any::Any;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

mod sealed {
    pub trait Sealed {}
}
pub trait EventMode: sealed::Sealed + 'static {}
pub trait SupportsSyncListener: EventMode {}

pub struct SyncMode;
pub struct AsyncMode;
pub struct CascadeMode;
pub struct AsyncCascadeMode;

macro_rules! impl_modes { ($($m:ty),+) => { $(impl sealed::Sealed for $m {} impl EventMode for $m {})+ }; }
impl_modes!(SyncMode, AsyncMode, CascadeMode, AsyncCascadeMode);
impl SupportsSyncListener for SyncMode {}
impl SupportsSyncListener for AsyncMode {}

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
    methods! {
        pub fn prepend() -> Self => Self { prepend: true, global: false };
        pub fn global() -> Self => Self { prepend: false, global: true };
    }
}

#[derive(Debug, Clone, Default)]
pub struct CascadeOptions {
    pub signal: Option<AbortSignal>,
}
impl CascadeOptions {
    methods! { pub fn with_signal(signal: AbortSignal) -> Self => Self { signal: Some(signal) }; }
}

type BoxAny = Box<dyn Any + Send>;
type ArcAny = Arc<dyn Any + Send + Sync>;
type AsyncNext<O> = Arc<dyn Fn() -> BoxFuture<'static, Result<O, CoreError>> + Send + Sync>;
type SyncNext<'a, O> = &'a mut dyn FnMut() -> Result<O, CoreError>;
type SyncFn = Arc<dyn Fn(&dyn Any) -> Result<BoxAny, CoreError> + Send + Sync>;
type AsyncFn = Arc<dyn Fn(ArcAny) -> BoxFuture<'static, Result<BoxAny, CoreError>> + Send + Sync>;
type SyncCascadeFn = Arc<
    dyn Fn(&dyn Any, Option<&AbortSignal>, SyncNext<'_, BoxAny>) -> Result<BoxAny, CoreError>
        + Send
        + Sync,
>;
type AsyncCascadeFn = Arc<
    dyn Fn(
            ArcAny,
            Option<AbortSignal>,
            AsyncNext<BoxAny>,
        ) -> BoxFuture<'static, Result<BoxAny, CoreError>>
        + Send
        + Sync,
>;
#[cfg(feature = "raw-events")]
type RawFn = Arc<dyn Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync>;

methods! {
    fn catch_sync[T: Send + 'static](name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<BoxAny, CoreError> => match std::panic::catch_unwind(AssertUnwindSafe(f)) { Ok(Ok(v)) => Ok(Box::new(v)), Ok(Err(e)) => Err(e), Err(p) => Err(CoreError::from_panic(p, name)) };
}

async fn catch_async<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> BoxFuture<'static, Result<T, CoreError>>,
) -> Result<BoxAny, CoreError> {
    let fut = std::panic::catch_unwind(AssertUnwindSafe(f))
        .map_err(|p| CoreError::from_panic(p, name))?;
    match AssertUnwindSafe(fut).catch_unwind().await {
        Ok(Ok(v)) => Ok(Box::new(v)),
        Ok(Err(e)) => Err(e),
        Err(p) => Err(CoreError::from_panic(p, name)),
    }
}

enum Handler {
    Sync(SyncFn),
    Async(AsyncFn),
    SyncCascade(SyncCascadeFn),
    AsyncCascade(AsyncCascadeFn),
    #[cfg(feature = "raw-events")]
    Raw(RawFn),
}

struct HookEntry {
    id: u64,
    ctx: Context,
    global: bool,
    once: bool,
    alive: AtomicBool,
    handler: Handler,
}
impl HookEntry {
    methods! {
        fn claim(&self) -> bool => if self.once { self.alive.swap(false, Ordering::AcqRel) } else { self.alive.load(Ordering::Acquire) };
        fn matches(&self, src: &Context) -> bool => self.alive.load(Ordering::Acquire) && (self.global || (self.ctx.filter_predicate().is_none_or(|p| p(src)) && src.filter_predicate().is_none_or(|p| p(&self.ctx))));
    }
}

#[cfg(feature = "raw-events")]
type EncodeFn = Arc<dyn Fn(&dyn Any) -> Result<Arc<[u8]>, CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
type DecodeFn = Arc<dyn Fn(&[u8]) -> Result<ArcAny, CoreError> + Send + Sync>;
#[cfg(feature = "raw-events")]
struct CodecEntry {
    encode: EncodeFn,
    decode: DecodeFn,
}

pub(crate) struct EventBus {
    buckets: RwLock<HashMap<String, Vec<Arc<HookEntry>>>>,
    #[cfg(feature = "raw-events")]
    codecs: RwLock<HashMap<String, CodecEntry>>,
}

impl EventBus {
    methods! {
        pub(crate) fn new() -> Self => Self { buckets: RwLock::new(HashMap::new()), #[cfg(feature = "raw-events")] codecs: RwLock::new(HashMap::new()) };
        fn insert(&self, name: &str, entry: Arc<HookEntry>, prepend: bool) => { let mut b = write(&self.buckets); let l = b.entry(name.to_owned()).or_default(); if prepend { l.insert(0, entry); } else { l.push(entry); } };
        fn remove(&self, name: &str, id: u64) => { let mut b = write(&self.buckets); if let Some(l) = b.get_mut(name) { l.retain(|h| h.id != id && h.alive.load(Ordering::Acquire)); if l.is_empty() { b.remove(name); } } };
        #[cfg(feature = "raw-events")] fn cached[T: Clone](cache: &mut Option<T>, f: impl FnOnce() -> Option<Result<T, CoreError>>) -> Option<Result<T, CoreError>> => if let Some(v) = cache { Some(Ok(v.clone())) } else { match f()? { Ok(v) => { *cache = Some(v.clone()); Some(Ok(v)) } Err(e) => Some(Err(e)) } };
    }
    fn claim_entry(&self, name: &str, h: &HookEntry) -> bool {
        let ok = h.claim();
        if ok && h.once {
            self.remove(name, h.id);
        }
        ok
    }
    fn matched(&self, name: &str, src: &Context) -> Vec<Arc<HookEntry>> {
        read(&self.buckets)
            .get(name)
            .map(|v| v.iter().filter(|h| h.matches(src)).cloned().collect())
            .unwrap_or_default()
    }
}

fn type_mismatch<T>(ev: &str, role: &str) -> CoreError {
    CoreError::custom(format!(
        "event \"{ev}\" {role} type mismatch: expected {}",
        std::any::type_name::<T>()
    ))
}

fn handler_kind(h: &Handler) -> &'static str {
    match h {
        Handler::Sync(_) => "sync",
        Handler::Async(_) => "async",
        Handler::SyncCascade(_) | Handler::AsyncCascade(_) => "cascade",
        #[cfg(feature = "raw-events")]
        Handler::Raw(_) => "raw",
    }
}

#[derive(Clone)]
pub struct EventEmitter {
    ctx: Context,
    bus: Arc<EventBus>,
}

impl EventEmitter {
    methods! {
        pub(crate) fn new(ctx: Context, bus: Arc<EventBus>) -> Self => Self { ctx, bus };
        pub fn for_context(&self, ctx: &Context) -> Self => Self { ctx: ctx.clone(), bus: Arc::clone(&self.bus) };
        pub fn has_hooks(&self, name: &str) -> bool => read(&self.bus.buckets).get(name).is_some_and(|v| v.iter().any(|h| h.alive.load(Ordering::Acquire)));
        pub fn listener_count(&self, name: &str) -> usize => read(&self.bus.buckets).get(name).map_or(0, |v| v.iter().filter(|h| h.alive.load(Ordering::Acquire)).count());
        pub fn on[E: EventKey, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> where [E::Mode: SupportsSyncListener] => self.reg_sync::<E, F>(l, o, false);
        pub fn once[E: EventKey, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> where [E::Mode: SupportsSyncListener] => self.reg_sync::<E, F>(l, o, true);
        pub fn on_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> => self.reg_async::<E, F>(l, o, false);
        pub fn once_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> => self.reg_async::<E, F>(l, o, true);
        pub fn on_cascade[E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> => self.on_cascade_with_signal::<E, _>(move |p, _, n| l(p, n), o);
        pub fn on_cascade_async[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, l: F, o: EventOptions) -> Result<Disposable, CoreError> => self.on_cascade_async_with_signal::<E, _>(move |p, _, n| l(p, n), o);
        #[cfg(feature = "raw-events")] pub fn has_codec(&self, name: &str) -> bool => read(&self.bus.codecs).contains_key(name);
        #[cfg(feature = "raw-events")] pub fn on_raw[F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static](&self, name: &str, l: F, o: EventOptions) -> Result<Disposable, CoreError> => { let lbl = name.to_owned(); self.register(name, Handler::Raw(Arc::new(move |b| std::panic::catch_unwind(AssertUnwindSafe(|| l(b))).unwrap_or_else(|p| Err(CoreError::from_panic(p, &lbl))))), o, false) };
        pub fn emit[E: EventKey<Mode = SyncMode>](&self, payload: &E::Payload) -> Result<(), AggregateError> => self.emit_with::<E>(&self.ctx, payload);
        pub fn cascade[E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>](&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> => self.cascade_with_signal::<E, F>(payload, CascadeOptions::default(), inner);
        fn finish(name: &str, errors: Vec<String>) -> Result<(), AggregateError> => if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) };
        fn reg_sync[E: EventKey, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions, once: bool) -> Result<Disposable, CoreError> where [E::Mode: SupportsSyncListener] => self.register(E::NAME, Handler::Sync(Arc::new(move |p| catch_sync(E::NAME, || listener(p.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?)))), options, once);
        fn reg_async[E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, listener: F, options: EventOptions, once: bool) -> Result<Disposable, CoreError> => { let l = Arc::new(listener); self.register(E::NAME, Handler::Async(Arc::new(move |payload| { let l = Arc::clone(&l); Box::pin(async move { let p = payload.downcast::<E::Payload>().map_err(|_| type_mismatch::<E::Payload>(E::NAME, "payload"))?; catch_async(E::NAME, || l(p)).await }) })), options, once) };
        pub fn on_cascade_with_signal[E: EventKey<Mode = CascadeMode>, F: Fn(&E::Payload, Option<&AbortSignal>, SyncNext<'_, E::Output>) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> => self.register(E::NAME, Handler::SyncCascade(Arc::new(move |payload, sig, next| { let p = payload.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?; let mut tn = || next()?.downcast::<E::Output>().map(|b| *b).map_err(|_| type_mismatch::<E::Output>(E::NAME, "cascade output")); catch_sync(E::NAME, || listener(p, sig, &mut tn)) })), options, false);
        pub fn on_cascade_async_with_signal[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, Option<AbortSignal>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> => { let l = Arc::new(listener); self.register(E::NAME, Handler::AsyncCascade(Arc::new(move |payload, sig, next| { let l = Arc::clone(&l); Box::pin(async move { let p = payload.downcast::<E::Payload>().map_err(|_| type_mismatch::<E::Payload>(E::NAME, "cascade payload"))?; let tn: AsyncNext<E::Output> = Arc::new(move || { let n = Arc::clone(&next); Box::pin(async move { n().await?.downcast::<E::Output>().map(|b| *b).map_err(|_| type_mismatch::<E::Output>(E::NAME, "cascade output")) }) }); catch_async(E::NAME, || l(p, sig, tn)).await }) })), options, false) };
    }

    fn register(
        &self,
        name: &str,
        handler: Handler,
        options: EventOptions,
        once: bool,
    ) -> Result<Disposable, CoreError> {
        let (owner, bus, id) = (
            self.ctx.use_site(),
            Arc::clone(&self.bus),
            NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
        );
        let entry = Arc::new(HookEntry {
            id,
            ctx: self.ctx.clone(),
            global: options.global,
            once,
            alive: AtomicBool::new(true),
            handler,
        });
        let (name_owned, label) = (name.to_owned(), format!("on({name})"));
        owner.fiber().effect_in_context(
            &owner,
            move || {
                bus.insert(&name_owned, Arc::clone(&entry), options.prepend);
                let (bus_d, name_d, entry_d) =
                    (Arc::clone(&bus), name_owned.clone(), Arc::clone(&entry));
                Ok(EffectOutput::sync(move || {
                    entry_d.alive.store(false, Ordering::Release);
                    bus_d.remove(&name_d, id);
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
                    crate::codec::encode_postcard(
                        p.downcast_ref::<E::Payload>()
                            .ok_or_else(|| CoreError::custom("codec mismatch"))?,
                    )
                    .map(Arc::from)
                    .map_err(|e| CoreError::custom(e.to_string()))
                }),
                decode: Arc::new(|b| {
                    Ok(Arc::new(
                        crate::codec::decode_postcard::<E::Payload>(b)
                            .map_err(|e| CoreError::custom(e.to_string()))?,
                    ) as ArcAny)
                }),
            },
        );
    }

    fn run_sync_or_raw(
        &self,
        name: &str,
        h: &Handler,
        payload: &dyn Any,
        #[cfg(feature = "raw-events")] enc: &mut Option<Arc<[u8]>>,
        errors: &mut Vec<String>,
    ) {
        let res = match h {
            Handler::Sync(f) => f(payload).map(|_| ()),
            #[cfg(feature = "raw-events")]
            Handler::Raw(f) => match EventBus::cached(enc, || {
                read(&self.bus.codecs)
                    .get(name)
                    .map(|c| (c.encode)(payload))
            }) {
                Some(r) => r.and_then(|b| f(b)),
                None => return,
            },
            other => Err(CoreError::custom(format!(
                "event \"{name}\" has incompatible {} listener",
                handler_kind(other)
            ))),
        };
        if let Err(e) = res {
            errors.push(e.to_string());
        }
    }

    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let mut errors = Vec::new();
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in self.bus.matched(E::NAME, source) {
            if !self.bus.claim_entry(E::NAME, &h) {
                continue;
            }
            self.run_sync_or_raw(
                E::NAME,
                &h.handler,
                payload,
                #[cfg(feature = "raw-events")]
                &mut enc,
                &mut errors,
            );
        }
        Self::finish(E::NAME, errors)
    }

    async fn emit_async_inner<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
        serial: bool,
    ) -> Result<(), AggregateError> {
        let (mut futs, mut errors): (
            Vec<BoxFuture<'static, Result<BoxAny, CoreError>>>,
            Vec<String>,
        ) = (Vec::new(), Vec::new());
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in self.bus.matched(E::NAME, &self.ctx) {
            if !self.bus.claim_entry(E::NAME, &h) {
                continue;
            }
            match &h.handler {
                Handler::Async(f) if serial => {
                    if let Err(e) = f(Arc::clone(&payload) as ArcAny).await {
                        errors.push(e.to_string());
                    }
                }
                Handler::Async(f) => futs.push(f(Arc::clone(&payload) as ArcAny)),
                Handler::Sync(f) if !futs.is_empty() => {
                    let (f, p) = (Arc::clone(f), Arc::clone(&payload));
                    futs.push(Box::pin(async move { f(p.as_ref()) }));
                }
                other => self.run_sync_or_raw(
                    E::NAME,
                    other,
                    payload.as_ref(),
                    #[cfg(feature = "raw-events")]
                    &mut enc,
                    &mut errors,
                ),
            }
        }
        for res in futures_util::future::join_all(futs).await {
            if let Err(e) = res {
                errors.push(e.to_string());
            }
        }
        Self::finish(E::NAME, errors)
    }

    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_inner::<E>(payload, false).await
    }
    pub async fn emit_serial<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_inner::<E>(payload, true).await
    }

    #[cfg(feature = "raw-events")]
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        let (mut errors, mut dec) = (Vec::new(), None);
        for h in self.bus.matched(name, &self.ctx) {
            if !self.bus.claim_entry(name, &h) {
                continue;
            }
            let res = match &h.handler {
                Handler::Raw(f) => f(Arc::clone(&payload)),
                Handler::Sync(f) => match EventBus::cached(&mut dec, || {
                    read(&self.bus.codecs)
                        .get(name)
                        .map(|c| (c.decode)(&payload))
                }) {
                    Some(r) => r.and_then(|v| f(v.as_ref()).map(|_| ())),
                    None => continue,
                },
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
        for h in self.bus.matched(E::NAME, &self.ctx) {
            if !self.bus.claim_entry(E::NAME, &h) {
                continue;
            }
            match &h.handler {
                Handler::Sync(f) => {
                    let opt = f(payload)?
                        .downcast::<Option<R>>()
                        .map(|b| *b)
                        .map_err(|_| type_mismatch::<Option<R>>(E::NAME, "bail output"))?;
                    if opt.is_some() {
                        return Ok(opt);
                    }
                }
                other => {
                    return Err(CoreError::custom(format!(
                        "event \"{}\" has incompatible {} listener",
                        E::NAME,
                        handler_kind(other)
                    )));
                }
            }
        }
        Ok(None)
    }

    pub fn cascade_with_signal<
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    >(
        &self,
        payload: &E::Payload,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError> {
        let mut layers = Vec::new();
        for h in self.bus.matched(E::NAME, &self.ctx) {
            match &h.handler {
                Handler::SyncCascade(f) => layers.push(Arc::clone(f)),
                other => {
                    return Err(CoreError::custom(format!(
                        "event \"{}\" has incompatible {} listener",
                        E::NAME,
                        handler_kind(other)
                    )));
                }
            }
        }
        let mut inner_opt = Some(inner);
        fn run<E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>>(
            idx: usize,
            layers: &[SyncCascadeFn],
            p: &E::Payload,
            sig: Option<&AbortSignal>,
            inner: &mut Option<F>,
        ) -> Result<BoxAny, CoreError> {
            if sig.is_some_and(AbortSignal::is_aborted) {
                return Err(CoreError::Aborted);
            }
            if let Some(layer) = layers.get(idx) {
                let mut called = false;
                let mut next = || {
                    if called {
                        return Err(CoreError::custom("cascade next() called multiple times"));
                    }
                    called = true;
                    run::<E, F>(idx + 1, layers, p, sig, inner)
                };
                layer(p, sig, &mut next)
            } else {
                catch_sync(
                    E::NAME,
                    inner
                        .take()
                        .ok_or_else(|| CoreError::custom("cascade inner already consumed"))?,
                )
            }
        }
        run::<E, F>(0, &layers, payload, options.signal.as_ref(), &mut inner_opt)?
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }

    pub async fn cascade_async<
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    >(
        &self,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError> {
        self.cascade_async_with_signal::<E, F>(payload, CascadeOptions::default(), inner)
            .await
    }
    pub async fn cascade_async_with_signal<
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    >(
        &self,
        payload: Arc<E::Payload>,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError> {
        let mut layer_vec = Vec::new();
        for h in self.bus.matched(E::NAME, &self.ctx) {
            match &h.handler {
                Handler::AsyncCascade(f) => layer_vec.push(Arc::clone(f)),
                other => {
                    return Err(CoreError::custom(format!(
                        "event \"{}\" has incompatible {} listener",
                        E::NAME,
                        handler_kind(other)
                    )));
                }
            }
        }
        let layers: Arc<[AsyncCascadeFn]> = layer_vec.into();
        let inner_cell = Arc::new(std::sync::Mutex::new(Some(inner)));
        fn build<
            E: EventKey<Mode = AsyncCascadeMode>,
            F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
        >(
            idx: usize,
            layers: Arc<[AsyncCascadeFn]>,
            p: ArcAny,
            sig: Option<AbortSignal>,
            inner: Arc<std::sync::Mutex<Option<F>>>,
        ) -> AsyncNext<BoxAny> {
            let called = Arc::new(AtomicBool::new(false));
            Arc::new(move || {
                let (layers, p, sig, inner, called) = (
                    Arc::clone(&layers),
                    Arc::clone(&p),
                    sig.clone(),
                    Arc::clone(&inner),
                    Arc::clone(&called),
                );
                Box::pin(async move {
                    if called.swap(true, Ordering::AcqRel) {
                        return Err(CoreError::custom("cascade next() called multiple times"));
                    }
                    if sig.as_ref().is_some_and(AbortSignal::is_aborted) {
                        return Err(CoreError::Aborted);
                    }
                    if let Some(layer) = layers.get(idx).cloned() {
                        layer(
                            Arc::clone(&p),
                            sig.clone(),
                            build::<E, F>(idx + 1, layers, p, sig, inner),
                        )
                        .await
                    } else {
                        let f = lock(&inner)
                            .take()
                            .ok_or_else(|| CoreError::custom("cascade inner already consumed"))?;
                        catch_async(E::NAME, f).await
                    }
                })
            })
        }
        build::<E, F>(0, layers, payload as ArcAny, options.signal, inner_cell)()
            .await?
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }
}
