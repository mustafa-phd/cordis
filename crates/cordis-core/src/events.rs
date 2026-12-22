//! Typed, scoped event bus supporting sync, async, serial, bail, cascade, and raw modes.

use crate::context::{Context, ContextFilter};
use crate::error::{AggregateError, CoreError};
use crate::fiber::{AbortSignal, Disposable, EffectOutput};
use crate::lock::{lock, read, write};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
#[cfg(feature = "raw-events")]
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
    methods! {
        fn finish(&self) -> u64 => self.0;
        fn write_u64(&mut self, i: u64) => self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
        fn write_u128(&mut self, i: u128) => { self.write_u64(i as u64); self.write_u64((i >> 64) as u64); };
        fn write_usize(&mut self, i: usize) => self.write_u64(i as u64);
        fn write(&mut self, bytes: &[u8]) => { let (chunks, rem) = bytes.as_chunks::<8>(); for &c in chunks { self.write_u64(u64::from_ne_bytes(c)); } if !rem.is_empty() { let mut t = 0u64; for (i, &b) in rem.iter().enumerate() { t |= u64::from(b) << (i * 8); } self.write_u64(t); } };
    }
}
#[derive(Default, Clone, Copy)]
struct FastBuildHasher;
impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    methods! { fn build_hasher(&self) -> Self::Hasher => FastHasher(0); }
}
type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;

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
type SyncVoidFn = Arc<dyn Fn(&dyn Any) -> Result<(), CoreError> + Send + Sync>;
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
    fn catch_sync_void(name: &str, f: impl FnOnce() -> Result<(), CoreError>) -> Result<(), CoreError> => match std::panic::catch_unwind(AssertUnwindSafe(f)) { Ok(r) => r, Err(p) => Err(CoreError::from_panic(p, name)) };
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
    SyncVoid(SyncVoidFn),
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
    has_ctx_filter: bool,
    alive: AtomicBool,
    handler: Handler,
}
impl HookEntry {
    methods! {
        fn filter_ok(&self, src: &Context, src_filter: Option<&ContextFilter>) -> bool => self.global || ((!self.has_ctx_filter || self.ctx.filter_predicate().is_none_or(|p| p(src))) && src_filter.is_none_or(|p| p(&self.ctx)));
        fn claim_matched(&self, bus: &EventBus, name: &str, src: &Context, src_filter: Option<&ContextFilter>) -> bool => if !self.once { self.alive.load(Ordering::Acquire) && self.filter_ok(src, src_filter) } else if self.alive.load(Ordering::Acquire) && self.filter_ok(src, src_filter) && self.alive.swap(false, Ordering::AcqRel) { bus.remove(name, self.id); true } else { false };
        fn matches(&self, src: &Context, src_filter: Option<&ContextFilter>) -> bool => self.alive.load(Ordering::Acquire) && self.filter_ok(src, src_filter);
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
    buckets: RwLock<FastHashMap<String, Arc<[Arc<HookEntry>]>>>,
    #[cfg(feature = "raw-events")]
    codecs: RwLock<FastHashMap<String, CodecEntry>>,
}

impl EventBus {
    methods! {
        pub(crate) fn new() -> Self => Self { buckets: RwLock::new(FastHashMap::default()), #[cfg(feature = "raw-events")] codecs: RwLock::new(FastHashMap::default()) };
        fn snapshot(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> => read(&self.buckets).get(name).cloned();
        fn insert(&self, name: &str, entry: Arc<HookEntry>, prepend: bool) => { let mut b = write(&self.buckets); let mut v = b.get(name).map_or_else(Vec::new, |s| s.to_vec()); if prepend { v.insert(0, entry); } else { v.push(entry); } b.insert(name.to_owned(), Arc::from(v)); };
        fn remove(&self, name: &str, id: u64) => { let mut b = write(&self.buckets); if let Some(s) = b.get(name) { let v: Vec<_> = s.iter().filter(|h| h.id != id && h.alive.load(Ordering::Acquire)).cloned().collect(); if v.is_empty() { b.remove(name); } else { b.insert(name.to_owned(), Arc::from(v)); } } };
        #[cfg(feature = "raw-events")] fn cached[T: Clone](cache: &mut Option<T>, f: impl FnOnce() -> Option<Result<T, CoreError>>) -> Option<Result<T, CoreError>> => if let Some(v) = cache { Some(Ok(v.clone())) } else { match f()? { Ok(v) => { *cache = Some(v.clone()); Some(Ok(v)) } Err(e) => Some(Err(e)) } };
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
            Handler::Raw(f) => match EventBus::cached(enc, || {
                read(&self.codecs).get(name).map(|c| (c.encode)(_payload))
            }) {
                Some(r) => r.and_then(|b| f(b)),
                None => return,
            },
            other => Err(incompatible(name, other)),
        };
        if let Err(e) = res {
            errors.push(e.to_string());
        }
    }
    methods! {
        fn run_sync_or_fallback(&self, name: &str, h: &Handler, payload: &dyn Any, #[cfg(feature = "raw-events")] enc: &mut Option<Arc<[u8]>>, errors: &mut Vec<String>) => match h { Handler::SyncVoid(f) => if let Err(e) = f(payload) { errors.push(e.to_string()); }, Handler::Sync(f) => if let Err(e) = f(payload) { errors.push(e.to_string()); }, other => self.run_sync_fallback(name, other, payload, #[cfg(feature = "raw-events")] enc, errors) };
    }
    #[inline]
    pub(crate) fn emit_sync<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let Some(entries) = self.snapshot(E::NAME) else {
            return Ok(());
        };
        let src_filter = source.filter_predicate();
        let mut errors = Vec::new();
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in entries.iter() {
            if h.claim_matched(self, E::NAME, source, src_filter) {
                self.run_sync_or_fallback(
                    E::NAME,
                    &h.handler,
                    payload,
                    #[cfg(feature = "raw-events")]
                    &mut enc,
                    &mut errors,
                );
            }
        }
        EventEmitter::finish(E::NAME, errors)
    }
}

fn type_mismatch<T>(ev: &str, role: &str) -> CoreError {
    CoreError::custom(format!(
        "event \"{ev}\" {role} type mismatch: expected {}",
        std::any::type_name::<T>()
    ))
}
fn incompatible(ev: &str, h: &Handler) -> CoreError {
    let k = match h {
        Handler::SyncVoid(_) | Handler::Sync(_) => "sync",
        Handler::Async(_) => "async",
        Handler::SyncCascade(_) | Handler::AsyncCascade(_) => "cascade",
        #[cfg(feature = "raw-events")]
        Handler::Raw(_) => "raw",
    };
    CoreError::custom(format!("event \"{ev}\" has incompatible {k} listener"))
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
        pub fn emit[E: EventKey<Mode = SyncMode>](&self, payload: &E::Payload) -> Result<(), AggregateError> => self.bus.emit_sync::<E>(&self.ctx, payload);
        pub fn emit_with[E: EventKey<Mode = SyncMode>](&self, source: &Context, payload: &E::Payload) -> Result<(), AggregateError> => self.bus.emit_sync::<E>(source, payload);
        pub fn cascade[E: EventKey<Mode = CascadeMode>, F: FnOnce() -> Result<E::Output, CoreError>](&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError> => self.cascade_with_signal::<E, F>(payload, CascadeOptions::default(), inner);
        fn finish(name: &str, errors: Vec<String>) -> Result<(), AggregateError> => if errors.is_empty() { Ok(()) } else { Err(AggregateError::new(name, errors)) };
        fn reg_sync[E: EventKey, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static](&self, listener: F, options: EventOptions, once: bool) -> Result<Disposable, CoreError> where [E::Mode: SupportsSyncListener] => { let h = if TypeId::of::<E::Output>() == TypeId::of::<()>() { Handler::SyncVoid(Arc::new(move |p| catch_sync_void(E::NAME, || listener(p.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?).map(|_| ())))) } else { Handler::Sync(Arc::new(move |p| catch_sync(E::NAME, || listener(p.downcast_ref::<E::Payload>().ok_or_else(|| type_mismatch::<E::Payload>(E::NAME, "payload"))?)))) }; self.register(E::NAME, h, options, once) };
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
            has_ctx_filter: self.ctx.filter_predicate().is_some(),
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

    async fn emit_async_inner<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
        serial: bool,
    ) -> Result<(), AggregateError> {
        let Some(entries) = self.bus.snapshot(E::NAME) else {
            return Ok(());
        };
        let src_filter = self.ctx.filter_predicate();
        let (mut futs, mut errors): (Vec<BoxFuture<'static, Result<(), CoreError>>>, Vec<String>) =
            (Vec::new(), Vec::new());
        #[cfg(feature = "raw-events")]
        let mut enc = None;
        for h in entries.iter() {
            if !h.claim_matched(&self.bus, E::NAME, &self.ctx, src_filter) {
                continue;
            }
            match &h.handler {
                Handler::Async(f) if serial => {
                    if let Err(e) = f(Arc::clone(&payload) as ArcAny).await {
                        errors.push(e.to_string());
                    }
                }
                Handler::Async(f) => {
                    let fut = f(Arc::clone(&payload) as ArcAny);
                    futs.push(Box::pin(async move { fut.await.map(|_| ()) }));
                }
                Handler::SyncVoid(f) if !futs.is_empty() => {
                    let (f, p) = (Arc::clone(f), Arc::clone(&payload));
                    futs.push(Box::pin(async move { f(p.as_ref()) }));
                }
                Handler::Sync(f) if !futs.is_empty() => {
                    let (f, p) = (Arc::clone(f), Arc::clone(&payload));
                    futs.push(Box::pin(async move { f(p.as_ref()).map(|_| ()) }));
                }
                other => self.bus.run_sync_or_fallback(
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
        let Some(entries) = self.bus.snapshot(name) else {
            return Ok(());
        };
        let src_filter = self.ctx.filter_predicate();
        let (mut errors, mut dec) = (Vec::new(), None);
        for h in entries.iter() {
            if !h.claim_matched(&self.bus, name, &self.ctx, src_filter) {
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
        let src_filter = self.ctx.filter_predicate();
        for h in entries.iter() {
            if !h.claim_matched(&self.bus, E::NAME, &self.ctx, src_filter) {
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
                Handler::SyncVoid(f) => {
                    f(payload)?;
                    return Err(type_mismatch::<Option<R>>(E::NAME, "bail output"));
                }
                other => return Err(incompatible(E::NAME, other)),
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
        if let Some(entries) = self.bus.snapshot(E::NAME) {
            let src_filter = self.ctx.filter_predicate();
            for h in entries.iter().filter(|h| h.matches(&self.ctx, src_filter)) {
                match &h.handler {
                    Handler::SyncCascade(f) => layers.push(Arc::clone(f)),
                    other => return Err(incompatible(E::NAME, other)),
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
                return Err(CoreError::aborted());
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
        if let Some(entries) = self.bus.snapshot(E::NAME) {
            let src_filter = self.ctx.filter_predicate();
            for h in entries.iter().filter(|h| h.matches(&self.ctx, src_filter)) {
                match &h.handler {
                    Handler::AsyncCascade(f) => layer_vec.push(Arc::clone(f)),
                    other => return Err(incompatible(E::NAME, other)),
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
                        return Err(CoreError::aborted());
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
