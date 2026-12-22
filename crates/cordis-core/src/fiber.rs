//! Cooperative abort signaling, effect disposal trees, task scheduler, and component lifecycle `Fiber`.

use crate::component::{
    ComponentRuntime, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent, StatusChange, StatusEvent,
};
use crate::context::{Context, RealmId, RootState};
use crate::error::{CoreError, CoreErrorKind, FiberError, FiberErrorCode, UpdateSupersededError};
use crate::events::{AsyncCascadeMode, EventBus, EventEmitter, EventKey, EventOptions};
use crate::lock::{lock, read, write};
use crate::service::ServiceImpl;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type AnyArc = Arc<dyn Any + Send + Sync>;
type DisposeStackItem = (
    Arc<EffectEntry>,
    Option<DisposerFn>,
    Option<Weak<FiberInner>>,
    bool,
);
type UpdateSlot = Arc<Mutex<(Option<Result<(), CoreError>>, Option<Waker>)>>;
static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(crate) fn push_waker_dedup(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|w| w.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

// ============================================================================
// Abort Signaling
// ============================================================================

type AbortListener = Box<dyn FnOnce(&str) + Send>;
struct AbortInner {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
    listeners: Mutex<HashMap<u64, AbortListener>>,
    wakers: Mutex<Vec<Waker>>,
}
impl AbortInner {
    methods! {
        fn new(aborted: bool) -> Arc<Self> => Arc::new(Self { aborted: AtomicBool::new(aborted), reason: Mutex::new(None), listeners: Mutex::new(HashMap::new()), wakers: Mutex::new(Vec::new()) });
        fn resolved_reason(&self) -> String => lock(&self.reason).clone().unwrap_or_else(|| "aborted".to_owned());
        fn poll_aborted(&self, cx: &mut TaskContext<'_>) -> bool => if self.aborted.load(Ordering::SeqCst) { true } else { push_waker_dedup(&mut lock(&self.wakers), cx.waker()); self.aborted.load(Ordering::SeqCst) };
    }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
    inner: Option<Weak<AbortInner>>,
    id: u64,
}
impl_debug_fmt!(AbortSubscription, |self, f| f
    .debug_struct("AbortSubscription")
    .field("active", &self.inner.is_some())
    .field("id", &self.id)
    .finish());
impl AbortSubscription {
    methods! { pub fn detach(mut self) => self.inner = None; }
}
impl Drop for AbortSubscription {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take().and_then(|w| w.upgrade()) {
            drop(lock(&inner.listeners).remove(&self.id));
        }
    }
}

#[derive(Clone)]
pub struct AbortSignal {
    inner: Arc<AbortInner>,
}
impl_debug_fmt!(AbortSignal, |self, f| f
    .debug_struct("AbortSignal")
    .field("aborted", &self.is_aborted())
    .finish());
impl AbortSignal {
    methods! {
        pub(crate) fn new() -> Self => Self { inner: AbortInner::new(false) };
        pub(crate) fn already_aborted() -> Self => Self { inner: AbortInner::new(true) };
        pub fn is_aborted(&self) -> bool => self.inner.aborted.load(Ordering::SeqCst);
        pub fn reason(&self) -> Option<String> => lock(&self.inner.reason).clone();
        pub fn listener_count(&self) -> usize => lock(&self.inner.listeners).len();
        pub fn ptr_eq(&self, other: &Self) -> bool => Arc::ptr_eq(&self.inner, &other.inner);
        pub fn on_abort_scoped[F: FnOnce() + Send + 'static](&self, l: F) -> AbortSubscription => self.register(Box::new(move |_| l()));
        pub fn on_abort_with_reason_scoped[F: FnOnce(&str) + Send + 'static](&self, l: F) -> AbortSubscription => self.register(Box::new(l));
        pub fn on_abort[F: FnOnce() + Send + 'static](&self, l: F) => self.on_abort_scoped(l).detach();
        pub fn on_abort_with_reason[F: FnOnce(&str) + Send + 'static](&self, l: F) => self.on_abort_with_reason_scoped(l).detach();
        pub fn aborted(&self) -> AbortedFuture => AbortedFuture { inner: Arc::clone(&self.inner) };
        pub fn aborted_with_reason(&self) -> AbortedReasonFuture => AbortedReasonFuture { inner: Arc::clone(&self.inner) };
        pub(crate) fn trigger(&self) => self.trigger_with_reason(None);
        fn register(&self, listener: AbortListener) -> AbortSubscription => { if self.is_aborted() { listener(&self.inner.resolved_reason()); return AbortSubscription { inner: None, id: 0 }; } let mut slot = Some(listener); let sub = { let mut map = lock(&self.inner.listeners); if !self.is_aborted() { let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed); map.insert(id, slot.take().unwrap()); AbortSubscription { inner: Some(Arc::downgrade(&self.inner)), id } } else { AbortSubscription { inner: None, id: 0 } } }; if let Some(l) = slot { l(&self.inner.resolved_reason()); } sub };
        pub(crate) fn trigger_with_reason(&self, reason: Option<String>) => { let resolved = { let mut rg = lock(&self.inner.reason); if self.inner.aborted.swap(true, Ordering::SeqCst) { return; } match reason { Some(r) => { *rg = Some(r.clone()); r } None => "aborted".to_owned() } }; let listeners: Vec<_> = lock(&self.inner.listeners).drain().map(|(_, v)| v).collect(); let wakers = std::mem::take(&mut *lock(&self.inner.wakers)); for l in listeners { let _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&resolved))); } for w in wakers { w.wake(); } };
    }
}

#[derive(Clone, Debug)]
pub struct AbortController {
    signal: AbortSignal,
}
impl_default_new!(AbortController);
impl AbortController {
    methods! {
        pub fn new() -> Self => Self { signal: AbortSignal::new() };
        pub fn signal(&self) -> AbortSignal => self.signal.clone();
        pub fn is_aborted(&self) -> bool => self.signal.is_aborted();
        pub fn abort(&self) => self.signal.trigger();
        pub fn abort_with_reason(&self, r: impl Into<String>) => self.signal.trigger_with_reason(Some(r.into()));
    }
}

macro_rules! abort_future {
    ($($name:ident => $out:ty, |$i:ident| $val:expr);+ $(;)?) => {
        $(
            pub struct $name { inner: Arc<AbortInner> }
            impl Future for $name {
                type Output = $out;
                fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<$out> {
                    let $i = &self.inner;
                    if $i.poll_aborted(cx) { Poll::Ready($val) } else { Poll::Pending }
                }
            }
        )+
    };
}
abort_future! {
    AbortedFuture => (), |_i| ();
    AbortedReasonFuture => String, |i| i.resolved_reason();
}

// ============================================================================
// Disposable & Effect Trees
// ============================================================================

pub enum DisposerFn {
    Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
    Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}

#[derive(Default)]
pub enum EffectOutput {
    #[default]
    None,
    Disposer(DisposerFn),
    Children(Vec<Disposable>),
}
impl EffectOutput {
    methods! {
        pub fn sync[F: FnOnce() -> Result<(), CoreError> + Send + 'static](f: F) -> Self => Self::Disposer(DisposerFn::Sync(Box::new(f)));
        pub fn async_disposer[F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static](f: F) -> Self => Self::Disposer(DisposerFn::Async(Box::new(f)));
        pub fn children(ds: Vec<Disposable>) -> Self => Self::Children(ds);
    }
}
macro_rules! impl_effect_from {
    () => {
        impl From<()> for EffectOutput {
            fn from(_: ()) -> Self {
                Self::None
            }
        }
        impl From<Disposable> for EffectOutput {
            fn from(d: Disposable) -> Self {
                Self::Children(vec![d])
            }
        }
        impl From<Vec<Disposable>> for EffectOutput {
            fn from(ds: Vec<Disposable>) -> Self {
                Self::Children(ds)
            }
        }
    };
}
impl_effect_from!();

methods! {
    fn catch_sync_disposer(f: Box<dyn FnOnce() -> Result<(), CoreError> + Send>) -> Result<(), CoreError> => std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, "sync disposer")));
}

struct EffectState {
    children: Vec<Arc<EffectEntry>>,
    disposer: Option<DisposerFn>,
    owner_fiber: Option<Weak<FiberInner>>,
}
pub(crate) struct EffectEntry {
    id: u64,
    label: Option<String>,
    has_async_subtree: bool,
    disposed: AtomicBool,
    state: Mutex<EffectState>,
}

impl EffectEntry {
    methods! {
        fn new(label: Option<String>, has_async_subtree: bool, children: Vec<Arc<EffectEntry>>, disposer: Option<DisposerFn>, owner_fiber: Option<Weak<FiberInner>>) -> Arc<Self> => Arc::new(Self { id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed), label, has_async_subtree, disposed: AtomicBool::new(false), state: Mutex::new(EffectState { children, disposer, owner_fiber }) });
        fn has_async_disposer(&self) -> bool => self.has_async_subtree && !self.disposed.load(Ordering::SeqCst) && { let s = lock(&self.state); matches!(s.disposer, Some(DisposerFn::Async(_))) || { let mut stack = s.children.clone(); drop(s); let mut found = false; while let Some(c) = stack.pop() { if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) { continue; } let cs = lock(&c.state); if matches!(cs.disposer, Some(DisposerFn::Async(_))) { found = true; break; } stack.extend(cs.children.iter().cloned()); } found } };
        fn take_parts(&self) -> (Vec<Arc<EffectEntry>>, Option<DisposerFn>, Option<Weak<FiberInner>>) => { let mut s = lock(&self.state); (std::mem::take(&mut s.children), s.disposer.take(), s.owner_fiber.take()) };
        fn finish_dispose(&self, owner: Option<Weak<FiberInner>>, err: Option<CoreError>) -> Result<(), CoreError> => { if let Some(inner) = owner.and_then(|w| w.upgrade()) { inner.remove_disposable(self.id); } err.map_or(Ok(()), Err) };
    }
    fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
        if self.disposed.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.has_async_disposer() {
            return Err(FiberError::new(FiberErrorCode::AsyncDisposalRequired).into());
        }
        let mut stack: Vec<DisposeStackItem> = vec![(Arc::clone(self), None, None, false)];
        let mut err = None;
        while let Some((node, disposer, owner, expanded)) = stack.pop() {
            if expanded {
                if let Some(DisposerFn::Sync(f)) = disposer
                    && let Err(e) = catch_sync_disposer(f)
                {
                    err.get_or_insert(e);
                }
                if let Some(inner) = owner.and_then(|w| w.upgrade()) {
                    inner.remove_disposable(node.id);
                }
                continue;
            }
            if node.disposed.swap(true, Ordering::SeqCst) {
                continue;
            }
            let (children, d, o) = node.take_parts();
            stack.push((node, d, o, true));
            for c in children {
                stack.push((c, None, None, false));
            }
        }
        err.map_or(Ok(()), Err)
    }
    fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let (children, disposer, owner) = self.take_parts();
            let mut err = None;
            for c in children.into_iter().rev() {
                if let Err(e) = c.dispose_async().await {
                    err.get_or_insert(e);
                }
            }
            if let Some(d) = disposer {
                let res = match d {
                    DisposerFn::Sync(f) => catch_sync_disposer(f),
                    DisposerFn::Async(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(fut) => AssertUnwindSafe(fut)
                            .catch_unwind()
                            .await
                            .unwrap_or_else(|p| Err(CoreError::from_panic(p, "async disposer"))),
                        Err(p) => Err(CoreError::from_panic(p, "async disposer")),
                    },
                };
                if let Err(e) = res {
                    err.get_or_insert(e);
                }
            }
            self.finish_dispose(owner, err)
        })
    }
}

#[derive(Clone)]
pub struct Disposable {
    entry: Arc<EffectEntry>,
    root: Arc<RootState>,
}
impl Disposable {
    methods! {
        pub fn id(&self) -> u64 => self.entry.id;
        pub fn dispose_sync(&self) -> Result<(), CoreError> => self.entry.dispose_sync_only();
        pub fn dispose(&self) -> ScheduledFuture<Result<(), CoreError>> => ScheduledFuture { fut: Arc::clone(&self.entry).dispose_async(), root: Arc::clone(&self.root) };
    }
}
impl_debug_fmt!(Disposable, |self, f| f
    .debug_struct("Disposable")
    .field("id", &self.entry.id)
    .field("label", &self.entry.label)
    .finish());

pub struct ScheduledFuture<T> {
    fut: BoxFuture<'static, T>,
    root: Arc<RootState>,
}
impl<T> Future for ScheduledFuture<T> {
    type Output = T;
    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<T> {
        self.root.scheduler.poll_pending(cx);
        let res = self.fut.as_mut().poll(cx);
        self.root.scheduler.poll_pending(cx);
        res
    }
}

// ============================================================================
// Cooperative Scheduler & Timeout
// ============================================================================

pub trait Spawner: Send + Sync + 'static {
    fn spawn(&self, fut: BoxFuture<'static, ()>);
}
#[derive(Default)]
struct SchedulerInner {
    tasks: Vec<BoxFuture<'static, ()>>,
    waiters: Vec<Waker>,
}

#[derive(Clone)]
pub(crate) struct Scheduler {
    spawner: Option<Arc<dyn Spawner>>,
    inner: Arc<Mutex<SchedulerInner>>,
}
impl Scheduler {
    methods! {
        pub(crate) fn new(spawner: Option<Arc<dyn Spawner>>) -> Self => Self { spawner, inner: Arc::new(Mutex::new(SchedulerInner::default())) };
        pub(crate) fn wake_all(&self) => for w in std::mem::take(&mut lock(&self.inner).waiters) { w.wake(); };
        pub(crate) fn tick(&self) -> TickFuture => TickFuture { scheduler: self.clone(), yielded: false };
        pub(crate) fn flush(&self) -> FlushFuture => FlushFuture { scheduler: self.clone() };
        pub(crate) fn spawn(&self, fut: BoxFuture<'static, ()>) => { if let Some(s) = &self.spawner { s.spawn(fut); return; } let waiters = { let mut i = lock(&self.inner); i.tasks.push(fut); std::mem::take(&mut i.waiters) }; for w in waiters { w.wake(); } };
        pub(crate) fn poll_pending(&self, cx: &mut TaskContext<'_>) -> bool => { if self.spawner.is_some() { return false; } let mut made = false; loop { let batch = { let mut i = lock(&self.inner); if i.tasks.is_empty() { break; } std::mem::take(&mut i.tasks) }; let (mut pending, mut prog) = (Vec::new(), false); for mut task in batch { match std::panic::catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) { Ok(Poll::Pending) => pending.push(task), _ => { prog = true; made = true; } } } let has_new = { let mut i = lock(&self.inner); let newly = std::mem::take(&mut i.tasks); let h = !newly.is_empty(); i.tasks = pending; i.tasks.extend(newly); h }; if !prog && !has_new { break; } } made };
    }
}

pub struct TickFuture {
    scheduler: Scheduler,
    yielded: bool,
}
impl Future for TickFuture {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        self.scheduler.poll_pending(cx);
        if !self.yielded {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

pub struct FlushFuture {
    scheduler: Scheduler,
}
impl Future for FlushFuture {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        self.scheduler.poll_pending(cx);
        let mut i = lock(&self.scheduler.inner);
        if i.tasks.is_empty() {
            Poll::Ready(())
        } else {
            push_waker_dedup(&mut i.waiters, cx.waker());
            Poll::Pending
        }
    }
}

pub(crate) async fn run_with_deadline<F: Future>(
    duration: Option<Duration>,
    sleep: Option<&SleepFn>,
    fut: F,
) -> Result<F::Output, Duration> {
    let Some(dur) = duration.filter(|d| !d.is_zero()) else {
        return Ok(fut.await);
    };
    if let Some(sleep_fn) = sleep {
        let (mut fut, mut timer) = (std::pin::pin!(fut), sleep_fn(dur));
        futures_util::future::poll_fn(|cx| {
            if let Poll::Ready(out) = fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(out));
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(dur));
            }
            Poll::Pending
        })
        .await
    } else {
        #[cfg(not(target_arch = "wasm32"))]
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::time::timeout(dur, fut).await.map_err(|_| dur);
        }
        Ok(fut.await)
    }
}

// ============================================================================
// Fiber Types & Lifecycle
// ============================================================================

pub struct FiberUpdateEvent;
impl EventKey for FiberUpdateEvent {
    const NAME: &'static str = "update";
    type Mode = AsyncCascadeMode;
    type Payload = AnyArc;
    type Output = ();
}

pub type ValidateFn =
    Arc<dyn Fn(AnyArc) -> BoxFuture<'static, Result<AnyArc, CoreError>> + Send + Sync>;
pub type FiberConfigHook = Arc<
    dyn Fn(Fiber, AnyArc, ValidateFn) -> BoxFuture<'static, Result<AnyArc, CoreError>>
        + Send
        + Sync,
>;
pub type FiberCommitHook = Arc<dyn Fn(&Fiber, &AnyArc) + Send + Sync>;
pub type FiberDisposeHook = Arc<dyn Fn(&Fiber) + Send + Sync>;
pub type SleepFn = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

#[derive(Clone, Default)]
pub struct FiberOptions {
    pub config: Option<FiberConfigHook>,
    pub commit: Option<FiberCommitHook>,
    pub dispose: Option<FiberDisposeHook>,
    pub apply_timeout: Option<Duration>,
    pub dispose_timeout: Option<Duration>,
    pub sleep: Option<SleepFn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    Pending,
    Loading,
    Active,
    Failed,
    Disposed,
    Unloading,
    Updating,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
    Pending { missing: Vec<String> },
    Loading,
    Active,
    Failed { reason: String },
    Disposed,
    Unloading,
    Updating,
}
impl FiberSnapshot {
    pub fn state(&self) -> FiberState {
        match self {
            Self::Pending { .. } => FiberState::Pending,
            Self::Loading => FiberState::Loading,
            Self::Active => FiberState::Active,
            Self::Failed { .. } => FiberState::Failed,
            Self::Disposed => FiberState::Disposed,
            Self::Unloading => FiberState::Unloading,
            Self::Updating => FiberState::Updating,
        }
    }
}

struct PendingUpdate {
    id: u64,
    ready: Option<AnyArc>,
    superseded: bool,
    waker: Option<Waker>,
}

struct FiberData {
    state: FiberState,
    generation: u64,
    disposed: bool,
    inertia: bool,
    needs_reeval: bool,
    config_validated: bool,
    config: AnyArc,
    inject: Inject,
    runtime: Option<Arc<ComponentRuntime>>,
    parent: Option<Context>,
    parent_disposer: Option<Disposable>,
    ctx: Option<Context>,
    signal: Option<AbortSignal>,
    failure: Option<CoreError>,
    disposables: Vec<Arc<EffectEntry>>,
    provisions: Vec<Arc<ServiceImpl>>,
    dependencies: Vec<Arc<ServiceImpl>>,
    optional_ids: Vec<(String, Option<u64>)>,
    active_tasks: usize,
    settle_waiters: Vec<Waker>,
    task_waiters: Vec<Waker>,
    pending_updates: Vec<PendingUpdate>,
    next_update_id: u64,
}
impl FiberData {
    methods! {
        fn new(state: FiberState, generation: u64, config: AnyArc, inject: Inject, runtime: Option<Arc<ComponentRuntime>>, parent: Option<Context>) -> Self => Self { state, generation, disposed: false, inertia: false, needs_reeval: false, config_validated: false, config, inject, runtime, parent, parent_disposer: None, ctx: None, signal: None, failure: None, disposables: Vec::new(), provisions: Vec::new(), dependencies: Vec::new(), optional_ids: Vec::new(), active_tasks: 0, settle_waiters: Vec::new(), task_waiters: Vec::new(), pending_updates: Vec::new(), next_update_id: 0 };
        fn is_running(&self) -> bool => !self.disposed && matches!(self.state, FiberState::Loading | FiberState::Active | FiberState::Updating);
    }
}

pub(crate) struct FiberInner {
    id: u64,
    is_root: bool,
    root: Arc<RootState>,
    options: FiberOptions,
    events: Arc<EventBus>,
    data: RwLock<FiberData>,
}
impl FiberInner {
    fn remove_disposable(&self, id: u64) {
        write(&self.data).disposables.retain(|e| e.id != id);
    }
}

#[derive(Clone)]
pub struct Fiber {
    pub(crate) inner: Arc<FiberInner>,
}
impl_debug_fmt!(Fiber, |self, f| f
    .debug_struct("Fiber")
    .field("id", &self.id())
    .field("name", &self.name())
    .field("state", &self.state())
    .finish());
impl PartialEq for Fiber {
    fn eq(&self, other: &Self) -> bool {
        self.inner.id == other.inner.id
    }
}
impl Eq for Fiber {}

impl Fiber {
    methods! {
        pub(crate) fn new_root(root: Arc<RootState>) -> Self => Self { inner: Arc::new(FiberInner { id: 0, is_root: true, root, options: FiberOptions::default(), events: Arc::new(EventBus::new()), data: RwLock::new(FiberData::new(FiberState::Active, 1, Arc::new(()), Inject::empty(), None, None)) }) };
        pub(crate) fn new_child(parent: Context, runtime: Arc<ComponentRuntime>, config: AnyArc, inject: Inject, options: FiberOptions) -> Self => { let f = Self { inner: Arc::new(FiberInner { id: NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed), is_root: false, root: parent.root_state_arc(), options, events: Arc::new(EventBus::new()), data: RwLock::new(FiberData::new(FiberState::Pending, 0, config, inject, Some(runtime), Some(parent.clone()))) }) }; write(&f.inner.data).ctx = Some(parent.child_for_fiber(f.clone(), 0)); f };
        pub fn id(&self) -> u64 => self.inner.id;
        pub fn is_root(&self) -> bool => self.inner.is_root;
        pub fn name(&self) -> String => if self.inner.is_root { "root".to_owned() } else { read(&self.inner.data).runtime.as_ref().and_then(|r| r.name().map(str::to_owned)).unwrap_or_else(|| format!("fiber#{}", self.inner.id)) };
        pub fn parent(&self) -> Option<Context> => read(&self.inner.data).parent.clone();
        pub fn runtime(&self) -> Option<Arc<ComponentRuntime>> => read(&self.inner.data).runtime.clone();
        pub fn config(&self) -> AnyArc => Arc::clone(&read(&self.inner.data).config);
        pub fn inject(&self) -> Inject => read(&self.inner.data).inject.clone();
        pub fn state(&self) -> FiberState => read(&self.inner.data).state;
        pub fn has_inertia(&self) -> bool => read(&self.inner.data).inertia;
        pub fn generation(&self) -> u64 => read(&self.inner.data).generation;
        pub fn is_running(&self) -> bool => read(&self.inner.data).is_running();
        pub fn is_ready(&self) -> bool => self.state() == FiberState::Active;
        pub fn ctx(&self) -> Context => { let d = read(&self.inner.data); if let Some(c) = &d.ctx { c.clone() } else if let Some(p) = &d.parent { p.child_for_fiber(self.clone(), d.generation) } else { Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone()) } };
        pub fn events(&self) -> EventEmitter => EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events));
        pub fn settle(&self) -> SettleFuture => SettleFuture { fiber: self.clone() };
        pub fn signal(&self) -> AbortSignal => { let mut d = write(&self.inner.data); if !d.is_running() { AbortSignal::already_aborted() } else { d.signal.get_or_insert_with(AbortSignal::new).clone() } };
        pub fn effect[F: FnOnce() -> Result<EffectOutput, CoreError>](&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> => self.effect_in_context(&self.ctx(), setup, label);
        pub fn leak(&self, disposable: &Disposable) => { let _ = lock(&disposable.entry.state).owner_fiber.take(); self.inner.remove_disposable(disposable.id()); };
        pub fn on_update[F: Fn(AnyArc, Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static](&self, l: F) -> Result<Disposable, CoreError> => self.events().on_cascade_async::<FiberUpdateEvent, _>(move |p, next| l(Arc::clone(&*p), next), EventOptions::default());
        pub(crate) fn base_scope(&self) -> Context => self.ctx();
        pub(crate) fn registered_services_snapshot(&self) -> Vec<(String, RealmId)> => self.inner.root.services.registered_snapshot();
        pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> => read(&self.inner.data).provisions.iter().map(|p| (p.name.clone(), p.isolate)).collect();
        pub(crate) fn bound_dependency(&self, name: &str, realm: Option<RealmId>) -> Option<Arc<ServiceImpl>> => read(&self.inner.data).dependencies.iter().find(|d| d.name == name && realm.is_none_or(|r| d.isolate == r)).cloned();
        pub(crate) fn set_parent_disposer(&self, d: Disposable) => write(&self.inner.data).parent_disposer = Some(d);
        pub(crate) fn inject_metadata[M: Clone + Send + Sync + 'static](&self, name: &str) -> Option<M> => read(&self.inner.data).inject.get_metadata::<M>(name);
        pub(crate) fn add_provision(&self, imp: Arc<ServiceImpl>) => write(&self.inner.data).provisions.push(imp);
        pub(crate) fn remove_provision(&self, id: u64, _: &str, _: RealmId) => write(&self.inner.data).provisions.retain(|p| p.id != id);
        pub(crate) fn has_provision_in_realm(&self, name: &str, realm: Option<RealmId>) -> bool => realm.is_some_and(|r| read(&self.inner.data).provisions.iter().any(|p| p.name == name && p.isolate == r));
        pub(crate) fn pending_missing(&self) -> Option<Vec<String>> => (self.state() == FiberState::Pending).then(|| self.missing_required()).filter(|m| !m.is_empty());
        pub(crate) fn missing_required(&self) -> Vec<String> => { let base = self.ctx(); let mut m: Vec<String> = read(&self.inner.data).inject.required_names().into_iter().filter(|d| self.inner.root.services.resolve_impl(&base, d).is_none()).collect(); m.sort(); m };
        fn timeout_err(&self, phase: &str, d: Duration) -> CoreError => FiberError::timeout_with_details(Some(self.name()), phase, u64::try_from(d.as_millis()).unwrap_or(u64::MAX), None).into();
        fn resolved_timeout(&self, is_apply: bool) -> (Option<Duration>, Option<SleepFn>) => { let cfg = read(&self.inner.root.timeouts); (if is_apply { self.inner.options.apply_timeout.or(cfg.apply_timeout) } else { self.inner.options.dispose_timeout.or(cfg.dispose_timeout) }, self.inner.options.sleep.clone().or_else(|| cfg.sleep.clone())) };
        fn wake_settle(&self) => { for w in std::mem::take(&mut write(&self.inner.data).settle_waiters) { w.wake(); } self.inner.root.scheduler.wake_all(); };
        fn annotate_err(&self, err: CoreError) -> CoreError => match err.kind() { CoreErrorKind::Custom(m) if !m.contains(" (at ") => CoreError::custom(format!("{m} (at {})", self.name())), _ => err };
        pub fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> => { let d = read(&self.inner.data); if d.disposed { Err(FiberError::new(FiberErrorCode::Disposed)) } else if !d.is_running() { Err(FiberError::new(FiberErrorCode::NotRunning)) } else if !self.is_root() && d.generation != generation { Err(FiberError::stale_context(d.generation, generation)) } else { Ok(()) } };
        pub fn snapshot(&self) -> FiberSnapshot => { let (state, reason) = { let d = read(&self.inner.data); (d.state, d.failure.as_ref().map(ToString::to_string)) }; match state { FiberState::Pending => FiberSnapshot::Pending { missing: self.missing_required() }, FiberState::Loading => FiberSnapshot::Loading, FiberState::Active => FiberSnapshot::Active, FiberState::Failed => FiberSnapshot::Failed { reason: reason.unwrap_or_else(|| "fiber failed".to_owned()) }, FiberState::Disposed => FiberSnapshot::Disposed, FiberState::Unloading => FiberSnapshot::Unloading, FiberState::Updating => FiberSnapshot::Updating } };
        fn set_state(&self, new_state: FiberState) => { let old_state = { let mut d = write(&self.inner.data); if d.state == new_state { return; } std::mem::replace(&mut d.state, new_state) }; let _ = self.inner.root.components.events_for(&self.ctx()).emit::<StatusEvent>(&StatusChange { fiber: self.clone(), old_state }); };
        pub(crate) fn report_error(&self, err: CoreError) => { let err = self.annotate_err(err); let emitter = self.inner.root.components.events_for(&self.ctx()); if emitter.has_hooks(ErrorEvent::NAME) { if let Err(le) = emitter.emit::<ErrorEvent>(&FiberErrorReport { fiber: self.clone(), error: err.clone() }) { eprintln!("[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})", self.name(), self.id()); } } else { eprintln!("[cordis] error in {} (fiber #{}): {err}", self.name(), self.id()); } };
        pub(crate) fn trigger_reevaluate(&self) => { if self.inner.is_root { return; } let spawn = { let mut d = write(&self.inner.data); if d.disposed { false } else if d.inertia { d.needs_reeval = true; false } else { d.inertia = true; true } }; if spawn { let f = self.clone(); self.inner.root.scheduler.spawn(Box::pin(async move { f.drive_lifecycle().await })); } };
        pub fn set_inject(&self, inject: impl Into<Inject>) -> Result<(), FiberError> => { if read(&self.inner.data).disposed { return Err(FiberError::new(FiberErrorCode::Disposed)); } let inject = inject.into(); if !self.is_root() { self.inner.root.components.validate_set_inject(self, &inject)?; } write(&self.inner.data).inject = inject; self.trigger_reevaluate(); Ok(()) };
        pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) => { if let Some(old_rt) = write(&self.inner.data).runtime.replace(Arc::clone(&runtime)) && old_rt.id() != runtime.id() { old_rt.remove_fiber(self.id()); runtime.add_fiber(self.clone()); } write(&self.inner.data).inject = inject; let _ = self.inner.root.components.events_for(&self.ctx()).emit::<ReplaceEvent>(self); let _ = self.restart(); };
    }

    pub(crate) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(
        &self,
        ctx: &Context,
        setup: F,
        label: Option<&str>,
    ) -> Result<Disposable, CoreError> {
        self.assert_running_generation(ctx.generation())?;
        let output = std::panic::catch_unwind(AssertUnwindSafe(setup))
            .map_err(|p| CoreError::from_panic(p, label.unwrap_or("effect")))??;
        let (children, disposer, has_async) = match output {
            EffectOutput::None => (Vec::new(), None, false),
            EffectOutput::Disposer(d) => {
                let a = matches!(d, DisposerFn::Async(_));
                (Vec::new(), Some(d), a)
            }
            EffectOutput::Children(ds) => {
                let a = ds.iter().any(|d| d.entry.has_async_subtree);
                let entries = ds
                    .into_iter()
                    .map(|d| {
                        let _ = lock(&d.entry.state).owner_fiber.take();
                        d.entry
                    })
                    .collect();
                (entries, None, a)
            }
        };
        let entry = EffectEntry::new(
            label.map(str::to_owned),
            has_async,
            children,
            disposer,
            Some(Arc::downgrade(&self.inner)),
        );
        {
            let mut d = write(&self.inner.data);
            if d.is_running() && (self.is_root() || d.generation == ctx.generation()) {
                d.disposables.push(Arc::clone(&entry));
            } else {
                let cur = d.generation;
                drop(d);
                let _ = entry.dispose_sync_only();
                return Err(FiberError::stale_context(cur, ctx.generation()).into());
            }
        }
        Ok(Disposable {
            entry,
            root: Arc::clone(&self.inner.root),
        })
    }

    pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(
        &self,
        fut: Fut,
    ) -> Result<BoxFuture<'static, T>, FiberError> {
        {
            let mut d = write(&self.inner.data);
            if d.state == FiberState::Disposed {
                return Err(FiberError::new(FiberErrorCode::Disposed));
            }
            if !d.is_running() {
                return Err(FiberError::new(FiberErrorCode::NotRunning));
            }
            d.active_tasks += 1;
        }
        let fiber = self.clone();
        Ok(Box::pin(async move {
            struct Guard(Fiber);
            impl Drop for Guard {
                fn drop(&mut self) {
                    let ws = {
                        let mut d = write(&self.0.inner.data);
                        d.active_tasks = d.active_tasks.saturating_sub(1);
                        if d.active_tasks == 0 {
                            std::mem::take(&mut d.task_waiters)
                        } else {
                            Vec::new()
                        }
                    };
                    for w in ws {
                        w.wake();
                    }
                    self.0.inner.root.scheduler.wake_all();
                }
            }
            let _g = Guard(fiber);
            fut.await
        }))
    }

    async fn cleanup_effects_and_deps(&self) -> Result<(), CoreError> {
        let (signal, disposables, provisions) = {
            let mut d = write(&self.inner.data);
            (
                d.signal.take(),
                std::mem::take(&mut d.disposables),
                std::mem::take(&mut d.provisions),
            )
        };
        if let Some(sig) = signal {
            sig.trigger();
        }
        let (dur, sleep) = self.resolved_timeout(false);
        futures_util::future::poll_fn(|cx| {
            let mut d = write(&self.inner.data);
            if d.active_tasks == 0 {
                Poll::Ready(())
            } else {
                push_waker_dedup(&mut d.task_waiters, cx.waker());
                Poll::Pending
            }
        })
        .await;
        for imp in &provisions {
            self.inner.root.services.unregister_impl(imp);
        }
        for imp in &provisions {
            if imp.has_dependents() {
                imp.wait_until_released().await;
            }
        }
        let mut err = None;
        for entry in disposables.into_iter().rev() {
            let res = run_with_deadline(dur, sleep.as_ref(), entry.dispose_async())
                .await
                .unwrap_or_else(|d| Err(self.timeout_err("dispose", d)));
            if let Err(e) = res {
                err.get_or_insert(e);
            }
        }
        let deps = {
            let mut d = write(&self.inner.data);
            d.optional_ids.clear();
            std::mem::take(&mut d.dependencies)
        };
        for dep in deps {
            dep.remove_dependent(self.id());
        }
        for imp in &provisions {
            self.inner
                .root
                .services
                .wake_contenders_if_vacant(&imp.name, imp.isolate);
        }
        if let Some(hook) = &self.inner.options.dispose {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(self)));
        }
        err.map_or(Ok(()), Err)
    }

    async fn finish_disposed(&self) {
        self.set_state(FiberState::Unloading);
        if let Err(e) = self.cleanup_effects_and_deps().await {
            self.report_error(e);
        }
        let (name, declared) = (
            self.name(),
            self.runtime()
                .map(|r| r.provide().to_vec())
                .unwrap_or_default(),
        );
        self.set_state(FiberState::Disposed);
        let rt_id = {
            let mut d = write(&self.inner.data);
            d.inertia = false;
            for u in &mut d.pending_updates {
                if let Some(w) = u.waker.take() {
                    w.wake();
                }
            }
            if !self.is_root() {
                d.config = Arc::new(());
                d.ctx = None;
                d.failure = None;
                d.runtime.take().map(|r| {
                    r.remove_fiber(self.id());
                    r.id()
                })
            } else {
                None
            }
        };
        if !self.is_root() {
            self.inner
                .root
                .components
                .record_disposed(self.id(), name, declared, rt_id);
        }
        self.wake_settle();
    }

    async fn drive_lifecycle(&self) {
        loop {
            write(&self.inner.data).needs_reeval = false;
            if read(&self.inner.data).disposed {
                self.finish_disposed().await;
                return;
            }
            let base = self.ctx();
            let (reqs, opts) = {
                let d = read(&self.inner.data);
                (d.inject.required_names(), d.inject.optional_names())
            };
            let resolved: Option<Vec<_>> = reqs
                .iter()
                .map(|dep| self.inner.root.services.resolve_impl(&base, dep))
                .collect();
            let opt_resolved: Vec<(String, Option<Arc<ServiceImpl>>)> = opts
                .into_iter()
                .map(|dep| {
                    let r = self.inner.root.services.resolve_impl(&base, &dep);
                    (dep, r)
                })
                .collect();
            let cur_state = self.state();
            match resolved {
                None => {
                    if matches!(
                        cur_state,
                        FiberState::Active | FiberState::Loading | FiberState::Updating
                    ) {
                        self.set_state(FiberState::Unloading);
                        if let Err(e) = self.cleanup_effects_and_deps().await {
                            self.report_error(e);
                        }
                    }
                    if !read(&self.inner.data).disposed {
                        self.set_state(FiberState::Pending);
                    }
                }
                Some(res) if cur_state == FiberState::Pending => {
                    self.run_apply(res, opt_resolved).await
                }
                Some(res) if cur_state == FiberState::Active => {
                    let opt_ids: Vec<(String, Option<u64>)> = opt_resolved
                        .iter()
                        .map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id)))
                        .collect();
                    let changed = {
                        let d = read(&self.inner.data);
                        let req_changed = res
                            .iter()
                            .any(|r| !d.dependencies.iter().any(|c| c.id == r.id));
                        req_changed || d.optional_ids != opt_ids
                    };
                    if changed {
                        self.set_state(FiberState::Unloading);
                        if let Err(e) = self.cleanup_effects_and_deps().await {
                            self.fail_with(e).await;
                        } else if !read(&self.inner.data).disposed {
                            self.set_state(FiberState::Pending);
                            write(&self.inner.data).needs_reeval = true;
                        }
                    } else {
                        let keep: Vec<u64> = res
                            .iter()
                            .map(|i| i.id)
                            .chain(
                                opt_resolved
                                    .iter()
                                    .filter_map(|(_, o)| o.as_ref().map(|i| i.id)),
                            )
                            .collect();
                        let dropped: Vec<Arc<ServiceImpl>> = {
                            let mut d = write(&self.inner.data);
                            let (kept, drop_v): (Vec<_>, Vec<_>) = d
                                .dependencies
                                .drain(..)
                                .partition(|dep| keep.contains(&dep.id));
                            d.dependencies = kept;
                            drop_v
                        };
                        for dep in dropped {
                            dep.remove_dependent(self.id());
                        }
                    }
                }
                _ => {}
            }
            let again = {
                let mut d = write(&self.inner.data);
                if d.needs_reeval || (d.disposed && d.state != FiberState::Disposed) {
                    true
                } else {
                    d.inertia = false;
                    false
                }
            };
            if !again {
                self.wake_settle();
                return;
            }
        }
    }

    async fn run_apply(
        &self,
        mut resolved: Vec<Arc<ServiceImpl>>,
        opt_resolved: Vec<(String, Option<Arc<ServiceImpl>>)>,
    ) {
        let (run_ctx, config, config_validated, runtime) = {
            let mut d = write(&self.inner.data);
            if d.disposed {
                return;
            }
            d.generation += 1;
            let parent = d.parent.clone().unwrap_or_else(|| self.ctx());
            let run_ctx = parent.child_for_fiber(self.clone(), d.generation);
            d.ctx = Some(run_ctx.clone());
            d.signal = Some(AbortSignal::new());
            d.failure = None;
            d.optional_ids = opt_resolved
                .iter()
                .map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id)))
                .collect();
            for (_, o) in opt_resolved {
                if let Some(imp) = o {
                    resolved.push(imp);
                }
            }
            for dep in &resolved {
                dep.add_dependent(self.clone());
            }
            d.dependencies = resolved;
            let cv = std::mem::take(&mut d.config_validated);
            (run_ctx, Arc::clone(&d.config), cv, d.runtime.clone())
        };
        self.set_state(FiberState::Loading);
        let Some(rt) = runtime else {
            self.set_state(FiberState::Active);
            return;
        };
        let validated = if config_validated {
            config
        } else {
            match self.validate_config(config, &rt).await {
                Ok(cfg) => {
                    write(&self.inner.data).config = Arc::clone(&cfg);
                    cfg
                }
                Err(err) => {
                    self.fail_with(err).await;
                    return;
                }
            }
        };
        let (dur, sleep) = self.resolved_timeout(true);
        let (exec, exec_ctx) = (rt.executor(), run_ctx.clone());
        let exec_fut = async move {
            match std::panic::catch_unwind(AssertUnwindSafe(|| exec(exec_ctx, validated))) {
                Ok(f) => AssertUnwindSafe(f)
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|p| Err(CoreError::from_panic(p, "component apply"))),
                Err(p) => Err(CoreError::from_panic(p, "component apply")),
            }
        };
        match run_with_deadline(dur, sleep.as_ref(), exec_fut)
            .await
            .unwrap_or_else(|d| Err(self.timeout_err("apply", d)))
        {
            Ok(output) => {
                if !matches!(output, EffectOutput::None)
                    && let Err(e) =
                        self.effect_in_context(&run_ctx, || Ok(output), Some("component"))
                {
                    self.fail_with(e).await;
                    return;
                }
                let missing_provs: Vec<String> = rt
                    .provide()
                    .iter()
                    .filter(|p| !self.live_provisions().iter().any(|(n, _)| n == *p))
                    .cloned()
                    .collect();
                if !missing_provs.is_empty() {
                    self.fail_with(CoreError::custom(format!(
                        "component `{}` did not provide declared service(s): {}",
                        self.name(),
                        missing_provs.join(", ")
                    )))
                    .await;
                    return;
                }
                let ok = {
                    let d = read(&self.inner.data);
                    !d.disposed && !d.needs_reeval
                };
                if ok {
                    self.set_state(FiberState::Active);
                }
            }
            Err(err) => self.fail_with(err).await,
        }
    }

    async fn validate_config(
        &self,
        raw: AnyArc,
        rt: &ComponentRuntime,
    ) -> Result<AnyArc, CoreError> {
        let v = rt.validator();
        let vf: ValidateFn = Arc::new(move |cfg| {
            let v = v.clone();
            Box::pin(async move {
                match v {
                    Some(f) => f(cfg).await,
                    None => Ok(cfg),
                }
            })
        });
        match &self.inner.options.config {
            Some(hook) => hook(self.clone(), raw, vf).await,
            None => vf(raw).await,
        }
    }

    async fn fail_with(&self, err: CoreError) {
        let _ = self.cleanup_effects_and_deps().await;
        if read(&self.inner.data).disposed {
            return;
        }
        let err = self.annotate_err(err);
        write(&self.inner.data).failure = Some(err.clone());
        self.set_state(FiberState::Failed);
        self.report_error(err);
    }

    pub async fn await_active(&self) -> Result<(), CoreError> {
        match self.settle().await {
            FiberSnapshot::Active => Ok(()),
            FiberSnapshot::Failed { reason } => Err(read(&self.inner.data)
                .failure
                .clone()
                .unwrap_or_else(|| CoreError::custom(reason))),
            FiberSnapshot::Pending { missing } => Err(CoreError::from(
                match crate::diagnostics::collect_pending_diagnostic(
                    &self.inner.root.components,
                    self,
                ) {
                    Some(d) => FiberError::pending_with_details(
                        Some(d.name),
                        d.missing,
                        d.suggestions,
                        d.cycle,
                    ),
                    None => FiberError::pending(missing),
                },
            )),
            FiberSnapshot::Disposed => Err(FiberError::new(FiberErrorCode::Disposed).into()),
            _ => Err(FiberError::new(FiberErrorCode::NotRunning).into()),
        }
    }

    pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
        let fiber = self.clone();
        Box::pin(async move {
            if fiber.is_root() {
                fiber.restart()?;
                fiber.settle().await;
                return Ok(());
            }
            let disp = write(&fiber.inner.data).parent_disposer.take();
            if let Some(d) = disp {
                d.dispose().await?;
            } else {
                fiber.mark_disposed_and_cleanup().await;
            }
            fiber.settle().await;
            Ok(())
        })
    }

    pub(crate) async fn mark_disposed_and_cleanup(&self) {
        {
            let mut d = write(&self.inner.data);
            if d.disposed {
                return;
            }
            d.disposed = true;
        }
        self.finish_disposed().await;
    }

    pub fn restart(&self) -> Result<(), FiberError> {
        if read(&self.inner.data).disposed {
            return Err(FiberError::new(FiberErrorCode::Disposed));
        }
        let fiber = self.clone();
        {
            let mut d = write(&self.inner.data);
            (d.failure, d.inertia, d.needs_reeval) = (None, true, true);
        }
        self.inner.root.scheduler.spawn(Box::pin(async move {
            if !fiber.is_root() {
                fiber.set_state(FiberState::Unloading);
            }
            let cleanup_res = fiber.cleanup_effects_and_deps().await;
            if fiber.is_root() {
                if let Err(e) = cleanup_res {
                    fiber.report_error(e);
                }
                let mut d = write(&fiber.inner.data);
                d.generation += 1;
                d.inertia = false;
                drop(d);
                fiber.wake_settle();
            } else if read(&fiber.inner.data).disposed {
                fiber.set_state(FiberState::Disposed);
                write(&fiber.inner.data).inertia = false;
                fiber.wake_settle();
            } else if let Err(e) = cleanup_res {
                fiber.fail_with(e).await;
                write(&fiber.inner.data).inertia = false;
                fiber.wake_settle();
            } else {
                fiber.set_state(FiberState::Pending);
                fiber.drive_lifecycle().await;
            }
        }));
        Ok(())
    }

    pub fn update(&self, config: AnyArc) -> ScheduledFuture<Result<(), CoreError>> {
        let fiber = self.clone();
        let entry_id = {
            let mut d = write(&fiber.inner.data);
            if d.disposed {
                None
            } else {
                d.next_update_id += 1;
                let id = d.next_update_id;
                d.pending_updates.push(PendingUpdate {
                    id,
                    ready: None,
                    superseded: false,
                    waker: None,
                });
                Some(id)
            }
        };
        let slot: UpdateSlot = Arc::new(Mutex::new((None, None)));
        if let Some(id) = entry_id {
            let (f_bg, s_bg) = (fiber.clone(), Arc::clone(&slot));
            self.inner.root.scheduler.spawn(Box::pin(async move {
                let res = f_bg.run_update(id, config).await;
                let mut g = lock(&s_bg);
                g.0 = Some(res);
                if let Some(w) = g.1.take() {
                    w.wake();
                }
            }));
        } else {
            lock(&slot).0 = Some(Err(FiberError::new(FiberErrorCode::Disposed).into()));
        }
        let fut = Box::pin(futures_util::future::poll_fn(move |cx| {
            let mut g = lock(&slot);
            if let Some(res) = g.0.take() {
                Poll::Ready(res)
            } else {
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }));
        ScheduledFuture {
            fut,
            root: Arc::clone(&self.inner.root),
        }
    }

    async fn run_update(&self, id: u64, config: AnyArc) -> Result<(), CoreError> {
        let mut val_fut = Box::pin(async {
            match self.runtime() {
                Some(rt) => self.validate_config(config, &rt).await,
                None => Ok(config),
            }
        });
        let validated = futures_util::future::poll_fn(|cx| {
            {
                let mut d = write(&self.inner.data);
                if let Some(pos) = d.pending_updates.iter().position(|u| u.id == id) {
                    if d.pending_updates[pos].superseded {
                        d.pending_updates.remove(pos);
                        return Poll::Ready(Err(UpdateSupersededError::new().into()));
                    }
                    d.pending_updates[pos].waker = Some(cx.waker().clone());
                } else {
                    return Poll::Ready(Err(UpdateSupersededError::new().into()));
                }
            }
            val_fut.as_mut().poll(cx)
        })
        .await;
        let validated = match validated {
            Ok(v) => v,
            Err(e) => {
                let mut d = write(&self.inner.data);
                d.pending_updates.retain(|u| u.id != id);
                if let Some(tail) = d.pending_updates.last_mut()
                    && tail.ready.is_some()
                    && let Some(w) = tail.waker.take()
                {
                    w.wake();
                }
                return Err(e);
            }
        };
        {
            let mut d = write(&self.inner.data);
            if let Some(u) = d.pending_updates.iter_mut().find(|u| u.id == id) {
                u.ready = Some(validated);
            }
        }
        let to_commit = futures_util::future::poll_fn(|cx| {
            let mut d = write(&self.inner.data);
            if d.disposed {
                d.pending_updates.retain(|u| u.id != id);
                return Poll::Ready(Err(CoreError::from(FiberError::new(
                    FiberErrorCode::Disposed,
                ))));
            }
            let Some(pos) = d.pending_updates.iter().position(|u| u.id == id) else {
                return Poll::Ready(Err(UpdateSupersededError::new().into()));
            };
            if d.pending_updates[pos].superseded {
                d.pending_updates.remove(pos);
                return Poll::Ready(Err(UpdateSupersededError::new().into()));
            }
            if pos + 1 == d.pending_updates.len() {
                let cfg = d.pending_updates[pos].ready.take().unwrap();
                for earlier in &mut d.pending_updates[..pos] {
                    earlier.superseded = true;
                    if let Some(w) = earlier.waker.take() {
                        w.wake();
                    }
                }
                d.pending_updates.remove(pos);
                Poll::Ready(Ok(cfg))
            } else {
                d.pending_updates[pos].waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await?;
        if let Some(hook) = &self.inner.options.commit {
            hook(self, &to_commit);
        }
        if self.state() == FiberState::Active && self.events().has_hooks(FiberUpdateEvent::NAME) {
            self.set_state(FiberState::Updating);
            let (f_in, cfg_in) = (self.clone(), Arc::clone(&to_commit));
            let restarted = Arc::new(AtomicBool::new(false));
            let r_in = Arc::clone(&restarted);
            let res = self
                .events()
                .cascade_async::<FiberUpdateEvent, _>(Arc::new(Arc::clone(&to_commit)), move || {
                    let (f_in, cfg_in, r_in) =
                        (f_in.clone(), Arc::clone(&cfg_in), Arc::clone(&r_in));
                    Box::pin(async move {
                        r_in.store(true, Ordering::SeqCst);
                        {
                            let mut d = write(&f_in.inner.data);
                            d.config = cfg_in;
                            d.config_validated = true;
                        }
                        f_in.restart()?;
                        f_in.settle().await;
                        Ok(())
                    })
                })
                .await;
            if !restarted.load(Ordering::SeqCst) {
                write(&self.inner.data).config = to_commit;
                if !read(&self.inner.data).disposed {
                    self.set_state(FiberState::Active);
                }
            }
            res?;
        } else {
            {
                let mut d = write(&self.inner.data);
                d.config = to_commit;
                d.config_validated = true;
            }
            self.restart()?;
            self.settle().await;
        }
        Ok(())
    }
}

pub struct SettleFuture {
    fiber: Fiber,
}
impl Future for SettleFuture {
    type Output = FiberSnapshot;
    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<FiberSnapshot> {
        self.fiber.inner.root.scheduler.poll_pending(cx);
        let mut d = write(&self.fiber.inner.data);
        if !d.inertia {
            drop(d);
            Poll::Ready(self.fiber.snapshot())
        } else {
            push_waker_dedup(&mut d.settle_waiters, cx.waker());
            Poll::Pending
        }
    }
}
