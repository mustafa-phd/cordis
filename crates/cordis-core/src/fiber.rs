//! Cooperative abort signaling, effect disposal trees, task scheduler, and component lifecycle `Fiber`.

use crate::catch_async_res;
use crate::chain::{Chain, Key};
use crate::component::{ComponentRuntime, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
use crate::context::{Context, RealmId, RootState};
use crate::error::{CoreError, CoreErrorKind, FiberError, FiberErrorCode};
use crate::events::{AsyncCascadeMode, EventBus, EventEmitter, EventKey, EventOptions};
use crate::fast_hash::FastHashMap;
use crate::lock::{lock, read, write};
use crate::service::ServiceImpl;
use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type AnyArc = Arc<dyn Any + Send + Sync>;
type DisposeStackItem = (
    Arc<EffectEntry>,
    Option<DisposerFn>,
    Option<Weak<FiberInner>>,
    Option<Key>,
    bool,
);
type UpdateSlot = Arc<Mutex<(Option<Result<(), CoreError>>, Option<Waker>)>>;
type AbortListener = Box<dyn FnOnce(&str) + Send>;

static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static ACTIVE_APPLY_FIBERS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

fn is_fiber_applying(fiber_id: u64) -> bool {
    ACTIVE_APPLY_FIBERS
        .try_with(|s| s.borrow().contains(&fiber_id))
        .unwrap_or(false)
}

struct ActiveApplyGuard {
    _not_send: PhantomData<*const ()>,
}

impl Drop for ActiveApplyGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_APPLY_FIBERS.try_with(|s| {
            s.borrow_mut().pop();
        });
    }
}

struct WithActiveApply<Fut> {
    fiber_id: u64,
    inner: Pin<Box<Fut>>,
}

impl<Fut> WithActiveApply<Fut> {
    fn new(fiber_id: u64, fut: Fut) -> Self {
        Self {
            fiber_id,
            inner: Box::pin(fut),
        }
    }
}

impl<Fut: Future> Future for WithActiveApply<Fut> {
    type Output = Fut::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _ = ACTIVE_APPLY_FIBERS.try_with(|s| s.borrow_mut().push(this.fiber_id));
        let _guard = ActiveApplyGuard {
            _not_send: PhantomData,
        };
        this.inner.as_mut().poll(cx)
    }
}

pub(crate) fn push_waker_dedup(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|w| w.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

fn catch_sync_disposer(
    f: Box<dyn FnOnce() -> Result<(), CoreError> + Send>,
) -> Result<(), CoreError> {
    std::panic::catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|p| Err(CoreError::from_panic(p, "sync disposer")))
}

struct AbortInner {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
    listeners: Mutex<HashMap<u64, AbortListener>>,
    wakers: Mutex<Vec<Waker>>,
}

impl AbortInner {
    fn new(aborted: bool) -> Arc<Self> {
        Arc::new(Self {
            aborted: AtomicBool::new(aborted),
            reason: Mutex::new(None),
            listeners: Mutex::new(HashMap::new()),
            wakers: Mutex::new(Vec::new()),
        })
    }

    fn resolved_reason(&self) -> String {
        lock(&self.reason)
            .clone()
            .unwrap_or_else(|| "aborted".to_owned())
    }

    fn poll_aborted(&self, cx: &mut TaskContext<'_>) -> bool {
        if self.aborted.load(Ordering::SeqCst) {
            true
        } else {
            push_waker_dedup(&mut lock(&self.wakers), cx.waker());
            self.aborted.load(Ordering::SeqCst)
        }
    }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
    inner: Option<Weak<AbortInner>>,
    id: u64,
}

impl std::fmt::Debug for AbortSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSubscription")
            .field("active", &self.inner.is_some())
            .field("id", &self.id)
            .finish()
    }
}

impl AbortSubscription {
    pub fn detach(mut self) {
        self.inner = None;
    }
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

impl std::fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl AbortSignal {
    pub(crate) fn new() -> Self {
        Self {
            inner: AbortInner::new(false),
        }
    }

    pub(crate) fn already_aborted() -> Self {
        Self {
            inner: AbortInner::new(true),
        }
    }

    #[inline]
    pub fn is_aborted(&self) -> bool {
        self.inner.aborted.load(Ordering::SeqCst)
    }

    pub fn reason(&self) -> Option<String> {
        lock(&self.inner.reason).clone()
    }

    pub fn listener_count(&self) -> usize {
        lock(&self.inner.listeners).len()
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription {
        self.register(Box::new(move |_| l()))
    }

    pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(
        &self,
        l: F,
    ) -> AbortSubscription {
        self.register(Box::new(l))
    }

    pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F) {
        self.on_abort_scoped(l).detach();
    }

    pub fn on_abort_with_reason<F: FnOnce(&str) + Send + 'static>(&self, l: F) {
        self.on_abort_with_reason_scoped(l).detach();
    }

    pub fn aborted(&self) -> AbortedFuture {
        AbortedFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
        AbortedReasonFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    pub(crate) fn trigger(&self) {
        self.trigger_with_reason(None);
    }

    fn register(&self, listener: AbortListener) -> AbortSubscription {
        if self.is_aborted() {
            listener(&self.inner.resolved_reason());
            return AbortSubscription { inner: None, id: 0 };
        }
        let mut slot = Some(listener);
        let sub = {
            let mut map = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed);
                map.insert(id, slot.take().unwrap());
                AbortSubscription {
                    inner: Some(Arc::downgrade(&self.inner)),
                    id,
                }
            } else {
                AbortSubscription { inner: None, id: 0 }
            }
        };
        if let Some(l) = slot {
            l(&self.inner.resolved_reason());
        }
        sub
    }

    pub(crate) fn trigger_with_reason(&self, reason: Option<String>) {
        let resolved = {
            let mut rg = lock(&self.inner.reason);
            if self.inner.aborted.swap(true, Ordering::SeqCst) {
                return;
            }
            match reason {
                Some(r) => {
                    *rg = Some(r.clone());
                    r
                }
                None => "aborted".to_owned(),
            }
        };
        let listeners: Vec<_> = lock(&self.inner.listeners)
            .drain()
            .map(|(_, v)| v)
            .collect();
        let wakers = std::mem::take(&mut *lock(&self.inner.wakers));
        for l in listeners {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&resolved)));
        }
        for w in wakers {
            w.wake();
        }
    }
}

#[derive(Clone, Debug)]
pub struct AbortController {
    signal: AbortSignal,
}
impl_default_new!(AbortController);

impl AbortController {
    pub fn new() -> Self {
        Self {
            signal: AbortSignal::new(),
        }
    }

    pub fn signal(&self) -> AbortSignal {
        self.signal.clone()
    }

    pub fn is_aborted(&self) -> bool {
        self.signal.is_aborted()
    }

    pub fn abort(&self) {
        self.signal.trigger();
    }

    pub fn abort_with_reason(&self, r: impl Into<String>) {
        self.signal.trigger_with_reason(Some(r.into()));
    }
}

pub struct AbortedFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.inner.poll_aborted(cx) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

pub struct AbortedReasonFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedReasonFuture {
    type Output = String;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
        if self.inner.poll_aborted(cx) {
            Poll::Ready(self.inner.resolved_reason())
        } else {
            Poll::Pending
        }
    }
}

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
    pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self {
        Self::Disposer(DisposerFn::Sync(Box::new(f)))
    }

    pub fn async_disposer<
        F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static,
    >(
        f: F,
    ) -> Self {
        Self::Disposer(DisposerFn::Async(Box::new(f)))
    }

    pub fn children(ds: Vec<Disposable>) -> Self {
        Self::Children(ds)
    }
}

macro_rules! impl_effect_from {
    ($($ty:ty => |$v:ident| $e:expr);+ $(;)?) => {
        $(
            impl From<$ty> for EffectOutput {
                fn from($v: $ty) -> Self {
                    $e
                }
            }
        )+
    };
}
impl_effect_from! {
    () => |_v| Self::None;
    Disposable => |d| Self::Children(vec![d]);
    Vec<Disposable> => |ds| Self::Children(ds);
}

#[derive(Default)]
struct EffectState {
    children: Vec<Arc<EffectEntry>>,
    disposer: Option<DisposerFn>,
    owner_fiber: Option<Weak<FiberInner>>,
    owner_key: Option<Key>,
}

pub(crate) struct EffectEntry {
    id: u64,
    label: Option<String>,
    has_async_subtree: bool,
    disposed: AtomicBool,
    state: Mutex<EffectState>,
}

impl EffectEntry {
    fn new(
        label: Option<String>,
        has_async_subtree: bool,
        children: Vec<Arc<EffectEntry>>,
        disposer: Option<DisposerFn>,
        owner_fiber: Option<Weak<FiberInner>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
            label,
            has_async_subtree,
            disposed: AtomicBool::new(false),
            state: Mutex::new(EffectState {
                children,
                disposer,
                owner_fiber,
                owner_key: None,
            }),
        })
    }

    fn has_async_disposer(&self) -> bool {
        if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
            return false;
        }
        let s = lock(&self.state);
        if matches!(s.disposer, Some(DisposerFn::Async(_))) {
            return true;
        }
        let mut stack = s.children.clone();
        drop(s);
        while let Some(c) = stack.pop() {
            if !c.has_async_subtree || c.disposed.load(Ordering::SeqCst) {
                continue;
            }
            let cs = lock(&c.state);
            if matches!(cs.disposer, Some(DisposerFn::Async(_))) {
                return true;
            }
            stack.extend(cs.children.iter().cloned());
        }
        false
    }

    fn take_parts(&self) -> EffectState {
        std::mem::take(&mut *lock(&self.state))
    }

    fn detach_from_owner(&self) {
        let (owner, key) = {
            let mut s = lock(&self.state);
            (s.owner_fiber.take(), s.owner_key.take())
        };
        if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), key) {
            inner.remove_disposable(key, self.id);
        }
    }

    fn finish_dispose(
        &self,
        owner: Option<Weak<FiberInner>>,
        owner_key: Option<Key>,
        err: Option<CoreError>,
    ) -> Result<(), CoreError> {
        if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), owner_key) {
            inner.remove_disposable(key, self.id);
        }
        err.map_or(Ok(()), Err)
    }

    fn dispose_sync_only(self: &Arc<Self>) -> Result<(), CoreError> {
        if self.disposed.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.has_async_disposer() {
            return Err(FiberError::new(FiberErrorCode::AsyncDisposalRequired).into());
        }
        let mut stack: Vec<DisposeStackItem> = vec![(Arc::clone(self), None, None, None, false)];
        let mut err: Option<CoreError> = None;
        while let Some((node, disposer, owner, owner_key, expanded)) = stack.pop() {
            if expanded {
                if let Some(DisposerFn::Sync(f)) = disposer
                    && let Err(e) = catch_sync_disposer(f)
                {
                    err.get_or_insert(e);
                }
                if let (Some(inner), Some(key)) = (owner.and_then(|w| w.upgrade()), owner_key) {
                    inner.remove_disposable(key, node.id);
                }
                continue;
            }
            if node.disposed.swap(true, Ordering::SeqCst) {
                continue;
            }
            let parts = node.take_parts();
            stack.push((
                node,
                parts.disposer,
                parts.owner_fiber,
                parts.owner_key,
                true,
            ));
            for c in parts.children {
                stack.push((c, None, None, None, false));
            }
        }
        err.map_or(Ok(()), Err)
    }

    fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let parts = self.take_parts();
            let mut err = None;
            for c in parts.children.into_iter().rev() {
                if let Err(e) = c.dispose_async().await {
                    err.get_or_insert(e);
                }
            }
            if let Some(d) = parts.disposer {
                let res = match d {
                    DisposerFn::Sync(f) => catch_sync_disposer(f),
                    DisposerFn::Async(f) => catch_async_res("async disposer", f).await,
                };
                if let Err(e) = res {
                    err.get_or_insert(e);
                }
            }
            self.finish_dispose(parts.owner_fiber, parts.owner_key, err)
        })
    }
}

#[derive(Clone)]
pub struct Disposable {
    entry: Arc<EffectEntry>,
    root: Arc<RootState>,
}

impl Disposable {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn dispose_sync(&self) -> Result<(), CoreError> {
        self.entry.dispose_sync_only()
    }

    pub fn dispose(&self) -> ScheduledFuture<Result<(), CoreError>> {
        ScheduledFuture {
            fut: Arc::clone(&self.entry).dispose_async(),
            root: Arc::clone(&self.root),
        }
    }
}

impl std::fmt::Debug for Disposable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disposable")
            .field("id", &self.entry.id)
            .field("label", &self.entry.label)
            .finish()
    }
}

#[derive(Default)]
struct SchedulerInner {
    tasks: Vec<BoxFuture<'static, ()>>,
    waiters: Vec<Waker>,
}

#[derive(Clone)]
pub(crate) struct Scheduler {
    inner: Arc<Mutex<SchedulerInner>>,
}

impl Scheduler {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SchedulerInner::default())),
        }
    }

    pub(crate) fn wake_all(&self) {
        for w in std::mem::take(&mut lock(&self.inner).waiters) {
            w.wake();
        }
    }

    pub(crate) fn tick(&self) -> TickFuture {
        TickFuture {
            scheduler: self.clone(),
            yielded: false,
        }
    }

    pub(crate) fn flush(&self) -> FlushFuture {
        FlushFuture {
            scheduler: self.clone(),
        }
    }

    pub(crate) fn spawn(&self, fut: BoxFuture<'static, ()>) {
        let waiters = {
            let mut i = lock(&self.inner);
            i.tasks.push(fut);
            std::mem::take(&mut i.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }

    pub(crate) fn poll_pending(&self, cx: &mut TaskContext<'_>) -> bool {
        let mut made = false;
        loop {
            let batch = {
                let mut i = lock(&self.inner);
                if i.tasks.is_empty() {
                    break;
                }
                std::mem::take(&mut i.tasks)
            };
            let mut pending = Vec::new();
            let mut prog = false;
            for mut task in batch {
                match std::panic::catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) {
                    Ok(Poll::Pending) => pending.push(task),
                    _ => {
                        prog = true;
                        made = true;
                    }
                }
            }
            let has_new = {
                let mut i = lock(&self.inner);
                let newly = std::mem::take(&mut i.tasks);
                let h = !newly.is_empty();
                i.tasks = pending;
                i.tasks.extend(newly);
                h
            };
            if !prog && !has_new {
                break;
            }
        }
        made
    }
}

pub(crate) async fn run_with_deadline<F: Future>(
    duration: Option<Duration>,
    fut: F,
) -> Result<F::Output, Duration> {
    SharedDeadline::start(duration).run(fut).await
}

#[derive(Clone, Copy)]
struct SharedDeadline {
    #[cfg(not(target_arch = "wasm32"))]
    total: Option<Duration>,
    #[cfg(not(target_arch = "wasm32"))]
    deadline: Option<tokio::time::Instant>,
}

impl SharedDeadline {
    fn start(duration: Option<Duration>) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let total = duration.filter(|d| !d.is_zero());
            let deadline = total.and_then(|d| {
                tokio::runtime::Handle::try_current()
                    .ok()
                    .map(|_| tokio::time::Instant::now() + d)
            });
            Self { total, deadline }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = duration;
            Self {}
        }
    }

    async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Duration> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(deadline) = self.deadline {
            return tokio::time::timeout_at(deadline, fut)
                .await
                .map_err(|_| self.total.unwrap_or_default());
        }
        Ok(fut.await)
    }
}

pub struct FiberUpdateEvent;
impl EventKey for FiberUpdateEvent {
    const NAME: &'static str = "update";
    type Mode = AsyncCascadeMode;
    type Payload = AnyArc;
    type Output = ();
}

#[derive(Clone, Default)]
pub struct FiberOptions {
    pub apply_timeout: Option<Duration>,
    pub dispose_timeout: Option<Duration>,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    Pending = 0,
    Loading = 1,
    Active = 2,
    Failed = 3,
    Disposed = 4,
    Unloading = 5,
    Updating = 6,
}

impl FiberState {
    #[inline]
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Pending,
            1 => Self::Loading,
            2 => Self::Active,
            3 => Self::Failed,
            4 => Self::Disposed,
            5 => Self::Unloading,
            _ => Self::Updating,
        }
    }
}

#[derive(Clone)]
pub(crate) struct CachedAdmission {
    pub(crate) iso_ver: u64,
    pub(crate) realm: RealmId,
    pub(crate) admitting_fiber: Option<Fiber>,
    pub(crate) admitting_epoch: u64,
    pub(crate) optional: bool,
    pub(crate) admitting_def_site: Option<Context>,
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

struct FiberData {
    state: FiberState,
    generation: u64,
    disposed: bool,
    inertia: bool,
    needs_reeval: bool,
    needs_restart: bool,
    config: AnyArc,
    inject: Inject,
    runtime: Option<Arc<ComponentRuntime>>,
    parent: Option<Context>,
    parent_disposer: Option<Disposable>,
    ctx: Option<Context>,
    signal: Option<AbortSignal>,
    failure: Option<CoreError>,
    disposables: Chain<Arc<EffectEntry>>,
    provisions: FastHashMap<u64, Arc<ServiceImpl>>,
    provision_realms: FastHashMap<(String, RealmId), usize>,
    dependencies: Vec<Arc<ServiceImpl>>,
    optional_ids: Vec<(String, Option<u64>)>,
    active_tasks: usize,
    settle_waiters: Vec<Waker>,
    task_waiters: Vec<Waker>,
    next_update_id: u64,
}

impl FiberData {
    fn new(
        state: FiberState,
        generation: u64,
        config: AnyArc,
        inject: Inject,
        runtime: Option<Arc<ComponentRuntime>>,
        parent: Option<Context>,
    ) -> Self {
        Self {
            state,
            generation,
            disposed: false,
            inertia: false,
            needs_reeval: false,
            needs_restart: false,
            config,
            inject,
            runtime,
            parent,
            parent_disposer: None,
            ctx: None,
            signal: None,
            failure: None,
            disposables: Chain::new(),
            provisions: FastHashMap::default(),
            provision_realms: FastHashMap::default(),
            dependencies: Vec::new(),
            optional_ids: Vec::new(),
            active_tasks: 0,
            settle_waiters: Vec::new(),
            task_waiters: Vec::new(),
            next_update_id: 0,
        }
    }

    fn is_running(&self) -> bool {
        !self.disposed
            && matches!(
                self.state,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            )
    }
}

pub(crate) struct FiberInner {
    id: u64,
    is_root: bool,
    root: Arc<RootState>,
    options: FiberOptions,
    events: Arc<EventBus>,
    state_atomic: AtomicU8,
    disposed_atomic: AtomicBool,
    admission_epoch: AtomicU64,
    admission_cache: ArcSwap<FastHashMap<TypeId, CachedAdmission>>,
    admission_cache_write: Mutex<()>,
    data: RwLock<FiberData>,
}

impl FiberInner {
    fn remove_disposable(&self, key: Key, id: u64) {
        let mut d = write(&self.data);
        if d.disposables.get(key).is_some_and(|e| e.id == id) {
            d.disposables.remove(key);
        }
    }
}

#[derive(Clone)]
pub struct Fiber {
    pub(crate) inner: Arc<FiberInner>,
}

impl std::fmt::Debug for Fiber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fiber")
            .field("id", &self.id())
            .field("name", &self.name())
            .field("state", &self.state())
            .finish()
    }
}

impl PartialEq for Fiber {
    fn eq(&self, other: &Self) -> bool {
        self.inner.id == other.inner.id
    }
}

impl Eq for Fiber {}

impl Fiber {
    fn build(
        id: u64,
        is_root: bool,
        root: Arc<RootState>,
        options: FiberOptions,
        state: FiberState,
        data: FiberData,
    ) -> Self {
        Self {
            inner: Arc::new(FiberInner {
                id,
                is_root,
                root,
                options,
                events: Arc::new(EventBus::new()),
                state_atomic: AtomicU8::new(state as u8),
                disposed_atomic: AtomicBool::new(false),
                admission_epoch: AtomicU64::new(0),
                admission_cache: ArcSwap::from_pointee(FastHashMap::default()),
                admission_cache_write: Mutex::new(()),
                data: RwLock::new(data),
            }),
        }
    }

    pub(crate) fn new_root(root: Arc<RootState>) -> Self {
        Self::build(
            0,
            true,
            root,
            FiberOptions::default(),
            FiberState::Active,
            FiberData::new(
                FiberState::Active,
                1,
                Arc::new(()),
                Inject::empty(),
                None,
                None,
            ),
        )
    }

    pub(crate) fn new_child(
        parent: Context,
        runtime: Arc<ComponentRuntime>,
        config: AnyArc,
        inject: Inject,
        options: FiberOptions,
    ) -> Self {
        let f = Self::build(
            NEXT_FIBER_ID.fetch_add(1, Ordering::Relaxed),
            false,
            parent.root_state_arc(),
            options,
            FiberState::Pending,
            FiberData::new(
                FiberState::Pending,
                0,
                config,
                inject,
                Some(runtime),
                Some(parent.clone()),
            ),
        );
        write(&f.inner.data).ctx = Some(parent.child_for_fiber(f.clone(), 0));
        f
    }

    #[inline]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    #[inline]
    pub fn is_root(&self) -> bool {
        self.inner.is_root
    }

    pub fn name(&self) -> String {
        if self.inner.is_root {
            "root".to_owned()
        } else {
            read(&self.inner.data)
                .runtime
                .as_ref()
                .and_then(|r| r.name().map(str::to_owned))
                .unwrap_or_else(|| format!("fiber#{}", self.inner.id))
        }
    }

    pub fn parent(&self) -> Option<Context> {
        read(&self.inner.data).parent.clone()
    }

    pub(crate) fn runtime(&self) -> Option<Arc<ComponentRuntime>> {
        read(&self.inner.data).runtime.clone()
    }

    pub fn config(&self) -> AnyArc {
        Arc::clone(&read(&self.inner.data).config)
    }

    pub(crate) fn from_inner(inner: Arc<FiberInner>) -> Self {
        Self { inner }
    }

    pub fn inject(&self) -> Inject {
        read(&self.inner.data).inject.clone()
    }

    pub(crate) fn inject_requirement(&self, name: &str) -> Option<bool> {
        read(&self.inner.data).inject.requirement(name)
    }

    pub(crate) fn has_required_inject(&self) -> bool {
        read(&self.inner.data).inject.has_required()
    }

    pub(crate) fn required_inject_names(&self) -> Vec<String> {
        read(&self.inner.data).inject.required_names()
    }

    pub(crate) fn with_inject<R>(&self, f: impl FnOnce(&Inject) -> R) -> R {
        f(&read(&self.inner.data).inject)
    }

    pub(crate) fn provides_in_realm(&self, name: &str, realm: Option<RealmId>) -> bool {
        let ctx = {
            let d = read(&self.inner.data);
            if realm.is_some_and(|r| {
                !d.provision_realms.is_empty()
                    && d.provision_realms
                        .get(&(name.to_owned(), r))
                        .is_some_and(|&count| count > 0)
            }) {
                return true;
            }
            if !d
                .runtime
                .as_ref()
                .is_some_and(|rt| rt.provide().iter().any(|p| p == name))
            {
                return false;
            }
            d.ctx.clone()
        };
        ctx.unwrap_or_else(|| self.ctx()).realm_of(name) == realm
    }

    #[inline]
    pub fn state(&self) -> FiberState {
        FiberState::from_u8(self.inner.state_atomic.load(Ordering::Acquire))
    }

    pub fn generation(&self) -> u64 {
        read(&self.inner.data).generation
    }

    #[inline]
    pub(crate) fn is_running_or_unloading(&self) -> bool {
        let st = self.state();
        (!self.inner.disposed_atomic.load(Ordering::Acquire)
            && matches!(
                st,
                FiberState::Loading | FiberState::Active | FiberState::Updating
            ))
            || st == FiberState::Unloading
    }

    #[inline]
    pub(crate) fn admission_epoch(&self) -> u64 {
        self.inner.admission_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn admission_cache(&self) -> &ArcSwap<FastHashMap<TypeId, CachedAdmission>> {
        &self.inner.admission_cache
    }

    pub(crate) fn invalidate_admission(&self) {
        self.inner.admission_epoch.fetch_add(1, Ordering::AcqRel);
        if !self.inner.admission_cache.load().is_empty() {
            let _g = lock(&self.inner.admission_cache_write);
            self.inner
                .admission_cache
                .store(Arc::new(FastHashMap::default()));
        }
    }

    pub(crate) fn cache_admission_typed(&self, type_id: TypeId, entry: CachedAdmission) {
        let _g = lock(&self.inner.admission_cache_write);
        let mut next = (**self.inner.admission_cache.load()).clone();
        next.insert(type_id, entry);
        self.inner.admission_cache.store(Arc::new(next));
    }

    pub fn is_ready(&self) -> bool {
        self.state() == FiberState::Active
    }

    pub fn ctx(&self) -> Context {
        let d = read(&self.inner.data);
        if let Some(c) = &d.ctx {
            c.clone()
        } else if let Some(p) = &d.parent {
            p.child_for_fiber(self.clone(), d.generation)
        } else {
            Context::root_with_fiber(Arc::clone(&self.inner.root), self.clone())
        }
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx(), Arc::clone(&self.inner.events))
    }

    pub fn settle(&self) -> SettleFuture {
        SettleFuture {
            fiber: self.clone(),
        }
    }

    pub fn signal(&self) -> AbortSignal {
        let mut d = write(&self.inner.data);
        if !d.is_running() {
            AbortSignal::already_aborted()
        } else {
            d.signal.get_or_insert_with(AbortSignal::new).clone()
        }
    }

    pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(
        &self,
        setup: F,
        label: Option<&str>,
    ) -> Result<Disposable, CoreError> {
        self.effect_in_context(&self.ctx(), setup, label)
    }

    pub fn leak(&self, disposable: &Disposable) {
        disposable.entry.detach_from_owner();
    }

    pub fn on_update<
        F: Fn(
                AnyArc,
                Arc<dyn Fn() -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<(), CoreError>>
            + Send
            + Sync
            + 'static,
    >(
        &self,
        l: F,
    ) -> Result<Disposable, CoreError> {
        self.events().on_cascade_async::<FiberUpdateEvent, _>(
            move |p, next| l(Arc::clone(&*p), next),
            EventOptions::default(),
        )
    }

    pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
        read(&self.inner.data)
            .provisions
            .values()
            .map(|p| (p.name.clone(), p.isolate))
            .collect()
    }

    pub(crate) fn bound_dependency(
        &self,
        name: &str,
        realm: Option<RealmId>,
    ) -> Option<Arc<ServiceImpl>> {
        read(&self.inner.data)
            .dependencies
            .iter()
            .find(|d| d.name == name && realm.is_none_or(|r| d.isolate == r))
            .cloned()
    }

    pub(crate) fn set_parent_disposer(&self, d: Disposable) {
        write(&self.inner.data).parent_disposer = Some(d);
    }

    pub(crate) fn inject_metadata<M: Clone + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Option<M> {
        read(&self.inner.data).inject.get_metadata::<M>(name)
    }

    pub(crate) fn add_provision(&self, imp: Arc<ServiceImpl>) {
        let added_name = {
            let mut d = write(&self.inner.data);
            let key = (imp.name.clone(), imp.isolate);
            let name = imp.name.clone();
            if d.provisions.insert(imp.id, imp).is_none() {
                *d.provision_realms.entry(key).or_insert(0) += 1;
                Some(name)
            } else {
                None
            }
        };
        if !self.is_root()
            && let Some(name) = added_name
        {
            self.inner.root.components.add_live_provider(self, &name);
        }
        self.invalidate_admission();
    }

    pub(crate) fn remove_provision(&self, id: u64, _: &str, _: RealmId) {
        let removed_name = {
            let mut d = write(&self.inner.data);
            if let Some(imp) = d.provisions.remove(&id) {
                let key = (imp.name.clone(), imp.isolate);
                if let Some(count) = d.provision_realms.get_mut(&key) {
                    *count -= 1;
                    if *count == 0 {
                        d.provision_realms.remove(&key);
                    }
                }
                Some(imp.name.clone())
            } else {
                None
            }
        };
        if !self.is_root()
            && let Some(name) = removed_name
        {
            self.inner
                .root
                .components
                .remove_live_provider(self.id(), &name);
        }
        self.invalidate_admission();
    }

    pub(crate) fn has_provision_in_realm(&self, name: &str, realm: Option<RealmId>) -> bool {
        realm.is_some_and(|r| {
            let d = read(&self.inner.data);
            !d.provision_realms.is_empty()
                && d.provision_realms
                    .get(&(name.to_owned(), r))
                    .is_some_and(|&count| count > 0)
        })
    }

    pub(crate) fn missing_required(&self) -> Vec<String> {
        let base = self.ctx();
        let mut m: Vec<String> = read(&self.inner.data)
            .inject
            .required_names()
            .into_iter()
            .filter(|d| self.inner.root.services.resolve_impl(&base, d).is_none())
            .collect();
        m.sort();
        m
    }

    fn timeout_err(&self, phase: &str, d: Duration) -> CoreError {
        FiberError::timeout_with_details(
            Some(self.name()),
            phase,
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            None,
        )
        .into()
    }

    fn resolved_timeout(&self, is_apply: bool) -> Option<Duration> {
        let cfg = read(&self.inner.root.timeouts);
        if is_apply {
            self.inner.options.apply_timeout.or(cfg.apply_timeout)
        } else {
            self.inner.options.dispose_timeout.or(cfg.dispose_timeout)
        }
    }

    fn wake_settle(&self) {
        for w in std::mem::take(&mut write(&self.inner.data).settle_waiters) {
            w.wake();
        }
        self.inner.root.scheduler.wake_all();
    }

    fn annotate_err(&self, err: CoreError) -> CoreError {
        match err.kind() {
            CoreErrorKind::Custom(m) if !m.contains(" (at ") => {
                CoreError::custom(format!("{m} (at {})", self.name()))
            }
            _ => err,
        }
    }

    pub(crate) fn assert_running_generation(&self, generation: u64) -> Result<(), FiberError> {
        let d = read(&self.inner.data);
        if d.disposed {
            Err(FiberError::new(FiberErrorCode::Disposed))
        } else if !d.is_running() {
            Err(FiberError::new(FiberErrorCode::NotRunning))
        } else if !self.is_root() && d.generation != generation {
            Err(FiberError::stale_context(d.generation, generation))
        } else {
            Ok(())
        }
    }

    pub fn snapshot(&self) -> FiberSnapshot {
        let (state, reason) = {
            let d = read(&self.inner.data);
            (d.state, d.failure.as_ref().map(ToString::to_string))
        };
        match state {
            FiberState::Pending => FiberSnapshot::Pending {
                missing: self.missing_required(),
            },
            FiberState::Loading => FiberSnapshot::Loading,
            FiberState::Active => FiberSnapshot::Active,
            FiberState::Failed => FiberSnapshot::Failed {
                reason: reason.unwrap_or_else(|| "fiber failed".to_owned()),
            },
            FiberState::Disposed => FiberSnapshot::Disposed,
            FiberState::Unloading => FiberSnapshot::Unloading,
            FiberState::Updating => FiberSnapshot::Updating,
        }
    }

    fn set_state(&self, new_state: FiberState) {
        write(&self.inner.data).state = new_state;
        self.inner
            .state_atomic
            .store(new_state as u8, Ordering::Release);
    }

    pub(crate) fn report_error(&self, err: CoreError) {
        let err = self.annotate_err(err);
        let emitter = self.inner.root.components.events_for(&self.ctx());
        if emitter.has_hooks(ErrorEvent::NAME) {
            if let Err(le) = emitter.emit::<ErrorEvent>(&FiberErrorReport {
                fiber: self.clone(),
                error: err.clone(),
            }) {
                eprintln!(
                    "[cordis] error in {} (fiber #{}): {err} (on_error listener failed: {le})",
                    self.name(),
                    self.id()
                );
            }
        } else {
            eprintln!(
                "[cordis] error in {} (fiber #{}): {err}",
                self.name(),
                self.id()
            );
        }
    }

    fn spawn_driver(&self) {
        let f = self.clone();
        self.inner
            .root
            .scheduler
            .spawn(Box::pin(async move { f.drive_lifecycle().await }));
    }

    pub(crate) fn trigger_reevaluate(&self) {
        if self.inner.is_root {
            return;
        }
        let spawn = {
            let mut d = write(&self.inner.data);
            if d.disposed {
                false
            } else if d.inertia {
                d.needs_reeval = true;
                false
            } else {
                d.inertia = true;
                true
            }
        };
        if spawn {
            self.spawn_driver();
        }
    }

    pub(crate) fn replace_runtime(&self, runtime: Arc<ComponentRuntime>, inject: Inject) {
        let (disposed, old_rt, old_inject) = {
            let mut d = write(&self.inner.data);
            let disposed = d.disposed;
            let old_rt = d.runtime.replace(Arc::clone(&runtime));
            let old_inject = std::mem::replace(&mut d.inject, inject);
            (disposed, old_rt, old_inject)
        };
        if let Some(ref old) = old_rt
            && old.id() != runtime.id()
        {
            old.remove_fiber(self.id());
            if !disposed {
                runtime.add_fiber(self.clone());
            }
        }
        if !self.is_root() && !disposed {
            let old_provides = old_rt.as_ref().map(|r| r.provide()).unwrap_or(&[]);
            self.inner.root.components.replace_declared_providers(
                self,
                old_provides,
                runtime.provide(),
            );
            self.with_inject(|new_inject| {
                self.inner
                    .root
                    .components
                    .update_subscribers(self, &old_inject, new_inject);
            });
        }
        self.invalidate_admission();
        let _ = self
            .inner
            .root
            .components
            .events_for(&self.ctx())
            .emit::<ReplaceEvent>(self);
        let _ = self.restart();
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
                        d.entry.detach_from_owner();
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
                let key = d.disposables.push_back(Arc::clone(&entry));
                lock(&entry.state).owner_key = Some(key);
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

    pub fn dispose(&self) -> BoxFuture<'static, Result<(), CoreError>> {
        let fiber = self.clone();
        Box::pin(async move {
            if fiber.is_root() {
                fiber.restart()?;
                fiber.settle().await;
                return Ok(());
            }
            let pd = write(&fiber.inner.data).parent_disposer.take();
            if let Some(d) = pd {
                d.dispose().await?;
            } else {
                fiber.mark_disposed_and_cleanup().await;
            }
            if !is_fiber_applying(fiber.id()) {
                fiber.settle().await;
            }
            Ok(())
        })
    }

    pub fn restart(&self) -> Result<(), FiberError> {
        let spawn = {
            let mut d = write(&self.inner.data);
            if d.disposed {
                return Err(FiberError::new(FiberErrorCode::Disposed));
            }
            d.failure = None;
            d.needs_restart = true;
            d.needs_reeval = true;
            if d.inertia {
                false
            } else {
                d.inertia = true;
                true
            }
        };
        if spawn {
            self.spawn_driver();
        }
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
                Some(d.next_update_id)
            }
        };
        let slot: UpdateSlot = Arc::new(Mutex::new((None, None)));
        if let Some(id) = entry_id {
            let f_bg = fiber.clone();
            let s_bg = Arc::clone(&slot);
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

    fn record_failure(&self, err: CoreError) {
        if read(&self.inner.data).disposed {
            return;
        }
        let err = self.annotate_err(err);
        write(&self.inner.data).failure = Some(err.clone());
        self.set_state(FiberState::Failed);
        self.report_error(err);
    }

    fn complete_disposed(&self) {
        let name = self.name();
        let declared = self
            .runtime()
            .map(|r| r.provide().to_vec())
            .unwrap_or_default();
        self.set_state(FiberState::Disposed);
        self.invalidate_admission();
        let (rt_id, old_inject) = {
            let mut d = write(&self.inner.data);
            d.inertia = false;
            d.needs_reeval = false;
            d.needs_restart = false;
            if !self.is_root() {
                d.config = Arc::new(());
                d.ctx = None;
                d.failure = None;
                let old_inject = std::mem::take(&mut d.inject);
                let rt_id = d.runtime.take().map(|r| {
                    r.remove_fiber(self.id());
                    r.id()
                });
                (rt_id, Some(old_inject))
            } else {
                (None, None)
            }
        };
        if !self.is_root() {
            if let Some(ref inj) = old_inject {
                self.inner
                    .root
                    .components
                    .unregister_subscribers(self.id(), inj);
            }
            self.inner
                .root
                .components
                .record_disposed(self.id(), name, declared, rt_id);
        }
        self.wake_settle();
    }

    async fn cleanup_effects_and_deps(&self) -> Result<(), CoreError> {
        self.invalidate_admission();
        let (signal, mut disposables, provisions) = {
            let mut d = write(&self.inner.data);
            d.provision_realms.clear();
            (
                d.signal.take(),
                std::mem::take(&mut d.disposables),
                std::mem::take(&mut d.provisions),
            )
        };
        if !self.is_root() && !provisions.is_empty() {
            self.inner
                .root
                .components
                .remove_live_providers(self.id(), provisions.values().map(|imp| imp.name.as_str()));
        }
        if let Some(sig) = signal {
            sig.trigger();
        }
        let deadline = SharedDeadline::start(self.resolved_timeout(false));
        let mut timeout_err = None;
        if let Err(d) = deadline
            .run(futures_util::future::poll_fn(|cx| {
                let mut d = write(&self.inner.data);
                if d.active_tasks == 0 {
                    Poll::Ready(())
                } else {
                    push_waker_dedup(&mut d.task_waiters, cx.waker());
                    Poll::Pending
                }
            }))
            .await
        {
            timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
        }
        for imp in provisions.values() {
            self.inner.root.services.unregister_impl(imp);
        }
        for imp in provisions.values() {
            if imp.has_dependents()
                && let Err(d) = deadline.run(imp.wait_until_released()).await
            {
                timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
                break;
            }
        }
        while let Some(entry) = disposables.pop_back() {
            match deadline.run(entry.dispose_async()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => self.report_error(e),
                Err(d) => {
                    timeout_err.get_or_insert_with(|| self.timeout_err("dispose", d));
                }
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
        for imp in provisions.values() {
            self.inner
                .root
                .services
                .wake_contenders_if_vacant(&imp.name, imp.isolate);
        }
        timeout_err.map_or(Ok(()), Err)
    }

    async fn unload_and_cleanup(&self) -> Result<(), CoreError> {
        self.set_state(FiberState::Unloading);
        self.cleanup_effects_and_deps().await
    }

    async fn finish_disposed(&self) {
        if let Err(e) = self.unload_and_cleanup().await {
            self.report_error(e);
        }
        self.complete_disposed();
    }

    async fn fail_with(&self, err: CoreError) {
        let _ = self.cleanup_effects_and_deps().await;
        self.record_failure(err);
    }

    pub async fn await_active(&self) -> Result<(), CoreError> {
        match self.settle().await {
            FiberSnapshot::Active => Ok(()),
            FiberSnapshot::Failed { reason } => Err(read(&self.inner.data)
                .failure
                .clone()
                .unwrap_or_else(|| CoreError::custom(reason))),
            FiberSnapshot::Pending { missing } => {
                Err(CoreError::from(FiberError::pending(missing)))
            }
            FiberSnapshot::Disposed => Err(FiberError::new(FiberErrorCode::Disposed).into()),
            _ => Err(FiberError::new(FiberErrorCode::NotRunning).into()),
        }
    }

    pub(crate) async fn mark_disposed_and_cleanup(&self) {
        let run_here = {
            let mut d = write(&self.inner.data);
            if d.disposed {
                false
            } else {
                d.disposed = true;
                self.inner.disposed_atomic.store(true, Ordering::Release);
                if d.inertia {
                    d.needs_reeval = true;
                    false
                } else {
                    d.inertia = true;
                    true
                }
            }
        };
        if run_here {
            self.finish_disposed().await;
        } else if !is_fiber_applying(self.id()) {
            self.settle().await;
        }
    }

    async fn drive_lifecycle(&self) {
        loop {
            let (disposed, do_restart) = {
                let mut d = write(&self.inner.data);
                d.needs_reeval = false;
                if d.disposed {
                    (true, false)
                } else if d.needs_restart {
                    d.needs_restart = false;
                    (false, true)
                } else {
                    (false, false)
                }
            };
            if disposed {
                self.finish_disposed().await;
                return;
            }
            if do_restart {
                let cleanup_res = if self.is_root() {
                    self.cleanup_effects_and_deps().await
                } else {
                    self.unload_and_cleanup().await
                };
                if self.is_root() {
                    if let Err(e) = cleanup_res {
                        self.report_error(e);
                    }
                    write(&self.inner.data).generation += 1;
                } else if read(&self.inner.data).disposed {
                    if let Err(e) = cleanup_res {
                        self.report_error(e);
                    }
                    self.complete_disposed();
                    return;
                } else if let Err(e) = cleanup_res {
                    self.record_failure(e);
                } else {
                    self.set_state(FiberState::Pending);
                    write(&self.inner.data).needs_reeval = true;
                }
            } else if !self.is_root() {
                let base = self.ctx();
                let (reqs, opts) = {
                    let d = read(&self.inner.data);
                    (d.inject.required_names(), d.inject.optional_names())
                };
                let resolved: Option<Vec<_>> = reqs
                    .iter()
                    .map(|dep| self.inner.root.services.resolve_impl(&base, dep))
                    .collect();
                let opt_resolved: Vec<_> = opts
                    .into_iter()
                    .map(|dep| {
                        let r = self.inner.root.services.resolve_impl(&base, &dep);
                        (dep, r)
                    })
                    .collect();
                match (resolved, self.state()) {
                    (None, st) => {
                        if matches!(
                            st,
                            FiberState::Active | FiberState::Loading | FiberState::Updating
                        ) && let Err(e) = self.unload_and_cleanup().await
                        {
                            self.report_error(e);
                        }
                        if !read(&self.inner.data).disposed {
                            self.set_state(FiberState::Pending);
                        }
                    }
                    (Some(res), FiberState::Pending) => self.run_apply(res, opt_resolved).await,
                    (Some(res), FiberState::Active) => {
                        let opt_ids: Vec<_> = opt_resolved
                            .iter()
                            .map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id)))
                            .collect();
                        let changed = {
                            let d = read(&self.inner.data);
                            res.iter()
                                .any(|r| !d.dependencies.iter().any(|c| c.id == r.id))
                                || d.optional_ids != opt_ids
                        };
                        if changed {
                            if let Err(e) = self.unload_and_cleanup().await {
                                self.record_failure(e);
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
                            let dropped = {
                                let mut d = write(&self.inner.data);
                                let (kept, drop_v) = d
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
            }
            let again = {
                let mut d = write(&self.inner.data);
                if d.needs_reeval
                    || d.needs_restart
                    || (d.disposed && d.state != FiberState::Disposed)
                {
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
        let (run_ctx, config, runtime) = {
            let mut d = write(&self.inner.data);
            if d.disposed {
                return;
            }
            d.generation += 1;
            let run_ctx = d
                .parent
                .clone()
                .unwrap_or_else(|| self.ctx())
                .child_for_fiber(self.clone(), d.generation);
            d.ctx = Some(run_ctx.clone());
            d.signal = Some(AbortSignal::new());
            d.failure = None;
            d.optional_ids = opt_resolved
                .iter()
                .map(|(n, o)| (n.clone(), o.as_ref().map(|i| i.id)))
                .collect();
            resolved.extend(opt_resolved.into_iter().filter_map(|(_, o)| o));
            for dep in &resolved {
                dep.add_dependent(self.clone());
            }
            d.dependencies = resolved;
            (run_ctx, Arc::clone(&d.config), d.runtime.clone())
        };
        self.set_state(FiberState::Loading);
        let Some(rt) = runtime else {
            self.set_state(FiberState::Active);
            return;
        };
        let exec = rt.executor();
        let exec_ctx = run_ctx.clone();
        let res = run_with_deadline(
            self.resolved_timeout(true),
            WithActiveApply::new(
                self.id(),
                catch_async_res("component apply", || exec(exec_ctx, config)),
            ),
        )
        .await
        .unwrap_or_else(|d| Err(self.timeout_err("apply", d)));
        match res {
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
                let d = read(&self.inner.data);
                if !d.disposed && !d.needs_reeval && !d.needs_restart {
                    drop(d);
                    self.set_state(FiberState::Active);
                }
            }
            Err(err) => self.fail_with(err).await,
        }
    }

    async fn run_update(&self, id: u64, to_commit: AnyArc) -> Result<(), CoreError> {
        {
            let d = read(&self.inner.data);
            if d.disposed {
                return Err(FiberError::new(FiberErrorCode::Disposed).into());
            }
            if d.next_update_id != id {
                return Err(CoreError::custom(
                    "update superseded before it was accepted",
                ));
            }
        }
        if self.state() == FiberState::Active && self.events().has_hooks(FiberUpdateEvent::NAME) {
            self.set_state(FiberState::Updating);
            let f_in = self.clone();
            let cfg_in = Arc::clone(&to_commit);
            let restarted = Arc::new(AtomicBool::new(false));
            let r_in = Arc::clone(&restarted);
            let res = self
                .events()
                .cascade_async::<FiberUpdateEvent, _>(Arc::new(Arc::clone(&to_commit)), move || {
                    let f_in = f_in.clone();
                    let cfg_in = Arc::clone(&cfg_in);
                    let r_in = Arc::clone(&r_in);
                    Box::pin(async move {
                        r_in.store(true, Ordering::SeqCst);
                        write(&f_in.inner.data).config = cfg_in;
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
            write(&self.inner.data).config = to_commit;
            self.restart()?;
            self.settle().await;
        }
        Ok(())
    }
}
