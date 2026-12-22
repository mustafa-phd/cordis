use crate::error::CoreError;
use crate::lock::lock;
use futures_util::future::BoxFuture;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll, Waker};

#[doc(hidden)]
pub type PanicHook = Arc<dyn Fn(CoreError) + Send + Sync>;

#[inline]
pub(crate) fn push_waker_dedup(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|existing| existing.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// Optional external task spawner for driving background fiber lifecycle phases.
pub trait Spawner: Send + Sync + 'static {
    fn spawn(&self, fut: BoxFuture<'static, ()>);
}

#[derive(Default)]
struct SchedulerInner {
    tasks: Vec<BoxFuture<'static, ()>>,
    waiters: Vec<Waker>,
}

struct SchedulerState {
    inner: Mutex<SchedulerInner>,
    panic_hook: OnceLock<PanicHook>,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct Scheduler {
    spawner: Option<Arc<dyn Spawner>>,
    state: Arc<SchedulerState>,
}

impl Scheduler {
    #[doc(hidden)]
    pub fn new(spawner: Option<Arc<dyn Spawner>>) -> Self {
        Self {
            spawner,
            state: Arc::new(SchedulerState {
                inner: Mutex::new(SchedulerInner::default()),
                panic_hook: OnceLock::new(),
            }),
        }
    }

    #[doc(hidden)]
    pub fn set_panic_hook(&self, hook: PanicHook) {
        let _ = self.state.panic_hook.set(hook);
    }

    #[doc(hidden)]
    pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
        if let Some(spawner) = &self.spawner {
            spawner.spawn(fut);
            return;
        }
        let waiters = {
            let mut inner = lock(&self.state.inner);
            inner.tasks.push(fut);
            std::mem::take(&mut inner.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }

    pub(crate) fn wake_all(&self) {
        let waiters = std::mem::take(&mut lock(&self.state.inner).waiters);
        for w in waiters {
            w.wake();
        }
    }

    #[doc(hidden)]
    pub fn register_waker(&self, waker: &Waker) {
        push_waker_dedup(&mut lock(&self.state.inner).waiters, waker);
    }

    #[doc(hidden)]
    pub fn waiter_count(&self) -> usize {
        lock(&self.state.inner).waiters.len()
    }

    #[doc(hidden)]
    pub fn with_inner_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = lock(&self.state.inner);
        f()
    }

    #[doc(hidden)]
    pub fn is_inner_poisoned(&self) -> bool {
        self.state.inner.is_poisoned()
    }

    #[doc(hidden)]
    pub fn poll_pending(&self, cx: &mut TaskContext<'_>) -> bool {
        if self.spawner.is_some() {
            return false;
        }
        let mut made_progress = false;
        loop {
            let batch = {
                let mut inner = lock(&self.state.inner);
                if inner.tasks.is_empty() {
                    break;
                }
                std::mem::take(&mut inner.tasks)
            };
            let mut still_pending = Vec::new();
            let mut batch_progress = false;
            for mut task in batch {
                match std::panic::catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) {
                    Ok(Poll::Ready(())) => {
                        batch_progress = true;
                        made_progress = true;
                    }
                    Ok(Poll::Pending) => still_pending.push(task),
                    Err(payload) => {
                        batch_progress = true;
                        made_progress = true;
                        drop(task);
                        if let Some(hook) = self.state.panic_hook.get() {
                            hook(CoreError::from_panic(payload, "scheduler task"));
                        }
                    }
                }
            }
            let has_new_tasks = {
                let mut inner = lock(&self.state.inner);
                let newly_added = std::mem::take(&mut inner.tasks);
                let has_new = !newly_added.is_empty();
                inner.tasks = still_pending;
                inner.tasks.extend(newly_added);
                has_new
            };
            if !batch_progress && !has_new_tasks {
                break;
            }
        }
        made_progress
    }

    #[doc(hidden)]
    pub fn has_pending(&self) -> bool {
        !lock(&self.state.inner).tasks.is_empty()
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
            self.scheduler.poll_pending(cx);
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
        if !self.scheduler.has_pending() {
            Poll::Ready(())
        } else {
            self.scheduler.register_waker(cx.waker());
            Poll::Pending
        }
    }
}

pub(crate) struct YieldNow {
    yielded: bool,
}

impl YieldNow {
    pub(crate) fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct OneshotState<T> {
    value: Option<T>,
    closed: bool,
    waker: Option<Waker>,
}

#[doc(hidden)]
pub struct OneshotSender<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> OneshotSender<T> {
    pub(crate) fn send(self, value: T) -> Result<(), T> {
        let waker = {
            let mut state = lock(&self.state);
            if state.closed {
                return Err(value);
            }
            state.value = Some(value);
            state.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn with_state_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = lock(&self.state);
        f()
    }

    #[doc(hidden)]
    pub fn is_state_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }
}

impl<T> Drop for OneshotSender<T> {
    fn drop(&mut self) {
        let waker = {
            let mut state = lock(&self.state);
            state.closed = true;
            state.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

#[doc(hidden)]
pub struct OneshotReceiver<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> Future for OneshotReceiver<T> {
    type Output = Result<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let mut state = lock(&self.state);
        if let Some(val) = state.value.take() {
            Poll::Ready(Ok(val))
        } else if state.closed {
            Poll::Ready(Err(()))
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[doc(hidden)]
pub fn oneshot<T>() -> (OneshotSender<T>, OneshotReceiver<T>) {
    let state = Arc::new(Mutex::new(OneshotState {
        value: None,
        closed: false,
        waker: None,
    }));
    (
        OneshotSender {
            state: Arc::clone(&state),
        },
        OneshotReceiver { state },
    )
}
