use crate::error::CoreError;
use crate::lock::lock;
use futures_util::future::BoxFuture;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll, Waker};

/// Hook invoked when a cooperatively polled scheduler task panics.
#[doc(hidden)]
pub type PanicHook = Arc<dyn Fn(CoreError) + Send + Sync>;

/// Pushes `waker` into `wakers` only if no existing entry satisfies `Waker::will_wake`.
#[inline]
pub(crate) fn push_waker_dedup(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|existing| existing.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// Optional external task spawner for driving background fiber lifecycle phases.
///
/// When no external [`Spawner`] is configured, [`Scheduler`] drives queued
/// futures cooperatively whenever callers await fiber lifecycle operations
/// (`settle`, `dispose`, `update`, `Context::tick`, or `Context::flush`).
pub trait Spawner: Send + Sync + 'static {
    fn spawn(&self, fut: BoxFuture<'static, ()>);
}

struct SchedulerInner {
    tasks: Vec<BoxFuture<'static, ()>>,
    waiters: Vec<Waker>,
}

struct SchedulerState {
    inner: Mutex<SchedulerInner>,
    panic_hook: OnceLock<PanicHook>,
}

/// Runtime-agnostic cooperative task scheduler shared across a root [`crate::Context`].
///
/// Works identically on native targets and `wasm32-unknown-unknown` without
/// requiring a specific async runtime.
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
                inner: Mutex::new(SchedulerInner {
                    tasks: Vec::new(),
                    waiters: Vec::new(),
                }),
                panic_hook: OnceLock::new(),
            }),
        }
    }

    /// Configures an optional hook invoked when a queued task panics during cooperative polling.
    #[doc(hidden)]
    pub fn set_panic_hook(&self, hook: PanicHook) {
        let _ = self.state.panic_hook.set(hook);
    }

    /// Enqueue a lifecycle phase future for execution.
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
        for waker in waiters {
            waker.wake();
        }
    }

    /// Wake any waiters waiting on scheduler progress.
    pub(crate) fn wake_all(&self) {
        let waiters = {
            let mut inner = lock(&self.state.inner);
            std::mem::take(&mut inner.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }

    /// Register a waker to be notified when new tasks are scheduled or state changes.
    #[doc(hidden)]
    pub fn register_waker(&self, waker: &Waker) {
        let mut inner = lock(&self.state.inner);
        push_waker_dedup(&mut inner.waiters, waker);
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

    /// Drive all queued tasks until every remaining task returns `Poll::Pending`.
    ///
    /// Takes tasks out of the lock before polling so tasks may re-entrantly
    /// enqueue new tasks without deadlocking.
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
                    Ok(Poll::Pending) => {
                        still_pending.push(task);
                    }
                    Err(payload) => {
                        batch_progress = true;
                        made_progress = true;
                        drop(task);
                        if let Some(hook) = self.state.panic_hook.get() {
                            let err = CoreError::from_panic(payload, "scheduler task");
                            hook(err);
                        }
                    }
                }
            }

            let has_new_tasks = {
                let mut inner = lock(&self.state.inner);
                let new_tasks = !inner.tasks.is_empty();
                // Preserve newly spawned tasks after existing pending tasks.
                let newly_added = std::mem::take(&mut inner.tasks);
                inner.tasks = still_pending;
                inner.tasks.extend(newly_added);
                new_tasks
            };

            if !batch_progress && !has_new_tasks {
                break;
            }
        }
        made_progress
    }

    /// Returns true if there are queued tasks still pending.
    #[doc(hidden)]
    pub fn has_pending(&self) -> bool {
        let inner = lock(&self.state.inner);
        !inner.tasks.is_empty()
    }

    /// Poll all queued tasks once until quiescent (analogous to `await setImmediate()`).
    pub(crate) fn tick(&self) -> TickFuture {
        TickFuture {
            scheduler: self.clone(),
            yielded: false,
        }
    }

    /// Poll until all queued tasks complete.
    pub(crate) fn flush(&self) -> FlushFuture {
        FlushFuture {
            scheduler: self.clone(),
        }
    }
}

/// Future returned by [`crate::Context::tick`], polling all scheduled tasks until quiescent.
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

/// Future returned by [`crate::Context::flush`], driving all queued tasks to completion.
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

/// A simple yield future matching `await Promise.resolve()` in JS microtask scheduling.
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

/// Minimal safe oneshot channel sender (avoids extra runtime/channel crates).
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

/// Minimal safe oneshot channel receiver.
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
