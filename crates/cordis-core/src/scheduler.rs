use crate::error::CoreError;
use crate::lock::lock;
use futures_util::future::BoxFuture;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll, Waker};

/// Hook invoked when a cooperatively polled scheduler task panics.
pub(crate) type PanicHook = Arc<dyn Fn(CoreError) + Send + Sync>;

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
pub(crate) struct Scheduler {
    spawner: Option<Arc<dyn Spawner>>,
    state: Arc<SchedulerState>,
}

impl Scheduler {
    pub(crate) fn new(spawner: Option<Arc<dyn Spawner>>) -> Self {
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
    pub(crate) fn set_panic_hook(&self, hook: PanicHook) {
        let _ = self.state.panic_hook.set(hook);
    }

    /// Enqueue a lifecycle phase future for execution.
    pub(crate) fn spawn(&self, fut: BoxFuture<'static, ()>) {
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
    pub(crate) fn register_waker(&self, waker: &Waker) {
        let mut inner = lock(&self.state.inner);
        push_waker_dedup(&mut inner.waiters, waker);
    }

    /// Drive all queued tasks until every remaining task returns `Poll::Pending`.
    ///
    /// Takes tasks out of the lock before polling so tasks may re-entrantly
    /// enqueue new tasks without deadlocking.
    pub(crate) fn poll_pending(&self, cx: &mut TaskContext<'_>) -> bool {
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
    pub(crate) fn has_pending(&self) -> bool {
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
pub(crate) struct OneshotSender<T> {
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
pub(crate) struct OneshotReceiver<T> {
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

pub(crate) fn oneshot<T>() -> (OneshotSender<T>, OneshotReceiver<T>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    struct CountingWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn scheduler_register_waker_deduplicates_repeated_registrations() {
        let scheduler = Scheduler::new(None);
        let waker = Waker::from(Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(
            0,
        ))));
        for _ in 0..100 {
            scheduler.register_waker(&waker);
        }
        assert_eq!(lock(&scheduler.state.inner).waiters.len(), 1);
    }

    #[test]
    fn poll_pending_isolates_panicking_task_and_preserves_healthy_and_pending_tasks() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let scheduler = Scheduler::new(None);
        let reported: Arc<Mutex<Vec<CoreError>>> = Arc::new(Mutex::new(Vec::new()));
        let reported_cb = Arc::clone(&reported);
        scheduler.set_panic_hook(Arc::new(move |err| {
            lock(&reported_cb).push(err);
        }));

        let ran_before = Arc::new(AtomicBool::new(false));
        let ran_after = Arc::new(AtomicBool::new(false));
        let pending_polls = Arc::new(AtomicUsize::new(0));
        let release_pending = Arc::new(AtomicBool::new(false));

        let rb = Arc::clone(&ran_before);
        scheduler.spawn(Box::pin(async move {
            rb.store(true, Ordering::SeqCst);
        }));

        scheduler.spawn(Box::pin(async move {
            panic!("boom inside scheduler task");
        }));

        let ra = Arc::clone(&ran_after);
        scheduler.spawn(Box::pin(async move {
            ra.store(true, Ordering::SeqCst);
        }));

        struct GateFuture {
            polls: Arc<AtomicUsize>,
            release: Arc<AtomicBool>,
        }
        impl Future for GateFuture {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<()> {
                self.polls.fetch_add(1, Ordering::SeqCst);
                if self.release.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }
        }

        scheduler.spawn(Box::pin(GateFuture {
            polls: Arc::clone(&pending_polls),
            release: Arc::clone(&release_pending),
        }));

        let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
        let mut cx = TaskContext::from_waker(&waker);

        assert!(scheduler.poll_pending(&mut cx));
        assert!(ran_before.load(Ordering::SeqCst));
        assert!(ran_after.load(Ordering::SeqCst));
        assert!(pending_polls.load(Ordering::SeqCst) >= 1);
        assert!(scheduler.has_pending());

        let errs = lock(&reported);
        assert_eq!(errs.len(), 1);
        assert!(
            matches!(&errs[0], CoreError::Panic(msg) if msg.contains("boom inside scheduler task"))
        );
        drop(errs);

        // SchedulerInner must not be poisoned and pending task completes once released.
        release_pending.store(true, Ordering::SeqCst);
        assert!(scheduler.poll_pending(&mut cx));
        assert!(!scheduler.has_pending());
    }

    #[test]
    fn oneshot_sender_drop_recovers_from_poisoned_state_during_unwind() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (tx, mut rx) = oneshot::<u32>();
        let wake_counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_counter));
        let mut cx = TaskContext::from_waker(&waker);

        // Register a waker on the receiver before poisoning the mutex.
        assert_eq!(Pin::new(&mut rx).poll(&mut cx), Poll::Pending);

        // Deliberately poison the shared oneshot mutex.
        let poisoned_state = Arc::clone(&tx.state);
        let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = lock(&poisoned_state);
            panic!("poison oneshot mutex");
        }));
        assert!(poison_res.is_err());
        assert!(tx.state.is_poisoned());

        // Drop OneshotSender during panic unwinding: must recover without double-panic abort.
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _tx = tx;
            panic!("unwind while dropping OneshotSender on poisoned mutex");
        }));
        assert!(unwind_res.is_err());

        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(Pin::new(&mut rx).poll(&mut cx), Poll::Ready(Err(())));
    }

    #[test]
    fn scheduler_recovers_from_poisoned_inner_mutex() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let scheduler = Scheduler::new(None);
        let state = Arc::clone(&scheduler.state);
        let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = lock(&state.inner);
            panic!("poison scheduler mutex");
        }));
        assert!(poison_res.is_err());
        assert!(scheduler.state.inner.is_poisoned());

        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        scheduler.spawn(Box::pin(async move {
            ran_clone.store(true, Ordering::SeqCst);
        }));
        assert!(scheduler.has_pending());

        let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
        let mut cx = TaskContext::from_waker(&waker);
        assert!(scheduler.poll_pending(&mut cx));
        assert!(ran.load(Ordering::SeqCst));
        assert!(!scheduler.has_pending());
    }
}
