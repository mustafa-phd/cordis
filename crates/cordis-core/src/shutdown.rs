//! Three-phase graceful shutdown orchestration and O(1) intrusive hook registry.

#[cfg(not(target_arch = "wasm32"))]
use crate::context::DeadlineRegistration;
use crate::context::{Context, RootState};
use crate::disposable::{Disposable, EffectOutput};
use crate::error::{AggregateError, CoreError, FiberError};
use crate::fiber::SleepFn;
use crate::lock::{IntrusiveList, lock, read};
use crate::scheduler::push_waker_dedup;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use std::cell::RefCell;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

type ShutdownHookFn =
    Box<dyn FnOnce(Option<&str>) -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownHookPhase {
    BeforeShutdown,
    OnShutdown,
}

enum ShutdownRunState {
    Idle,
    Running { waiters: Vec<Waker> },
    Completed(Result<(), CoreError>),
}

pub(crate) struct ShutdownState {
    before_shutdown: IntrusiveList<ShutdownHookFn>,
    on_shutdown: IntrusiveList<ShutdownHookFn>,
    run_state: ShutdownRunState,
}

impl ShutdownState {
    pub(crate) fn new() -> Self {
        Self {
            before_shutdown: IntrusiveList::new(),
            on_shutdown: IntrusiveList::new(),
            run_state: ShutdownRunState::Idle,
        }
    }

    fn hooks_mut(&mut self, phase: ShutdownHookPhase) -> &mut IntrusiveList<ShutdownHookFn> {
        match phase {
            ShutdownHookPhase::BeforeShutdown => &mut self.before_shutdown,
            ShutdownHookPhase::OnShutdown => &mut self.on_shutdown,
        }
    }
}

struct ShutdownCompletionGuard {
    root: Arc<RootState>,
    completed: bool,
}

impl ShutdownCompletionGuard {
    fn complete(&mut self, result: Result<(), CoreError>) {
        self.completed = true;
        let waiters = {
            let mut state = lock(&self.root.shutdown);
            match std::mem::replace(&mut state.run_state, ShutdownRunState::Completed(result)) {
                ShutdownRunState::Running { waiters } => waiters,
                _ => Vec::new(),
            }
        };
        for w in waiters {
            w.wake();
        }
    }

    fn finish(mut self, result: Result<(), CoreError>) -> Result<(), CoreError> {
        self.complete(result.clone());
        result
    }
}

impl Drop for ShutdownCompletionGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.complete(Err(CoreError::Aborted));
        }
    }
}

struct WaitShutdownFuture {
    root: Arc<RootState>,
}

impl Future for WaitShutdownFuture {
    type Output = Result<(), CoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.root.scheduler.poll_pending(cx);
        let mut state = lock(&self.root.shutdown);
        match &mut state.run_state {
            ShutdownRunState::Completed(res) => Poll::Ready(res.clone()),
            ShutdownRunState::Running { waiters } => {
                push_waker_dedup(waiters, cx.waker());
                Poll::Pending
            }
            ShutdownRunState::Idle => Poll::Ready(Ok(())),
        }
    }
}

thread_local! {
    static ACTIVE_SHUTDOWN_ROOTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn root_identity(root: &RootState) -> usize {
    std::ptr::from_ref(root) as usize
}

#[inline]
fn is_shutdown_active_on_thread(root: &RootState) -> bool {
    let id = root_identity(root);
    ACTIVE_SHUTDOWN_ROOTS
        .try_with(|roots| roots.borrow().contains(&id))
        .unwrap_or(false)
}

struct ActiveShutdownRootGuard;

impl ActiveShutdownRootGuard {
    #[inline]
    fn enter(root_id: usize) -> Self {
        let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|r| r.borrow_mut().push(root_id));
        Self
    }
}

impl Drop for ActiveShutdownRootGuard {
    #[inline]
    fn drop(&mut self) {
        let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|r| {
            r.borrow_mut().pop();
        });
    }
}

pub(crate) struct TrackedShutdownFuture<F> {
    root_id: usize,
    fut: Pin<Box<F>>,
}

impl<F: Future> Future for TrackedShutdownFuture<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let _guard = ActiveShutdownRootGuard::enter(self.root_id);
        self.fut.as_mut().poll(cx)
    }
}

#[inline]
pub(crate) fn track_active_shutdown<F: Future>(
    root: &RootState,
    fut: F,
) -> TrackedShutdownFuture<F> {
    TrackedShutdownFuture {
        root_id: root_identity(root),
        fut: Box::pin(fut),
    }
}

enum LazyTimer {
    Unarmed,
    #[cfg(not(target_arch = "wasm32"))]
    Coordinator(DeadlineRegistration),
    Custom(BoxFuture<'static, ()>),
    Disabled,
}

pub(crate) struct LazyDeadlineFuture<'a, F> {
    #[cfg(not(target_arch = "wasm32"))]
    root: &'a RootState,
    fut: Pin<Box<F>>,
    duration: Duration,
    sleep: Option<&'a SleepFn>,
    use_root_deadlines: bool,
    timer: LazyTimer,
}

impl<F: Future> Future for LazyDeadlineFuture<'_, F> {
    type Output = Result<F::Output, Duration>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(output) = self.fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }
        if matches!(self.timer, LazyTimer::Unarmed) {
            self.timer = if let Some(sleep_fn) = self.sleep {
                LazyTimer::Custom(sleep_fn(self.duration))
            } else if self.use_root_deadlines {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.root
                        .deadlines
                        .arm(self.duration)
                        .map_or(LazyTimer::Disabled, LazyTimer::Coordinator)
                }
                #[cfg(target_arch = "wasm32")]
                {
                    LazyTimer::Disabled
                }
            } else {
                LazyTimer::Disabled
            };
        }
        let timed_out = match &mut self.timer {
            LazyTimer::Unarmed | LazyTimer::Disabled => false,
            #[cfg(not(target_arch = "wasm32"))]
            LazyTimer::Coordinator(reg) => Pin::new(reg).poll(cx).is_ready(),
            LazyTimer::Custom(timer_fut) => timer_fut.as_mut().poll(cx).is_ready(),
        };
        if timed_out {
            Poll::Ready(Err(self.duration))
        } else {
            Poll::Pending
        }
    }
}

pub(crate) async fn run_with_lazy_deadline<F: Future>(
    _root: &RootState,
    duration: Option<Duration>,
    sleep: Option<&SleepFn>,
    use_root_deadlines: bool,
    fut: F,
) -> Result<F::Output, Duration> {
    match duration {
        Some(duration) if !duration.is_zero() && (sleep.is_some() || use_root_deadlines) => {
            LazyDeadlineFuture {
                #[cfg(not(target_arch = "wasm32"))]
                root: _root,
                fut: Box::pin(fut),
                duration,
                sleep,
                use_root_deadlines,
                timer: LazyTimer::Unarmed,
            }
            .await
        }
        _ => Ok(fut.await),
    }
}

async fn run_with_shutdown_phase_timeout<F: Future>(
    root: &RootState,
    fut: F,
) -> Result<F::Output, Duration> {
    let (dispose_timeout, sleep_owned, use_root_deadlines) = {
        let cfg = read(&root.timeouts);
        let sleep = if cfg.using_default_sleep {
            None
        } else {
            cfg.sleep.clone()
        };
        (cfg.dispose_timeout, sleep, cfg.using_default_sleep)
    };
    run_with_lazy_deadline(
        root,
        dispose_timeout,
        sleep_owned.as_ref(),
        use_root_deadlines,
        fut,
    )
    .await
}

fn push_timeout_error(errors: &mut Vec<String>, phase: &str, duration: Duration) {
    let timeout_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    errors.push(
        FiberError::timeout_with_details(Some("root".to_owned()), phase, timeout_ms, None)
            .to_string(),
    );
}

async fn run_shutdown_phase(
    root: &RootState,
    phase: &'static str,
    signal: Option<&str>,
    hooks: Vec<ShutdownHookFn>,
    errors: &mut Vec<String>,
) {
    if hooks.is_empty() {
        return;
    }
    let phase_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let phase_errors_for_run = Arc::clone(&phase_errors);
    let signal_owned = signal.map(str::to_owned);

    let run_fut = async move {
        let signal_ref = signal_owned.as_deref();
        for hook in hooks {
            let res = match std::panic::catch_unwind(AssertUnwindSafe(move || hook(signal_ref))) {
                Ok(fut) => AssertUnwindSafe(fut)
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|p| Err(CoreError::from_panic(p, phase))),
                Err(p) => Err(CoreError::from_panic(p, phase)),
            };
            if let Err(err) = res {
                lock(&phase_errors_for_run).push(err.to_string());
            }
        }
    };

    let timed_out = run_with_shutdown_phase_timeout(root, run_fut).await.err();
    errors.extend(std::mem::take(&mut *lock(&phase_errors)));
    if let Some(duration) = timed_out {
        push_timeout_error(errors, phase, duration);
    }
}

impl Context {
    #[track_caller]
    pub fn before_shutdown<F, Fut>(&self, hook: F) -> Result<Disposable, CoreError>
    where
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    {
        self.register_shutdown_hook(
            ShutdownHookPhase::BeforeShutdown,
            Box::new(move |s| Box::pin(hook(s))),
        )
    }

    #[track_caller]
    pub fn on_shutdown<F, Fut>(&self, hook: F) -> Result<Disposable, CoreError>
    where
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    {
        self.register_shutdown_hook(
            ShutdownHookPhase::OnShutdown,
            Box::new(move |s| Box::pin(hook(s))),
        )
    }

    #[track_caller]
    fn register_shutdown_hook(
        &self,
        phase: ShutdownHookPhase,
        hook: ShutdownHookFn,
    ) -> Result<Disposable, CoreError> {
        let owner = self.use_site();
        let root = Arc::clone(&owner.inner.root);
        let label = match phase {
            ShutdownHookPhase::BeforeShutdown => "ctx.before_shutdown()",
            ShutdownHookPhase::OnShutdown => "ctx.on_shutdown()",
        };
        owner.fiber().effect_in_context(
            &owner,
            move || {
                let (idx, generation) = lock(&root.shutdown).hooks_mut(phase).insert_back(hook);
                let root_for_dispose = Arc::clone(&root);
                Ok(EffectOutput::sync(move || {
                    lock(&root_for_dispose.shutdown)
                        .hooks_mut(phase)
                        .remove(idx, generation);
                    Ok(())
                }))
            },
            Some(label),
        )
    }

    pub async fn shutdown(&self, signal: Option<&str>) -> Result<(), CoreError> {
        let root_fiber = self.root().fiber().clone();
        self.shutdown_with_teardown(signal, move || async move { root_fiber.dispose().await })
            .await
    }

    pub async fn shutdown_with_teardown<F, Fut>(
        &self,
        signal: Option<&str>,
        teardown: F,
    ) -> Result<(), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), CoreError>>,
    {
        let root = Arc::clone(&self.inner.root);
        let should_run = {
            let mut state = lock(&root.shutdown);
            match &state.run_state {
                ShutdownRunState::Idle => {
                    state.run_state = ShutdownRunState::Running {
                        waiters: Vec::new(),
                    };
                    true
                }
                ShutdownRunState::Running { .. } => false,
                ShutdownRunState::Completed(res) => return res.clone(),
            }
        };
        if !should_run {
            return if is_shutdown_active_on_thread(&root) {
                Ok(())
            } else {
                WaitShutdownFuture { root }.await
            };
        }

        let guard = ShutdownCompletionGuard {
            root: Arc::clone(&root),
            completed: false,
        };
        let mut errors = Vec::new();

        let before_hooks = lock(&root.shutdown).before_shutdown.drain_back();
        track_active_shutdown(
            &root,
            run_shutdown_phase(&root, "before_shutdown", signal, before_hooks, &mut errors),
        )
        .await;

        let staged_on_shutdown = lock(&root.shutdown).on_shutdown.drain_back();

        let teardown_fut = track_active_shutdown(&root, async move { teardown().await });
        match run_with_shutdown_phase_timeout(&root, teardown_fut).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => errors.push(err.to_string()),
            Err(duration) => push_timeout_error(&mut errors, "teardown", duration),
        }

        let mut on_hooks = lock(&root.shutdown).on_shutdown.drain_back();
        on_hooks.extend(staged_on_shutdown);
        track_active_shutdown(
            &root,
            run_shutdown_phase(&root, "on_shutdown", signal, on_hooks, &mut errors),
        )
        .await;

        let result = if errors.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Aggregate(AggregateError::new(
                "shutdown", errors,
            )))
        };
        guard.finish(result)
    }
}
