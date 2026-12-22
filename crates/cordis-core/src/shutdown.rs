//! Three-phase graceful shutdown orchestration and O(1) intrusive hook registry.

#[cfg(not(target_arch = "wasm32"))]
use crate::context::DeadlineRegistration;
use crate::context::{Context, RootState};
use crate::disposable::{Disposable, EffectOutput};
use crate::error::{AggregateError, CoreError, FiberError};
use crate::fiber::SleepFn;
use crate::lock::{lock, read};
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

struct ShutdownHookNode {
    generation: u64,
    hook: Option<ShutdownHookFn>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe O(1) indexed intrusive doubly-linked list for shutdown lifecycle hooks.
///
/// Generational slot handles guarantee O(1) removal and prevent ABA removal bugs
/// when slots are recycled after unregistration or phase draining.
pub(crate) struct ShutdownHookList {
    nodes: Vec<ShutdownHookNode>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    next_generation: u64,
}

impl ShutdownHookList {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            len: 0,
            next_generation: 1,
        }
    }

    fn insert(&mut self, hook: ShutdownHookFn) -> (usize, u64) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let old_tail = self.tail;

        let idx = if let Some(slot) = self.free.pop() {
            let node = &mut self.nodes[slot];
            node.generation = generation;
            node.hook = Some(hook);
            node.prev = old_tail;
            node.next = None;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(ShutdownHookNode {
                generation,
                hook: Some(hook),
                prev: old_tail,
                next: None,
            });
            slot
        };

        if let Some(prev_tail) = old_tail {
            self.nodes[prev_tail].next = Some(idx);
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len += 1;
        (idx, generation)
    }

    fn remove(&mut self, idx: usize, generation: u64) -> bool {
        let Some(node) = self.nodes.get_mut(idx) else {
            return false;
        };
        if node.generation != generation || node.hook.is_none() {
            return false;
        }
        node.hook = None;
        let prev = node.prev.take();
        let next = node.next.take();

        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }
        self.len -= 1;
        self.free.push(idx);
        true
    }

    fn drain_lifo(&mut self) -> Vec<ShutdownHookFn> {
        let mut hooks = Vec::with_capacity(self.len);
        let mut cursor = self.tail;
        while let Some(idx) = cursor {
            let node = &mut self.nodes[idx];
            let prev = node.prev.take();
            node.next = None;
            if let Some(hook) = node.hook.take() {
                hooks.push(hook);
            }
            self.free.push(idx);
            cursor = prev;
        }
        self.head = None;
        self.tail = None;
        self.len = 0;
        hooks
    }
}

enum ShutdownRunState {
    Idle,
    Running { waiters: Vec<Waker> },
    Completed(Result<(), CoreError>),
}

pub(crate) struct ShutdownState {
    before_shutdown: ShutdownHookList,
    on_shutdown: ShutdownHookList,
    run_state: ShutdownRunState,
}

impl ShutdownState {
    pub(crate) fn new() -> Self {
        Self {
            before_shutdown: ShutdownHookList::new(),
            on_shutdown: ShutdownHookList::new(),
            run_state: ShutdownRunState::Idle,
        }
    }
}

struct ShutdownCompletionGuard {
    root: Arc<RootState>,
    completed: bool,
}

impl ShutdownCompletionGuard {
    fn finish(mut self, result: Result<(), CoreError>) -> Result<(), CoreError> {
        self.completed = true;
        let waiters = {
            let mut state = lock(&self.root.shutdown);
            let prev = std::mem::replace(
                &mut state.run_state,
                ShutdownRunState::Completed(result.clone()),
            );
            match prev {
                ShutdownRunState::Running { waiters } => waiters,
                _ => Vec::new(),
            }
        };
        for waker in waiters {
            waker.wake();
        }
        result
    }
}

impl Drop for ShutdownCompletionGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let waiters = {
            let mut state = lock(&self.root.shutdown);
            let prev = std::mem::replace(
                &mut state.run_state,
                ShutdownRunState::Completed(Err(CoreError::Aborted)),
            );
            match prev {
                ShutdownRunState::Running { waiters } => waiters,
                _ => Vec::new(),
            }
        };
        for waker in waiters {
            waker.wake();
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
        let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|roots| {
            roots.borrow_mut().push(root_id);
        });
        Self
    }
}

impl Drop for ActiveShutdownRootGuard {
    #[inline]
    fn drop(&mut self) {
        let _ = ACTIVE_SHUTDOWN_ROOTS.try_with(|roots| {
            roots.borrow_mut().pop();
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

enum ShutdownPhaseTimer {
    Unarmed,
    #[cfg(not(target_arch = "wasm32"))]
    Coordinator(DeadlineRegistration),
    Custom(BoxFuture<'static, ()>),
    Disabled,
}

struct ShutdownPhaseTimeoutFuture<'a, F> {
    #[cfg(not(target_arch = "wasm32"))]
    root: &'a RootState,
    fut: Pin<Box<F>>,
    duration: Duration,
    sleep: Option<&'a SleepFn>,
    use_root_deadlines: bool,
    timer: ShutdownPhaseTimer,
}

impl<F: Future> Future for ShutdownPhaseTimeoutFuture<'_, F> {
    type Output = Result<F::Output, Duration>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(output) = self.fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }

        if matches!(self.timer, ShutdownPhaseTimer::Unarmed) {
            self.timer = if let Some(sleep_fn) = self.sleep {
                ShutdownPhaseTimer::Custom(sleep_fn(self.duration))
            } else if self.use_root_deadlines {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    match self.root.deadlines.arm(self.duration) {
                        Some(reg) => ShutdownPhaseTimer::Coordinator(reg),
                        None => ShutdownPhaseTimer::Disabled,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    ShutdownPhaseTimer::Disabled
                }
            } else {
                ShutdownPhaseTimer::Disabled
            };
        }

        let timed_out = match &mut self.timer {
            ShutdownPhaseTimer::Unarmed | ShutdownPhaseTimer::Disabled => false,
            #[cfg(not(target_arch = "wasm32"))]
            ShutdownPhaseTimer::Coordinator(reg) => Pin::new(reg).poll(cx).is_ready(),
            ShutdownPhaseTimer::Custom(timer_fut) => timer_fut.as_mut().poll(cx).is_ready(),
        };

        if timed_out {
            return Poll::Ready(Err(self.duration));
        }

        Poll::Pending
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
    let sleep = sleep_owned.as_ref();

    match dispose_timeout {
        Some(duration) if !duration.is_zero() && (sleep.is_some() || use_root_deadlines) => {
            ShutdownPhaseTimeoutFuture {
                #[cfg(not(target_arch = "wasm32"))]
                root,
                fut: Box::pin(fut),
                duration,
                sleep,
                use_root_deadlines,
                timer: ShutdownPhaseTimer::Unarmed,
            }
            .await
        }
        _ => Ok(fut.await),
    }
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
            match std::panic::catch_unwind(AssertUnwindSafe(move || hook(signal_ref))) {
                Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        lock(&phase_errors_for_run).push(err.to_string());
                    }
                    Err(payload) => {
                        lock(&phase_errors_for_run)
                            .push(CoreError::from_panic(payload, phase).to_string());
                    }
                },
                Err(payload) => {
                    lock(&phase_errors_for_run)
                        .push(CoreError::from_panic(payload, phase).to_string());
                }
            }
        }
    };

    let timed_out_duration = run_with_shutdown_phase_timeout(root, run_fut).await.err();

    errors.extend(std::mem::take(&mut *lock(&phase_errors)));

    if let Some(duration) = timed_out_duration {
        let timeout_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        errors.push(
            FiberError::timeout_with_details(Some("root".to_owned()), phase, timeout_ms, None)
                .to_string(),
        );
    }
}

impl Context {
    /// Registers an asynchronous `before_shutdown` lifecycle hook executed in reverse
    /// registration order (LIFO) while all services and fibers remain active.
    ///
    /// The returned [`Disposable`] is bound to the caller's fiber so disposing or
    /// reloading that fiber automatically unregisters the hook in O(1) time.
    #[track_caller]
    pub fn before_shutdown<F, Fut>(&self, hook: F) -> Result<Disposable, CoreError>
    where
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    {
        self.register_shutdown_hook(
            ShutdownHookPhase::BeforeShutdown,
            Box::new(move |signal| Box::pin(hook(signal))),
        )
    }

    /// Registers an asynchronous `on_shutdown` lifecycle hook executed in reverse
    /// registration order (LIFO) after fiber tree disposal settles.
    ///
    /// The returned [`Disposable`] is bound to the caller's fiber so disposing or
    /// reloading that fiber prior to shutdown automatically unregisters the hook in O(1) time.
    #[track_caller]
    pub fn on_shutdown<F, Fut>(&self, hook: F) -> Result<Disposable, CoreError>
    where
        F: FnOnce(Option<&str>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
    {
        self.register_shutdown_hook(
            ShutdownHookPhase::OnShutdown,
            Box::new(move |signal| Box::pin(hook(signal))),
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
                let (idx, generation) = {
                    let mut state = lock(&root.shutdown);
                    match phase {
                        ShutdownHookPhase::BeforeShutdown => state.before_shutdown.insert(hook),
                        ShutdownHookPhase::OnShutdown => state.on_shutdown.insert(hook),
                    }
                };
                let root_for_dispose = Arc::clone(&root);
                Ok(EffectOutput::sync(move || {
                    let mut state = lock(&root_for_dispose.shutdown);
                    match phase {
                        ShutdownHookPhase::BeforeShutdown => {
                            state.before_shutdown.remove(idx, generation);
                        }
                        ShutdownHookPhase::OnShutdown => {
                            state.on_shutdown.remove(idx, generation);
                        }
                    }
                    Ok(())
                }))
            },
            Some(label),
        )
    }

    /// Executes an idempotent, single-flight three-phase graceful shutdown:
    ///
    /// 1. Runs all `before_shutdown` hooks in LIFO order while services and fibers remain active.
    /// 2. Disposes the root fiber tree through the standard disposal path.
    /// 3. Runs all `on_shutdown` hooks in LIFO order after fiber disposal settles.
    ///
    /// Concurrent or repeated calls join the active shutdown run and receive the same result
    /// without invoking hooks more than once.
    pub async fn shutdown(&self, signal: Option<&str>) -> Result<(), CoreError> {
        let root_fiber = self.root().fiber().clone();
        self.shutdown_with_teardown(signal, move || async move { root_fiber.dispose().await })
            .await
    }

    /// Executes the same idempotent, single-flight three-phase graceful shutdown as
    /// [`Context::shutdown`], allowing a host runtime (such as `cordis-cli`) to run custom
    /// fiber/plugin teardown between the `before_shutdown` and `on_shutdown` phases.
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
            if is_shutdown_active_on_thread(&root) {
                return Ok(());
            }
            return WaitShutdownFuture { root }.await;
        }

        let guard = ShutdownCompletionGuard {
            root: Arc::clone(&root),
            completed: false,
        };
        let mut errors = Vec::new();

        // Phase 1: Run `before_shutdown` hooks in LIFO order while all services & fibers remain active.
        let before_hooks = lock(&root.shutdown).before_shutdown.drain_lifo();
        track_active_shutdown(
            &root,
            run_shutdown_phase(&root, "before_shutdown", signal, before_hooks, &mut errors),
        )
        .await;

        // Stage registered `on_shutdown` hooks before fiber disposal so tearing down child fibers
        // does not unregister hooks that are meant to run in Phase 3.
        let staged_on_shutdown = lock(&root.shutdown).on_shutdown.drain_lifo();

        // Phase 2: Dispose the fiber tree / runtime resources.
        let teardown_fut = track_active_shutdown(&root, async move { teardown().await });
        match run_with_shutdown_phase_timeout(&root, teardown_fut).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                errors.push(err.to_string());
            }
            Err(duration) => {
                let timeout_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
                errors.push(
                    FiberError::timeout_with_details(
                        Some("root".to_owned()),
                        "teardown",
                        timeout_ms,
                        None,
                    )
                    .to_string(),
                );
            }
        }

        // Phase 3: Run `on_shutdown` hooks in LIFO order after teardown settles.
        let mut on_hooks = lock(&root.shutdown).on_shutdown.drain_lifo();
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
