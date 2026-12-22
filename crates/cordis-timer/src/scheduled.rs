use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use cordis_core::lock::lock;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::scope::{TimerScope, TimerSubscription};

#[derive(Clone, Copy)]
enum ScheduleKind {
    Throttle { delay: Duration, no_trailing: bool },
    Debounce { delay: Duration },
}

pub(crate) struct ScheduledInner<A> {
    disposed: bool,
    pending_args: Option<A>,
    pending_deadline: Option<Instant>,
    update_last_call: bool,
    pub(crate) worker_started: bool,
    last_call: Option<Instant>,
    generation: u64,
    subscription: Option<TimerSubscription>,
}

struct WorkerExitGuard<A> {
    inner: Arc<Mutex<ScheduledInner<A>>>,
}

impl<A> Drop for WorkerExitGuard<A> {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.worker_started = false;
    }
}

fn dispose_inner<A>(inner: &Mutex<ScheduledInner<A>>, disposed: &AtomicBool, notify: &Notify) {
    let (subscription, dropped_args) = {
        let mut guard = inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.disposed = true;
        disposed.store(true, Ordering::Release);
        guard.generation = guard.generation.wrapping_add(1);
        guard.pending_deadline = None;
        (guard.subscription.take(), guard.pending_args.take())
    };
    notify.notify_one();
    drop(subscription);
    drop(dropped_args);
}

struct ScheduledDropGuard<A: Send + 'static> {
    inner: Arc<Mutex<ScheduledInner<A>>>,
    disposed: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl<A: Send + 'static> Drop for ScheduledDropGuard<A> {
    fn drop(&mut self) {
        dispose_inner(&self.inner, &self.disposed, &self.notify);
    }
}

#[doc(hidden)]
pub struct ScheduledWorkerProbe<A> {
    inner: Weak<Mutex<ScheduledInner<A>>>,
}

impl<A> ScheduledWorkerProbe<A> {
    pub fn is_worker_started(&self) -> bool {
        self.inner
            .upgrade()
            .is_some_and(|inner| lock(&inner).worker_started)
    }
}

/// Throttled or debounced callable handle with automatic fiber cleanup and manual `dispose()`.
pub struct Scheduled<A: Send + 'static> {
    scope: TimerScope,
    kind: ScheduleKind,
    callback: Arc<dyn Fn(A) + Send + Sync>,
    pub(crate) inner: Arc<Mutex<ScheduledInner<A>>>,
    disposed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    _drop_guard: Arc<ScheduledDropGuard<A>>,
}

impl<A: Send + 'static> Clone for Scheduled<A> {
    fn clone(&self) -> Self {
        Self {
            scope: self.scope.clone(),
            kind: self.kind,
            callback: Arc::clone(&self.callback),
            inner: Arc::clone(&self.inner),
            disposed: Arc::clone(&self.disposed),
            notify: Arc::clone(&self.notify),
            _drop_guard: Arc::clone(&self._drop_guard),
        }
    }
}

impl<A: Send + 'static> Scheduled<A> {
    #[doc(hidden)]
    pub fn is_worker_started(&self) -> bool {
        lock(&self.inner).worker_started
    }

    #[doc(hidden)]
    pub fn worker_probe(&self) -> ScheduledWorkerProbe<A> {
        ScheduledWorkerProbe {
            inner: Arc::downgrade(&self.inner),
        }
    }

    pub(crate) fn new_throttle(
        scope: TimerScope,
        delay: Duration,
        no_trailing: bool,
        callback: Arc<dyn Fn(A) + Send + Sync>,
    ) -> Self {
        Self::create(
            scope,
            ScheduleKind::Throttle { delay, no_trailing },
            callback,
        )
    }

    pub(crate) fn new_debounce(
        scope: TimerScope,
        delay: Duration,
        callback: Arc<dyn Fn(A) + Send + Sync>,
    ) -> Self {
        Self::create(scope, ScheduleKind::Debounce { delay }, callback)
    }

    fn create(
        scope: TimerScope,
        kind: ScheduleKind,
        callback: Arc<dyn Fn(A) + Send + Sync>,
    ) -> Self {
        let initially_disposed = scope.is_disposed();
        let disposed = Arc::new(AtomicBool::new(initially_disposed));
        let notify = Arc::new(Notify::new());
        let inner = Arc::new(Mutex::new(ScheduledInner {
            disposed: initially_disposed,
            pending_args: None,
            pending_deadline: None,
            update_last_call: false,
            worker_started: false,
            last_call: None,
            generation: 0,
            subscription: None,
        }));

        let inner_dispose = Arc::clone(&inner);
        let disposed_flag = Arc::clone(&disposed);
        let notify_dispose = Arc::clone(&notify);
        let subscription = scope.on_abort(move || {
            let dropped_args = {
                let mut guard = lock(&inner_dispose);
                guard.disposed = true;
                disposed_flag.store(true, Ordering::Release);
                guard.generation = guard.generation.wrapping_add(1);
                guard.pending_deadline = None;
                guard.pending_args.take()
            };
            notify_dispose.notify_one();
            drop(dropped_args);
        });
        let drop_sub = {
            let mut guard = lock(&inner);
            if guard.disposed {
                subscription
            } else {
                guard.subscription = subscription;
                None
            }
        };
        drop(drop_sub);

        let drop_guard = Arc::new(ScheduledDropGuard {
            inner: Arc::clone(&inner),
            disposed: Arc::clone(&disposed),
            notify: Arc::clone(&notify),
        });

        Self {
            scope,
            kind,
            callback,
            inner,
            disposed,
            notify,
            _drop_guard: drop_guard,
        }
    }

    /// Invokes the throttled or debounced wrapper with `args`.
    pub fn call(&self, args: A) {
        if self.disposed.load(Ordering::Acquire) || self.scope.is_disposed() {
            return;
        }

        let mut invoke_now: Option<A> = None;
        let mut replaced_args: Option<A> = None;
        let mut should_spawn = false;
        let mut should_notify = false;

        {
            let mut guard = lock(&self.inner);
            if guard.disposed || self.scope.is_disposed() {
                replaced_args = Some(args);
            } else {
                match self.kind {
                    ScheduleKind::Throttle { delay, no_trailing } => {
                        let now = Instant::now();
                        let should_run_now = match guard.last_call {
                            None => true,
                            Some(last) => now.saturating_duration_since(last) >= delay,
                        };
                        if should_run_now {
                            guard.last_call = Some(now);
                            if guard.pending_deadline.is_some() {
                                guard.generation = guard.generation.wrapping_add(1);
                                guard.pending_deadline = None;
                                replaced_args = guard.pending_args.take();
                                should_notify = guard.worker_started;
                            }
                            invoke_now = Some(args);
                        } else if !no_trailing {
                            let elapsed = now.saturating_duration_since(guard.last_call.unwrap());
                            let remaining = delay.saturating_sub(elapsed);
                            guard.generation = guard.generation.wrapping_add(1);
                            replaced_args = guard.pending_args.replace(args);
                            guard.pending_deadline = Some(now + remaining);
                            guard.update_last_call = true;
                            if !guard.worker_started {
                                guard.worker_started = true;
                                should_spawn = true;
                            } else {
                                should_notify = true;
                            }
                        } else {
                            replaced_args = Some(args);
                        }
                    }
                    ScheduleKind::Debounce { delay } => {
                        let now = Instant::now();
                        guard.generation = guard.generation.wrapping_add(1);
                        replaced_args = guard.pending_args.replace(args);
                        guard.pending_deadline = Some(now + delay);
                        guard.update_last_call = false;
                        if !guard.worker_started {
                            guard.worker_started = true;
                            should_spawn = true;
                        } else {
                            should_notify = true;
                        }
                    }
                }
            }
        }

        // Drop any replaced or discarded args outside the lock to prevent re-entrant Drop deadlocks.
        drop(replaced_args);

        if should_spawn {
            self.spawn_worker();
        } else if should_notify {
            self.notify.notify_one();
        }

        if let Some(args) = invoke_now {
            // Lock is released before invoking callback so re-entrant `call()`
            // can schedule a trailing timer without deadlock or losing its handle.
            (self.callback)(args);
        }
    }

    fn spawn_worker(&self) {
        let inner = Arc::clone(&self.inner);
        let scope = self.scope.clone();
        let disposed = Arc::clone(&self.disposed);
        let notify = Arc::clone(&self.notify);
        let callback = Arc::clone(&self.callback);

        let exit_guard = WorkerExitGuard {
            inner: Arc::clone(&inner),
        };

        tokio::spawn(async move {
            let _exit_guard = exit_guard;
            let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));

            loop {
                let mut notified = pin!(notify.notified());
                notified.as_mut().enable();

                if disposed.load(Ordering::Acquire) || scope.is_disposed() {
                    return;
                }

                let target = {
                    let guard = lock(&inner);
                    if guard.disposed || scope.is_disposed() {
                        return;
                    }
                    guard
                        .pending_deadline
                        .map(|deadline| (deadline, guard.generation))
                };

                let Some((deadline, expected_gen)) = target else {
                    notified.await;
                    continue;
                };

                sleep.as_mut().reset(deadline);

                let fired = poll_fn(|cx| {
                    if notified.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(false);
                    }
                    if sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(true);
                    }
                    Poll::Pending
                })
                .await;

                if !fired {
                    continue;
                }

                let args_to_run = {
                    let mut guard = lock(&inner);
                    if guard.disposed || scope.is_disposed() {
                        return;
                    }
                    if guard.generation != expected_gen {
                        continue;
                    }
                    guard.pending_deadline = None;
                    if guard.update_last_call {
                        guard.last_call = Some(Instant::now());
                    }
                    guard.pending_args.take()
                };

                if let Some(args) = args_to_run {
                    callback(args);
                }
            }
        });
    }

    /// Cancels any pending invocation and prevents future invocations.
    pub fn dispose(&self) {
        dispose_inner(&self.inner, &self.disposed, &self.notify);
    }
}
