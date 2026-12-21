use crate::fiber::SleepFn;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::time::Duration;

/// Default deadline for component activation (`apply`), matching Fastify `pluginTimeout`.
pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);

/// Default deadline for fiber teardown (`dispose`).
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

#[cfg(not(target_arch = "wasm32"))]
struct DeadlineState {
    next_id: u64,
    entries: std::collections::BTreeMap<(tokio::time::Instant, u64), Option<std::task::Waker>>,
    driver_running: bool,
    driver_deadline: Option<tokio::time::Instant>,
    driver_waker: Option<std::task::Waker>,
}

#[cfg(not(target_arch = "wasm32"))]
struct DeadlineDriverFuture {
    state: Arc<std::sync::Mutex<DeadlineState>>,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    sleep_target: Option<tokio::time::Instant>,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::future::Future for DeadlineDriverFuture {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        use std::task::Poll;
        let this = self.get_mut();
        loop {
            let now = tokio::time::Instant::now();
            let (to_wake, earliest) = {
                let mut state = crate::lock::lock(&this.state);
                let mut to_wake = Vec::new();
                while let Some((&(deadline, _), _)) = state.entries.first_key_value() {
                    if deadline <= now {
                        if let Some((_, Some(w))) = state.entries.pop_first() {
                            to_wake.push(w);
                        }
                    } else {
                        break;
                    }
                }
                if let Some(&(earliest, _)) = state.entries.keys().next() {
                    state.driver_deadline = Some(earliest);
                    state.driver_waker = Some(cx.waker().clone());
                    (to_wake, Some(earliest))
                } else {
                    state.driver_running = false;
                    state.driver_deadline = None;
                    state.driver_waker = None;
                    (to_wake, None)
                }
            };

            for w in to_wake {
                w.wake();
            }

            let Some(earliest) = earliest else {
                return Poll::Ready(());
            };

            if let Some(sleep) = this.sleep.as_mut() {
                if this.sleep_target != Some(earliest) {
                    sleep.as_mut().reset(earliest);
                    this.sleep_target = Some(earliest);
                }
            } else {
                match std::panic::catch_unwind(|| tokio::time::sleep_until(earliest)) {
                    Ok(sleep) => {
                        this.sleep = Some(Box::pin(sleep));
                        this.sleep_target = Some(earliest);
                    }
                    Err(_) => {
                        let mut state = crate::lock::lock(&this.state);
                        state.driver_running = false;
                        state.driver_deadline = None;
                        state.driver_waker = None;
                        return Poll::Ready(());
                    }
                }
            }

            if this
                .sleep
                .as_mut()
                .expect("sleep initialized above")
                .as_mut()
                .poll(cx)
                .is_pending()
            {
                return Poll::Pending;
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct DeadlineRegistration {
    state: Arc<std::sync::Mutex<DeadlineState>>,
    key: (tokio::time::Instant, u64),
    completed: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::future::Future for DeadlineRegistration {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        use std::task::Poll;
        let this = self.get_mut();
        if this.completed {
            return Poll::Ready(());
        }
        let mut state = crate::lock::lock(&this.state);
        if let Some(slot) = state.entries.get_mut(&this.key) {
            if tokio::time::Instant::now() >= this.key.0 {
                state.entries.remove(&this.key);
                this.completed = true;
                return Poll::Ready(());
            }
            *slot = Some(cx.waker().clone());
            Poll::Pending
        } else {
            this.completed = true;
            Poll::Ready(())
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DeadlineRegistration {
    fn drop(&mut self) {
        if !self.completed {
            let wake_driver = {
                let mut state = crate::lock::lock(&self.state);
                state.entries.remove(&self.key);
                if state.entries.is_empty() {
                    state.driver_waker.take()
                } else {
                    None
                }
            };
            if let Some(w) = wake_driver {
                w.wake();
            }
        }
    }
}

/// Shared per-root deadline coordinator that multiplexes default Tokio fiber timeouts
/// onto a single lazily-spawned `tokio::time::Sleep` driver.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct RootDeadlineCoordinator {
    state: Arc<std::sync::Mutex<DeadlineState>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RootDeadlineCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(DeadlineState {
                next_id: 1,
                entries: std::collections::BTreeMap::new(),
                driver_running: false,
                driver_deadline: None,
                driver_waker: None,
            })),
        }
    }

    pub(crate) fn arm(&self, duration: Duration) -> Option<DeadlineRegistration> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let deadline = tokio::time::Instant::now() + duration;
        let (key, should_spawn, wake_driver) = {
            let mut state = crate::lock::lock(&self.state);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let key = (deadline, id);
            state.entries.insert(key, None);
            if !state.driver_running {
                state.driver_running = true;
                state.driver_deadline = Some(deadline);
                (key, true, None)
            } else if state.driver_deadline.is_none_or(|d| deadline < d) {
                state.driver_deadline = Some(deadline);
                (key, false, state.driver_waker.take())
            } else {
                (key, false, None)
            }
        };
        if should_spawn {
            handle.spawn(DeadlineDriverFuture {
                state: Arc::clone(&self.state),
                sleep: None,
                sleep_target: None,
            });
        } else if let Some(w) = wake_driver {
            w.wake();
        }
        Some(DeadlineRegistration {
            state: Arc::clone(&self.state),
            key,
            completed: false,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn default_sleep_fn() -> Option<SleepFn> {
    Some(Arc::new(|duration: Duration| {
        if tokio::runtime::Handle::try_current().is_ok()
            && let Ok(sleep) = std::panic::catch_unwind(|| tokio::time::sleep(duration))
        {
            return Box::pin(sleep);
        }
        Box::pin(futures_util::future::pending())
    }))
}

#[cfg(target_arch = "wasm32")]
fn default_sleep_fn() -> Option<SleepFn> {
    None
}

pub(super) fn normalize_timeout(timeout: Option<Duration>) -> Option<Duration> {
    timeout.filter(|d| !d.is_zero())
}

pub(crate) struct TimeoutConfig {
    pub(crate) apply_timeout: Option<Duration>,
    pub(crate) dispose_timeout: Option<Duration>,
    pub(crate) sleep: Option<SleepFn>,
    pub(crate) using_default_sleep: bool,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            apply_timeout: Some(DEFAULT_APPLY_TIMEOUT),
            dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT),
            sleep: default_sleep_fn(),
            using_default_sleep: cfg!(not(target_arch = "wasm32")),
        }
    }
}
