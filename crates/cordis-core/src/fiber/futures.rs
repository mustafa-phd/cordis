use crate::context::RootState;
use crate::error::{CoreError, FiberError, UpdateSupersededError};
use crate::lock::write;
use crate::scheduler::{OneshotReceiver, push_waker_dedup};
use futures_util::future::BoxFuture;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use super::options::SleepFn;
use super::state::{Fiber, FiberSnapshot, ValidationState};

enum ArmedTimer {
    Unarmed,
    #[cfg(not(target_arch = "wasm32"))]
    Coordinator(crate::context::DeadlineRegistration),
    Custom(BoxFuture<'static, ()>),
    Disabled,
}

struct LazyTimeoutFuture<'a, F> {
    fiber: &'a Fiber,
    fut: Pin<Box<F>>,
    duration: Duration,
    sleep: Option<&'a SleepFn>,
    use_root_deadlines: bool,
    phase: &'static str,
    timer: ArmedTimer,
}

impl<F, T> Future for LazyTimeoutFuture<'_, F>
where
    F: Future<Output = Result<T, CoreError>>,
{
    type Output = Result<T, CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // Poll the inner future first: if it completes on its first poll, never arm a timer.
        if let Poll::Ready(res) = self.fut.as_mut().poll(cx) {
            return Poll::Ready(res);
        }

        if matches!(self.timer, ArmedTimer::Unarmed) {
            self.timer = if let Some(sleep_fn) = self.sleep {
                ArmedTimer::Custom(sleep_fn(self.duration))
            } else if self.use_root_deadlines {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    match self.fiber.inner.root.deadlines.arm(self.duration) {
                        Some(reg) => ArmedTimer::Coordinator(reg),
                        None => ArmedTimer::Disabled,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    ArmedTimer::Disabled
                }
            } else {
                ArmedTimer::Disabled
            };
        }

        let timed_out = match &mut self.timer {
            ArmedTimer::Unarmed | ArmedTimer::Disabled => false,
            #[cfg(not(target_arch = "wasm32"))]
            ArmedTimer::Coordinator(reg) => Pin::new(reg).poll(cx).is_ready(),
            ArmedTimer::Custom(timer_fut) => timer_fut.as_mut().poll(cx).is_ready(),
        };

        if timed_out {
            let timeout_ms = u64::try_from(self.duration.as_millis()).unwrap_or(u64::MAX);
            let missing = self.fiber.collect_timeout_missing();
            return Poll::Ready(Err(CoreError::Fiber(FiberError::timeout_with_details(
                Some(self.fiber.name()),
                self.phase,
                timeout_ms,
                missing,
            ))));
        }

        Poll::Pending
    }
}

pub(super) async fn run_with_timeout<T, F>(
    fiber: &Fiber,
    fut: F,
    timeout: Option<Duration>,
    sleep: Option<&SleepFn>,
    use_root_deadlines: bool,
    phase: &'static str,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, CoreError>>,
{
    let Some(duration) = timeout else {
        return fut.await;
    };
    if duration.is_zero() || (sleep.is_none() && !use_root_deadlines) {
        return fut.await;
    }
    LazyTimeoutFuture {
        fiber,
        fut: Box::pin(fut),
        duration,
        sleep,
        use_root_deadlines,
        phase,
        timer: ArmedTimer::Unarmed,
    }
    .await
}

/// Future returned by [`Fiber::settle`].
pub struct SettleFuture {
    pub(super) fiber: Fiber,
}

impl Future for SettleFuture {
    type Output = FiberSnapshot;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<FiberSnapshot> {
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            return Poll::Ready(self.fiber.snapshot());
        }
        {
            let mut data = write(&self.fiber.inner.data);
            if !data.has_inertia {
                return Poll::Ready(self.fiber.snapshot());
            }
            push_waker_dedup(&mut data.inertia_waiters, cx.waker());
        }
        self.fiber.inner.root.scheduler.register_waker(cx.waker());
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            Poll::Ready(self.fiber.snapshot())
        } else {
            Poll::Pending
        }
    }
}

pub(super) struct WaitInertia {
    pub(super) fiber: Fiber,
}

impl Future for WaitInertia {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        self.fiber.inner.root.scheduler.poll_pending(cx);
        if !self.fiber.has_inertia() {
            return Poll::Ready(());
        }
        {
            let mut data = write(&self.fiber.inner.data);
            if !data.has_inertia {
                return Poll::Ready(());
            }
            push_waker_dedup(&mut data.inertia_waiters, cx.waker());
        }
        self.fiber.inner.root.scheduler.register_waker(cx.waker());
        Poll::Pending
    }
}

/// Future returned by [`Fiber::update`].
pub struct UpdateFuture {
    pub(super) rx: OneshotReceiver<Result<(), CoreError>>,
    pub(super) root: Arc<RootState>,
}

impl Future for UpdateFuture {
    type Output = Result<(), CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.root.scheduler.poll_pending(cx);
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(res)) => Poll::Ready(res),
            Poll::Ready(Err(_)) => Poll::Ready(Err(CoreError::UpdateSuperseded(
                UpdateSupersededError::new(),
            ))),
            Poll::Pending => {
                self.root.scheduler.register_waker(cx.waker());
                Poll::Pending
            }
        }
    }
}

pub(super) struct WaitConfigWaker {
    pub(super) fiber: Fiber,
}

impl Future for WaitConfigWaker {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut data = write(&self.fiber.inner.data);
        let ready = if let Some(last) = data.pending_updates.last() {
            !matches!(last.validation, ValidationState::Pending { .. })
        } else {
            !matches!(data.validation, ValidationState::Pending { .. })
        };
        if ready {
            Poll::Ready(())
        } else {
            data.config_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

pub(super) struct WaitRelease {
    pub(super) fiber: Fiber,
}

impl Future for WaitRelease {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if !self.fiber.has_provision_dependents() {
            return Poll::Ready(());
        }
        push_waker_dedup(
            &mut write(&self.fiber.inner.data).release_waiters,
            cx.waker(),
        );
        if !self.fiber.has_provision_dependents() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

pub(super) struct WaitTasks {
    pub(super) fiber: Fiber,
}

impl Future for WaitTasks {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut data = write(&self.fiber.inner.data);
        if data.active_tasks == 0 {
            Poll::Ready(())
        } else {
            push_waker_dedup(&mut data.task_waiters, cx.waker());
            Poll::Pending
        }
    }
}
