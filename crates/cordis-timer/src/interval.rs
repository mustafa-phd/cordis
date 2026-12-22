use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cordis_core::lock::lock;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::TimerError;
use crate::scope::{TimerScope, TimerSubscription};
use crate::service::normalize_interval_delay;

#[derive(Clone)]
pub enum StreamDone {
    Returned,
    Error(TimerError),
}

pub struct IntervalState {
    pub done: Option<StreamDone>,
    pub waiters: VecDeque<oneshot::Sender<Result<Option<()>, TimerError>>>,
    pub abort: Option<AbortHandle>,
    pub subscription: Option<TimerSubscription>,
}

pub struct TickerDropGuard {
    pub state: Arc<Mutex<IntervalState>>,
}

impl Drop for TickerDropGuard {
    fn drop(&mut self) {
        let waiters = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.done.is_some() {
                return;
            }
            guard.done = Some(StreamDone::Error(TimerError::Disposed));
            std::mem::take(&mut guard.waiters)
        };
        for tx in waiters {
            let _ = tx.send(Err(TimerError::Disposed));
        }
    }
}

/// Async interval stream mirroring `packages/timer/src/index.ts:L85-L125`.
#[derive(Clone)]
pub struct IntervalStream {
    state: Arc<Mutex<IntervalState>>,
}

impl IntervalStream {
    pub(crate) fn new(scope: TimerScope, delay: Duration) -> Self {
        let state = Arc::new(Mutex::new(IntervalState {
            done: if scope.is_disposed() {
                Some(StreamDone::Error(TimerError::Disposed))
            } else {
                None
            },
            waiters: VecDeque::new(),
            abort: None,
            subscription: None,
        }));

        if !scope.is_disposed() {
            let state_task = Arc::clone(&state);
            let drop_guard = TickerDropGuard {
                state: Arc::clone(&state_task),
            };
            let delay = normalize_interval_delay(delay);
            let start = Instant::now() + delay;
            let join = tokio::spawn(async move {
                let _drop_guard = drop_guard;
                let mut ticker = tokio::time::interval_at(start, delay);
                loop {
                    ticker.tick().await;
                    let mut guard = lock(&state_task);
                    if guard.done.is_some() {
                        break;
                    }
                    while let Some(tx) = guard.waiters.pop_front() {
                        if tx.send(Ok(Some(()))).is_ok() {
                            break;
                        }
                    }
                }
            });

            let abort = join.abort_handle();
            lock(&state).abort = Some(abort.clone());

            let state_dispose = Arc::clone(&state);
            let subscription = scope.on_abort(move || {
                abort.abort();
                let waiters = {
                    let mut guard = lock(&state_dispose);
                    if guard.done.is_some() {
                        return;
                    }
                    guard.done = Some(StreamDone::Error(TimerError::Disposed));
                    std::mem::take(&mut guard.waiters)
                };
                for tx in waiters {
                    let _ = tx.send(Err(TimerError::Disposed));
                }
            });
            let drop_sub = {
                let mut guard = lock(&state);
                if guard.done.is_some() {
                    subscription
                } else {
                    guard.subscription = subscription;
                    None
                }
            };
            drop(drop_sub);
        }

        Self { state }
    }

    /// Awaits the next tick (`Ok(Some(()))`), stream completion (`Ok(None)`), or error.
    pub async fn next(&self) -> Result<Option<()>, TimerError> {
        let rx = {
            let mut guard = lock(&self.state);
            match &guard.done {
                None => {
                    let (tx, rx) = oneshot::channel();
                    guard.waiters.push_back(tx);
                    rx
                }
                Some(StreamDone::Returned) => return Ok(None),
                Some(StreamDone::Error(err)) => return Err(err.clone()),
            }
        };
        rx.await.unwrap_or(Err(TimerError::Disposed))
    }

    /// Gracefully terminates the stream, resolving all pending and future reads with `Ok(None)`.
    pub fn return_stream(&self) {
        let (waiters, abort, subscription) = {
            let mut guard = lock(&self.state);
            if guard.done.is_none() {
                guard.done = Some(StreamDone::Returned);
            }
            (
                std::mem::take(&mut guard.waiters),
                guard.abort.take(),
                guard.subscription.take(),
            )
        };
        if let Some(a) = abort {
            a.abort();
        }
        drop(subscription);
        for tx in waiters {
            let _ = tx.send(Ok(None));
        }
    }

    /// Terminates the stream with an error, rejecting all pending and future reads.
    pub fn throw_stream(&self, reason: impl Into<String>) {
        let err = TimerError::Thrown(reason.into());
        let (waiters, abort, subscription) = {
            let mut guard = lock(&self.state);
            if guard.done.is_none() {
                guard.done = Some(StreamDone::Error(err.clone()));
            }
            (
                std::mem::take(&mut guard.waiters),
                guard.abort.take(),
                guard.subscription.take(),
            )
        };
        if let Some(a) = abort {
            a.abort();
        }
        drop(subscription);
        for tx in waiters {
            let _ = tx.send(Err(err.clone()));
        }
    }
}
