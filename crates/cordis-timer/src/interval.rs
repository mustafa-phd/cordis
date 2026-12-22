use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use cordis_core::lock::lock;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::TimerError;
use crate::scope::{TimerScope, TimerSubscription};
use crate::service::normalize_interval_delay;

pub type WaiterTx = oneshot::Sender<Result<Option<()>, TimerError>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaiterToken {
    index: usize,
    generation: u64,
}

enum WaiterSlot {
    Occupied {
        generation: u64,
        tx: WaiterTx,
        prev: Option<usize>,
        next: Option<usize>,
    },
    Vacant {
        next_free: Option<usize>,
    },
}

/// Safe O(1) indexed free-list doubly-linked FIFO queue for pending interval waiters.
#[derive(Default)]
pub struct WaiterQueue {
    slots: Vec<WaiterSlot>,
    head: Option<usize>,
    tail: Option<usize>,
    free_head: Option<usize>,
    len: usize,
    next_generation: u64,
}

impl WaiterQueue {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn push_back(&mut self, tx: WaiterTx) -> WaiterToken {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        let old_tail = self.tail;

        let idx = if let Some(free_idx) = self.free_head {
            let next_free = match self.slots[free_idx] {
                WaiterSlot::Vacant { next_free } => next_free,
                WaiterSlot::Occupied { .. } => unreachable!("free list entry must be vacant"),
            };
            self.free_head = next_free;
            self.slots[free_idx] = WaiterSlot::Occupied {
                generation,
                tx,
                prev: old_tail,
                next: None,
            };
            free_idx
        } else {
            let new_idx = self.slots.len();
            self.slots.push(WaiterSlot::Occupied {
                generation,
                tx,
                prev: old_tail,
                next: None,
            });
            new_idx
        };

        if let Some(tail_idx) = old_tail {
            if let WaiterSlot::Occupied { next, .. } = &mut self.slots[tail_idx] {
                *next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len += 1;

        WaiterToken {
            index: idx,
            generation,
        }
    }

    pub fn pop_front(&mut self) -> Option<WaiterTx> {
        let head_idx = self.head?;
        let slot = std::mem::replace(
            &mut self.slots[head_idx],
            WaiterSlot::Vacant {
                next_free: self.free_head,
            },
        );
        self.free_head = Some(head_idx);

        let (tx, next) = match slot {
            WaiterSlot::Occupied { tx, next, .. } => (tx, next),
            WaiterSlot::Vacant { .. } => unreachable!("head slot must be occupied"),
        };

        self.head = next;
        if let Some(next_idx) = next {
            if let WaiterSlot::Occupied { prev, .. } = &mut self.slots[next_idx] {
                *prev = None;
            }
        } else {
            self.tail = None;
        }
        self.len -= 1;

        Some(tx)
    }

    pub fn remove(&mut self, token: WaiterToken) -> Option<WaiterTx> {
        let Some(WaiterSlot::Occupied { generation, .. }) = self.slots.get(token.index) else {
            return None;
        };
        if *generation != token.generation {
            return None;
        }

        let slot = std::mem::replace(
            &mut self.slots[token.index],
            WaiterSlot::Vacant {
                next_free: self.free_head,
            },
        );
        self.free_head = Some(token.index);

        let (tx, prev, next) = match slot {
            WaiterSlot::Occupied { tx, prev, next, .. } => (tx, prev, next),
            WaiterSlot::Vacant { .. } => unreachable!("verified occupied slot"),
        };

        if let Some(prev_idx) = prev {
            if let WaiterSlot::Occupied {
                next: prev_next, ..
            } = &mut self.slots[prev_idx]
            {
                *prev_next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(next_idx) = next {
            if let WaiterSlot::Occupied {
                prev: next_prev, ..
            } = &mut self.slots[next_idx]
            {
                *next_prev = prev;
            }
        } else {
            self.tail = prev;
        }

        self.len -= 1;
        Some(tx)
    }
}

pub struct WaiterQueueIntoIter {
    queue: WaiterQueue,
}

impl Iterator for WaiterQueueIntoIter {
    type Item = WaiterTx;

    fn next(&mut self) -> Option<Self::Item> {
        self.queue.pop_front()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.queue.len, Some(self.queue.len))
    }
}

impl ExactSizeIterator for WaiterQueueIntoIter {
    fn len(&self) -> usize {
        self.queue.len
    }
}

impl IntoIterator for WaiterQueue {
    type Item = WaiterTx;
    type IntoIter = WaiterQueueIntoIter;

    fn into_iter(self) -> Self::IntoIter {
        WaiterQueueIntoIter { queue: self }
    }
}

#[derive(Clone)]
pub enum StreamDone {
    Returned,
    Error(TimerError),
}

pub struct IntervalState {
    pub done: Option<StreamDone>,
    pub waiters: WaiterQueue,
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

struct IntervalDropGuard {
    state: Arc<Mutex<IntervalState>>,
}

impl Drop for IntervalDropGuard {
    fn drop(&mut self) {
        let (waiters, abort, subscription) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.done.is_none() {
                guard.done = Some(StreamDone::Error(TimerError::Disposed));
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
            let _ = tx.send(Err(TimerError::Disposed));
        }
    }
}

struct WaiterCancelGuard<'a> {
    state: &'a Mutex<IntervalState>,
    token: Option<WaiterToken>,
}

impl Drop for WaiterCancelGuard<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            let removed = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.waiters.remove(token)
            };
            drop(removed);
        }
    }
}

#[doc(hidden)]
pub struct IntervalProbe {
    state: Weak<Mutex<IntervalState>>,
    abort: Option<AbortHandle>,
}

impl IntervalProbe {
    pub fn is_ticker_finished(&self) -> bool {
        self.abort.as_ref().is_none_or(AbortHandle::is_finished)
    }

    pub fn is_state_dropped(&self) -> bool {
        self.state.strong_count() == 0
    }
}

/// Async interval stream mirroring `packages/timer/src/index.ts:L85-L125`.
#[derive(Clone)]
pub struct IntervalStream {
    state: Arc<Mutex<IntervalState>>,
    _drop_guard: Arc<IntervalDropGuard>,
}

impl IntervalStream {
    #[doc(hidden)]
    pub fn waiter_count(&self) -> usize {
        lock(&self.state).waiters.len()
    }

    #[doc(hidden)]
    pub fn waiter_slot_count(&self) -> usize {
        lock(&self.state).waiters.slot_count()
    }

    #[doc(hidden)]
    pub fn probe(&self) -> IntervalProbe {
        let abort = lock(&self.state).abort.clone();
        IntervalProbe {
            state: Arc::downgrade(&self.state),
            abort,
        }
    }

    pub(crate) fn new(scope: TimerScope, delay: Duration) -> Self {
        let state = Arc::new(Mutex::new(IntervalState {
            done: if scope.is_disposed() {
                Some(StreamDone::Error(TimerError::Disposed))
            } else {
                None
            },
            waiters: WaiterQueue::new(),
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

        let handle_drop_guard = Arc::new(IntervalDropGuard {
            state: Arc::clone(&state),
        });

        Self {
            state,
            _drop_guard: handle_drop_guard,
        }
    }

    /// Awaits the next tick (`Ok(Some(()))`), stream completion (`Ok(None)`), or error.
    pub async fn next(&self) -> Result<Option<()>, TimerError> {
        let (rx, mut cancel_guard) = {
            let mut guard = lock(&self.state);
            match &guard.done {
                None => {
                    let (tx, rx) = oneshot::channel();
                    let token = guard.waiters.push_back(tx);
                    (
                        rx,
                        WaiterCancelGuard {
                            state: &self.state,
                            token: Some(token),
                        },
                    )
                }
                Some(StreamDone::Returned) => return Ok(None),
                Some(StreamDone::Error(err)) => return Err(err.clone()),
            }
        };
        let result = rx.await.unwrap_or(Err(TimerError::Disposed));
        cancel_guard.token = None;
        result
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
