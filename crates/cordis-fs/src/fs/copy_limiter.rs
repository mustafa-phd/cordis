use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

struct CopyLimiterState {
    available: usize,
    next_id: u64,
    waiters: VecDeque<(u64, Waker)>,
}

pub(super) struct CopyLimiter {
    state: Mutex<CopyLimiterState>,
}

impl CopyLimiter {
    pub(super) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CopyLimiterState {
                available: limit,
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        })
    }

    pub(super) fn acquire(self: &Arc<Self>) -> CopyAcquireFuture {
        CopyAcquireFuture {
            limiter: Arc::clone(self),
            id: None,
            acquired: false,
        }
    }
}

pub(super) struct CopyPermit {
    limiter: Arc<CopyLimiter>,
}

impl Drop for CopyPermit {
    fn drop(&mut self) {
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            state.available += 1;
            state.waiters.pop_front().map(|(_, w)| w)
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub(super) struct CopyAcquireFuture {
    limiter: Arc<CopyLimiter>,
    id: Option<u64>,
    acquired: bool,
}

impl Future for CopyAcquireFuture {
    type Output = CopyPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.available > 0 {
            if let Some(my_id) = this.id.take()
                && let Some(pos) = state.waiters.iter().position(|(id, _)| *id == my_id)
            {
                state.waiters.remove(pos);
            }
            state.available -= 1;
            this.acquired = true;
            return Poll::Ready(CopyPermit {
                limiter: Arc::clone(&this.limiter),
            });
        }
        match this.id {
            Some(my_id) => {
                if let Some((_, waker)) = state.waiters.iter_mut().find(|(id, _)| *id == my_id) {
                    waker.clone_from(cx.waker());
                } else {
                    state.waiters.push_back((my_id, cx.waker().clone()));
                }
            }
            None => {
                let id = state.next_id;
                state.next_id += 1;
                this.id = Some(id);
                state.waiters.push_back((id, cx.waker().clone()));
            }
        }
        Poll::Pending
    }
}

impl Drop for CopyAcquireFuture {
    fn drop(&mut self) {
        if self.acquired {
            return;
        }
        let Some(my_id) = self.id.take() else {
            return;
        };
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = state.waiters.iter().position(|(id, _)| *id == my_id) {
                state.waiters.remove(pos);
                None
            } else if state.available > 0 {
                state.waiters.pop_front().map(|(_, w)| w)
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
