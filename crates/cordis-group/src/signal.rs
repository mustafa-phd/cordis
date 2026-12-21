use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

use cordis_core::lock::lock;

struct CompletionState {
    done: bool,
    waiters: Vec<Waker>,
}

/// Lightweight shared completion signal allowing multiple waiters to observe
/// a single spawned background task without double-polling its future.
#[derive(Clone)]
pub(crate) struct CompletionSignal {
    inner: Arc<Mutex<CompletionState>>,
}

impl CompletionSignal {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(CompletionState {
                done: false,
                waiters: Vec::new(),
            })),
        }
    }

    pub(crate) fn complete(&self) {
        let waiters = {
            let mut state = lock(&self.inner);
            if state.done {
                return;
            }
            state.done = true;
            std::mem::take(&mut state.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }

    pub(crate) fn wait(&self) -> CompletionWait {
        CompletionWait {
            inner: Arc::clone(&self.inner),
        }
    }
}

pub(crate) struct CompletionWait {
    inner: Arc<Mutex<CompletionState>>,
}

impl Future for CompletionWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut state = lock(&self.inner);
        if state.done {
            Poll::Ready(())
        } else {
            if !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                state.waiters.push(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}
