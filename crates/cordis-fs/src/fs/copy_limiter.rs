use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

struct WaiterNode {
    id: u64,
    waker: Waker,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe O(1) index-based doubly-linked FIFO waiter slab with per-node generation IDs.
struct WaiterSlab {
    nodes: Vec<Option<WaiterNode>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl WaiterSlab {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn push_back(&mut self, id: u64, waker: Waker) -> usize {
        let prev = self.tail;
        let node = WaiterNode {
            id,
            waker,
            prev,
            next: None,
        };
        let slot = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        if let Some(old_tail) = prev {
            if let Some(tail_node) = self.nodes[old_tail].as_mut() {
                tail_node.next = Some(slot);
            }
        } else {
            self.head = Some(slot);
        }
        self.tail = Some(slot);
        slot
    }

    fn pop_front(&mut self) -> Option<Waker> {
        let slot = self.head?;
        let node = self.nodes[slot].take()?;
        self.head = node.next;
        if let Some(next_slot) = node.next {
            if let Some(next_node) = self.nodes[next_slot].as_mut() {
                next_node.prev = None;
            }
        } else {
            self.tail = None;
        }
        self.free.push(slot);
        Some(node.waker)
    }

    fn update_waker_if_matches(&mut self, slot: usize, id: u64, waker: &Waker) -> bool {
        if let Some(Some(node)) = self.nodes.get_mut(slot)
            && node.id == id
        {
            node.waker.clone_from(waker);
            return true;
        }
        false
    }

    fn remove_if_matches(&mut self, slot: usize, id: u64) -> bool {
        let matches = self
            .nodes
            .get(slot)
            .and_then(|entry| entry.as_ref())
            .is_some_and(|node| node.id == id);
        if !matches {
            return false;
        }
        let Some(node) = self.nodes[slot].take() else {
            return false;
        };
        if let Some(prev_slot) = node.prev {
            if let Some(prev_node) = self.nodes[prev_slot].as_mut() {
                prev_node.next = node.next;
            }
        } else {
            self.head = node.next;
        }
        if let Some(next_slot) = node.next {
            if let Some(next_node) = self.nodes[next_slot].as_mut() {
                next_node.prev = node.prev;
            }
        } else {
            self.tail = node.prev;
        }
        self.free.push(slot);
        true
    }

    fn slot_count(&self) -> usize {
        self.nodes.len()
    }
}

struct CopyLimiterState {
    available: usize,
    next_id: u64,
    waiters: WaiterSlab,
}

pub struct CopyLimiter {
    state: Mutex<CopyLimiterState>,
}

impl CopyLimiter {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CopyLimiterState {
                available: limit,
                next_id: 0,
                waiters: WaiterSlab::new(),
            }),
        })
    }

    pub fn acquire(self: &Arc<Self>) -> CopyAcquireFuture {
        CopyAcquireFuture {
            limiter: Arc::clone(self),
            waiter: None,
            acquired: false,
        }
    }

    #[doc(hidden)]
    pub fn waiter_slab_slots(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waiters
            .slot_count()
    }
}

pub struct CopyPermit {
    limiter: Arc<CopyLimiter>,
}

impl Drop for CopyPermit {
    fn drop(&mut self) {
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            state.available += 1;
            state.waiters.pop_front()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub struct CopyAcquireFuture {
    limiter: Arc<CopyLimiter>,
    waiter: Option<(usize, u64)>,
    acquired: bool,
}

impl Future for CopyAcquireFuture {
    type Output = CopyPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.available > 0 {
            if let Some((slot, id)) = this.waiter.take() {
                state.waiters.remove_if_matches(slot, id);
            }
            state.available -= 1;
            this.acquired = true;
            return Poll::Ready(CopyPermit {
                limiter: Arc::clone(&this.limiter),
            });
        }
        match this.waiter {
            Some((slot, id)) => {
                if !state.waiters.update_waker_if_matches(slot, id, cx.waker()) {
                    let new_slot = state.waiters.push_back(id, cx.waker().clone());
                    this.waiter = Some((new_slot, id));
                }
            }
            None => {
                let id = state.next_id;
                state.next_id = state.next_id.wrapping_add(1);
                let slot = state.waiters.push_back(id, cx.waker().clone());
                this.waiter = Some((slot, id));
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
        let Some((slot, id)) = self.waiter.take() else {
            return;
        };
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.waiters.remove_if_matches(slot, id) {
                None
            } else if state.available > 0 {
                state.waiters.pop_front()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
