//! Cooperative abort signaling (`AbortController`, `AbortSignal`, and O(1) listener slab).

use crate::lock::lock;
use crate::scheduler::push_waker_dedup;
use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, Waker};

enum AbortListener {
    Plain(Box<dyn FnOnce() + Send>),
    WithReason(Box<dyn FnOnce(&str) + Send>),
}

impl AbortListener {
    fn invoke(self, reason: &str) {
        match self {
            Self::Plain(f) => f(),
            Self::WithReason(f) => f(reason),
        }
    }
}

enum ListenerSlot {
    Occupied {
        generation: u64,
        listener: AbortListener,
    },
    Vacant {
        generation: u64,
        next_free: Option<usize>,
    },
}

#[derive(Default)]
struct AbortListenerSlab {
    slots: Vec<ListenerSlot>,
    free_head: Option<usize>,
    len: usize,
}

impl AbortListenerSlab {
    fn insert(&mut self, listener: AbortListener) -> (usize, u64) {
        self.len += 1;
        if let Some(index) = self.free_head {
            let ListenerSlot::Vacant {
                generation,
                next_free,
            } = self.slots[index]
            else {
                unreachable!("free_head must point to a vacant slab slot");
            };
            self.free_head = next_free;
            self.slots[index] = ListenerSlot::Occupied {
                generation,
                listener,
            };
            (index, generation)
        } else {
            let index = self.slots.len();
            self.slots.push(ListenerSlot::Occupied {
                generation: 1,
                listener,
            });
            (index, 1)
        }
    }

    fn remove(&mut self, index: usize, generation: u64) -> Option<AbortListener> {
        let slot = self.slots.get_mut(index)?;
        let ListenerSlot::Occupied {
            generation: slot_gen,
            ..
        } = slot
        else {
            return None;
        };
        if *slot_gen != generation {
            return None;
        }
        let next_gen = slot_gen.wrapping_add(1);
        let prev = std::mem::replace(
            slot,
            ListenerSlot::Vacant {
                generation: next_gen,
                next_free: self.free_head,
            },
        );
        self.free_head = Some(index);
        self.len -= 1;
        match prev {
            ListenerSlot::Occupied { listener, .. } => Some(listener),
            ListenerSlot::Vacant { .. } => None,
        }
    }

    fn drain(&mut self) -> Vec<AbortListener> {
        self.free_head = None;
        let count = std::mem::take(&mut self.len);
        let mut out = Vec::with_capacity(count);
        for slot in std::mem::take(&mut self.slots) {
            if let ListenerSlot::Occupied { listener, .. } = slot {
                out.push(listener);
            }
        }
        out
    }
}

struct AbortInner {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
    listeners: Mutex<AbortListenerSlab>,
    wakers: Mutex<Vec<Waker>>,
}

impl AbortInner {
    fn new(aborted: bool) -> Arc<Self> {
        Arc::new(Self {
            aborted: AtomicBool::new(aborted),
            reason: Mutex::new(None),
            listeners: Mutex::new(AbortListenerSlab::default()),
            wakers: Mutex::new(Vec::new()),
        })
    }

    fn resolved_reason(&self) -> String {
        lock(&self.reason)
            .clone()
            .unwrap_or_else(|| "aborted".to_owned())
    }

    fn poll_aborted(&self, cx: &mut TaskContext<'_>) -> bool {
        if self.aborted.load(Ordering::SeqCst) {
            return true;
        }
        push_waker_dedup(&mut lock(&self.wakers), cx.waker());
        self.aborted.load(Ordering::SeqCst)
    }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
    inner: Option<Weak<AbortInner>>,
    slot: usize,
    generation: u64,
}

impl std::fmt::Debug for AbortSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSubscription")
            .field("active", &self.inner.is_some())
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .finish()
    }
}

impl AbortSubscription {
    fn new(inner: Weak<AbortInner>, slot: usize, generation: u64) -> Self {
        Self {
            inner: Some(inner),
            slot,
            generation,
        }
    }

    fn inert() -> Self {
        Self {
            inner: None,
            slot: 0,
            generation: 0,
        }
    }

    pub fn detach(mut self) {
        self.inner = None;
    }

    #[doc(hidden)]
    pub fn slot_and_generation(&self) -> (usize, u64) {
        (self.slot, self.generation)
    }
}

impl Drop for AbortSubscription {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take().and_then(|w| w.upgrade()) {
            // Drop removed listener outside the slab mutex to avoid re-entrant deadlocks.
            let removed = lock(&inner.listeners).remove(self.slot, self.generation);
            drop(removed);
        }
    }
}

#[derive(Clone)]
pub struct AbortSignal {
    inner: Arc<AbortInner>,
}

impl std::fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl AbortSignal {
    #[doc(hidden)]
    pub fn new_for_test() -> Self {
        Self::new()
    }

    #[doc(hidden)]
    pub fn waker_count(&self) -> usize {
        lock(&self.inner.wakers).len()
    }

    #[doc(hidden)]
    pub fn listener_slot_count(&self) -> usize {
        lock(&self.inner.listeners).slots.len()
    }

    #[doc(hidden)]
    pub fn stale_subscription(&self, slot: usize, generation: u64) -> AbortSubscription {
        AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
    }

    #[doc(hidden)]
    pub fn weak_inner(&self) -> Weak<dyn Any + Send + Sync> {
        let erased: Arc<dyn Any + Send + Sync> = Arc::clone(&self.inner) as _;
        Arc::downgrade(&erased)
    }

    pub(crate) fn new() -> Self {
        Self {
            inner: AbortInner::new(false),
        }
    }

    pub(crate) fn already_aborted() -> Self {
        Self {
            inner: AbortInner::new(true),
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.inner.aborted.load(Ordering::SeqCst)
    }

    pub fn reason(&self) -> Option<String> {
        lock(&self.inner.reason).clone()
    }

    pub fn listener_count(&self) -> usize {
        lock(&self.inner.listeners).len
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    fn register_scoped(&self, listener: AbortListener) -> AbortSubscription {
        if self.is_aborted() {
            listener.invoke(&self.inner.resolved_reason());
            return AbortSubscription::inert();
        }
        let mut slot_entry = Some(listener);
        let sub = {
            let mut listeners = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let (slot, generation) = listeners.insert(slot_entry.take().unwrap());
                AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
            } else {
                AbortSubscription::inert()
            }
        };
        if let Some(l) = slot_entry {
            l.invoke(&self.inner.resolved_reason());
        }
        sub
    }

    pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, listener: F) -> AbortSubscription {
        self.register_scoped(AbortListener::Plain(Box::new(listener)))
    }

    pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(
        &self,
        listener: F,
    ) -> AbortSubscription {
        self.register_scoped(AbortListener::WithReason(Box::new(listener)))
    }

    pub fn on_abort<F: FnOnce() + Send + 'static>(&self, listener: F) {
        self.on_abort_scoped(listener).detach();
    }

    pub fn on_abort_with_reason<F: FnOnce(&str) + Send + 'static>(&self, listener: F) {
        self.on_abort_with_reason_scoped(listener).detach();
    }

    pub fn aborted(&self) -> AbortedFuture {
        AbortedFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn aborted_with_reason(&self) -> AbortedReasonFuture {
        AbortedReasonFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    pub(crate) fn trigger(&self) {
        self.trigger_with_reason(None);
    }

    pub(crate) fn trigger_with_reason(&self, reason: Option<String>) {
        let resolved_reason = {
            let mut reason_guard = lock(&self.inner.reason);
            if self.inner.aborted.swap(true, Ordering::SeqCst) {
                return;
            }
            match reason {
                Some(r) => {
                    *reason_guard = Some(r.clone());
                    r
                }
                None => "aborted".to_owned(),
            }
        };
        let listeners = lock(&self.inner.listeners).drain();
        let wakers = std::mem::take(&mut *lock(&self.inner.wakers));
        for listener in listeners {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                listener.invoke(&resolved_reason);
            }));
        }
        for waker in wakers {
            waker.wake();
        }
    }
}

#[derive(Clone, Debug)]
pub struct AbortController {
    signal: AbortSignal,
}

impl AbortController {
    pub fn new() -> Self {
        Self {
            signal: AbortSignal::new(),
        }
    }

    pub fn signal(&self) -> AbortSignal {
        self.signal.clone()
    }

    pub fn is_aborted(&self) -> bool {
        self.signal.is_aborted()
    }

    pub fn abort(&self) {
        self.signal.trigger();
    }

    pub fn abort_with_reason(&self, reason: impl Into<String>) {
        self.signal.trigger_with_reason(Some(reason.into()));
    }
}

impl Default for AbortController {
    fn default() -> Self {
        Self::new()
    }
}

pub struct AbortedFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.inner.poll_aborted(cx) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

pub struct AbortedReasonFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedReasonFuture {
    type Output = String;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
        if self.inner.poll_aborted(cx) {
            Poll::Ready(self.inner.resolved_reason())
        } else {
            Poll::Pending
        }
    }
}
