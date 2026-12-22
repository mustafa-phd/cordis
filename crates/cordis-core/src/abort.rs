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

struct AbortListenerSlab {
    slots: Vec<ListenerSlot>,
    free_head: Option<usize>,
    len: usize,
}

impl AbortListenerSlab {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_head: None,
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn insert(&mut self, listener: AbortListener) -> (usize, u64) {
        if let Some(index) = self.free_head {
            let (generation, next_free) = match &self.slots[index] {
                ListenerSlot::Vacant {
                    generation,
                    next_free,
                } => (*generation, *next_free),
                ListenerSlot::Occupied { .. } => {
                    unreachable!("free_head must point to a vacant slab slot")
                }
            };
            self.free_head = next_free;
            self.slots[index] = ListenerSlot::Occupied {
                generation,
                listener,
            };
            self.len += 1;
            (index, generation)
        } else {
            let index = self.slots.len();
            let generation = 1;
            self.slots.push(ListenerSlot::Occupied {
                generation,
                listener,
            });
            self.len += 1;
            (index, generation)
        }
    }

    fn remove(&mut self, index: usize, generation: u64) -> Option<AbortListener> {
        let slot = self.slots.get_mut(index)?;
        match slot {
            ListenerSlot::Occupied {
                generation: slot_gen,
                ..
            } if *slot_gen == generation => {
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
            _ => None,
        }
    }

    fn drain(&mut self) -> Vec<AbortListener> {
        self.free_head = None;
        let count = self.len;
        self.len = 0;
        let slots = std::mem::take(&mut self.slots);
        let mut listeners = Vec::with_capacity(count);
        for slot in slots {
            if let ListenerSlot::Occupied { listener, .. } = slot {
                listeners.push(listener);
            }
        }
        listeners
    }
}

struct AbortInner {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
    listeners: Mutex<AbortListenerSlab>,
    wakers: Mutex<Vec<Waker>>,
}

/// RAII guard returned by scoped [`AbortSignal`] listener registration APIs.
///
/// Dropping an [`AbortSubscription`] unregisters the associated abort listener
/// in O(1) time. Call [`AbortSubscription::detach`] to keep the listener
/// registered for the lifetime of the [`AbortSignal`].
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

    /// Detaches this subscription so the listener remains registered until the
    /// [`AbortSignal`] aborts or is dropped.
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
        let Some(weak) = self.inner.take() else {
            return;
        };
        let Some(inner) = weak.upgrade() else {
            return;
        };
        // Drop any removed listener outside the slab mutex to avoid re-entrant deadlocks.
        let removed = lock(&inner.listeners).remove(self.slot, self.generation);
        drop(removed);
    }
}

/// Abort signal for a single execution of a [`Fiber`](crate::Fiber) or standalone [`AbortController`],
/// aborted as soon as the fiber leaves its running state or the controller is triggered.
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
            inner: Arc::new(AbortInner {
                aborted: AtomicBool::new(false),
                reason: Mutex::new(None),
                listeners: Mutex::new(AbortListenerSlab::new()),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    pub(crate) fn already_aborted() -> Self {
        Self {
            inner: Arc::new(AbortInner {
                aborted: AtomicBool::new(true),
                reason: Mutex::new(None),
                listeners: Mutex::new(AbortListenerSlab::new()),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Returns whether this signal has been aborted.
    pub fn is_aborted(&self) -> bool {
        self.inner.aborted.load(Ordering::SeqCst)
    }

    /// Returns the optional abort reason string recorded when this signal was aborted.
    pub fn reason(&self) -> Option<String> {
        lock(&self.inner.reason).clone()
    }

    /// Returns the number of currently registered active abort listeners.
    pub fn listener_count(&self) -> usize {
        lock(&self.inner.listeners).len()
    }

    /// Checks whether two signals refer to the exact same execution controller.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Registers a scoped listener invoked when this signal aborts (or immediately if already aborted).
    ///
    /// Dropping the returned [`AbortSubscription`] unregisters the listener in O(1) time.
    pub fn on_abort_scoped<F>(&self, listener: F) -> AbortSubscription
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_aborted() {
            listener();
            return AbortSubscription::inert();
        }
        let mut listener = Some(listener);
        let subscription = {
            let mut listeners = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let (slot, generation) =
                    listeners.insert(AbortListener::Plain(Box::new(listener.take().unwrap())));
                AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
            } else {
                AbortSubscription::inert()
            }
        };
        if let Some(f) = listener {
            f();
        }
        subscription
    }

    /// Registers a scoped one-shot listener receiving the abort reason (defaulting to `"aborted"`),
    /// invoked immediately if already aborted or when aborted.
    ///
    /// Dropping the returned [`AbortSubscription`] unregisters the listener in O(1) time.
    pub fn on_abort_with_reason_scoped<F>(&self, listener: F) -> AbortSubscription
    where
        F: FnOnce(&str) + Send + 'static,
    {
        if self.is_aborted() {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            listener(&reason);
            return AbortSubscription::inert();
        }
        let mut listener = Some(listener);
        let subscription = {
            let mut listeners = lock(&self.inner.listeners);
            if !self.is_aborted() {
                let (slot, generation) = listeners.insert(AbortListener::WithReason(Box::new(
                    listener.take().unwrap(),
                )));
                AbortSubscription::new(Arc::downgrade(&self.inner), slot, generation)
            } else {
                AbortSubscription::inert()
            }
        };
        if let Some(f) = listener {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            f(&reason);
        }
        subscription
    }

    /// Registers a listener invoked when this signal aborts (or immediately if already aborted).
    pub fn on_abort<F>(&self, listener: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.on_abort_scoped(listener).detach();
    }

    /// Registers a one-shot listener receiving the abort reason (defaulting to `"aborted"`),
    /// invoked immediately if already aborted or when aborted.
    pub fn on_abort_with_reason<F>(&self, listener: F)
    where
        F: FnOnce(&str) + Send + 'static,
    {
        self.on_abort_with_reason_scoped(listener).detach();
    }

    /// Returns a future that resolves once this signal is aborted.
    pub fn aborted(&self) -> AbortedFuture {
        AbortedFuture {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns a future that resolves with the abort reason (defaulting to `"aborted"`)
    /// once this signal is aborted.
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
            if let Some(reason_str) = reason {
                *reason_guard = Some(reason_str.clone());
                reason_str
            } else {
                "aborted".to_owned()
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

/// Controller that creates and triggers a standalone [`AbortSignal`].
///
/// Useful for request-scoped timeouts or manual cancellation alongside
/// fiber-scoped signals returned by [`Fiber::signal`](crate::Fiber::signal).
#[derive(Clone, Debug)]
pub struct AbortController {
    signal: AbortSignal,
}

impl AbortController {
    /// Creates a new unaborted [`AbortController`].
    pub fn new() -> Self {
        Self {
            signal: AbortSignal::new(),
        }
    }

    /// Returns a clone of the [`AbortSignal`] controlled by this controller.
    pub fn signal(&self) -> AbortSignal {
        self.signal.clone()
    }

    /// Returns whether this controller has already been aborted.
    pub fn is_aborted(&self) -> bool {
        self.signal.is_aborted()
    }

    /// Aborts the associated [`AbortSignal`], invoking registered listeners
    /// and waking pending [`AbortSignal::aborted`] futures. Calling `abort()`
    /// more than once is idempotent.
    pub fn abort(&self) {
        self.signal.trigger();
    }

    /// Aborts the associated [`AbortSignal`] with an explicit human-readable reason.
    pub fn abort_with_reason(&self, reason: impl Into<String>) {
        self.signal.trigger_with_reason(Some(reason.into()));
    }
}

impl Default for AbortController {
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`AbortSignal::aborted`].
pub struct AbortedFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.inner.aborted.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        push_waker_dedup(&mut lock(&self.inner.wakers), cx.waker());
        if self.inner.aborted.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Future returned by [`AbortSignal::aborted_with_reason`].
pub struct AbortedReasonFuture {
    inner: Arc<AbortInner>,
}

impl Future for AbortedReasonFuture {
    type Output = String;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<String> {
        if self.inner.aborted.load(Ordering::SeqCst) {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            return Poll::Ready(reason);
        }
        push_waker_dedup(&mut lock(&self.inner.wakers), cx.waker());
        if self.inner.aborted.load(Ordering::SeqCst) {
            let reason = lock(&self.inner.reason)
                .clone()
                .unwrap_or_else(|| "aborted".to_owned());
            Poll::Ready(reason)
        } else {
            Poll::Pending
        }
    }
}
