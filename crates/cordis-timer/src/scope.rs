use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::lock::lock;

pub(crate) type DisposeCallback = Box<dyn FnOnce() + Send>;

fn invoke_disposer_isolated<F: FnOnce()>(callback: F) {
    let _ = catch_unwind(AssertUnwindSafe(callback));
}

enum SlotState {
    Occupied {
        callback: DisposeCallback,
        prev: Option<usize>,
        next: Option<usize>,
    },
    Vacant {
        next_free: Option<usize>,
    },
}

struct DisposerSlot {
    generation: u32,
    state: SlotState,
}

#[derive(Default)]
struct DisposerSlab {
    slots: Vec<DisposerSlot>,
    head: Option<usize>,
    tail: Option<usize>,
    free_head: Option<usize>,
}

impl DisposerSlab {
    fn encode_id(index: usize, generation: u32) -> u64 {
        let index = u32::try_from(index).expect("disposer slab capacity exceeded u32::MAX");
        (u64::from(generation) << 32) | u64::from(index)
    }

    fn decode_id(id: u64) -> (usize, u32) {
        ((id & 0xFFFF_FFFF) as usize, (id >> 32) as u32)
    }

    fn next_generation(generation: u32) -> u32 {
        match generation.wrapping_add(1) {
            0 => 1,
            next => next,
        }
    }

    fn insert(&mut self, callback: DisposeCallback) -> u64 {
        let prev = self.tail;
        let (index, generation) = if let Some(index) = self.free_head {
            let slot = &mut self.slots[index];
            let next_free = match slot.state {
                SlotState::Vacant { next_free } => next_free,
                SlotState::Occupied { .. } => unreachable!("free list pointed to occupied slot"),
            };
            self.free_head = next_free;
            slot.state = SlotState::Occupied {
                callback,
                prev,
                next: None,
            };
            (index, slot.generation)
        } else {
            let index = self.slots.len();
            let generation = 1;
            self.slots.push(DisposerSlot {
                generation,
                state: SlotState::Occupied {
                    callback,
                    prev,
                    next: None,
                },
            });
            (index, generation)
        };

        if let Some(old_tail) = prev {
            if let SlotState::Occupied { next, .. } = &mut self.slots[old_tail].state {
                *next = Some(index);
            }
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);

        Self::encode_id(index, generation)
    }

    fn remove(&mut self, id: u64) -> Option<DisposeCallback> {
        let (index, generation) = Self::decode_id(id);
        let slot = self.slots.get_mut(index)?;
        if slot.generation != generation || !matches!(slot.state, SlotState::Occupied { .. }) {
            return None;
        }

        slot.generation = Self::next_generation(slot.generation);
        let old_state = std::mem::replace(
            &mut slot.state,
            SlotState::Vacant {
                next_free: self.free_head,
            },
        );
        self.free_head = Some(index);

        let SlotState::Occupied {
            callback,
            prev,
            next,
        } = old_state
        else {
            unreachable!();
        };

        if let Some(prev_index) = prev {
            if let SlotState::Occupied {
                next: prev_next, ..
            } = &mut self.slots[prev_index].state
            {
                *prev_next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(next_index) = next {
            if let SlotState::Occupied {
                prev: next_prev, ..
            } = &mut self.slots[next_index].state
            {
                *next_prev = prev;
            }
        } else {
            self.tail = prev;
        }

        Some(callback)
    }

    #[cfg(test)]
    fn occupied_len(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.state, SlotState::Occupied { .. }))
            .count()
    }

    #[cfg(test)]
    fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn run_all_lifo(mut self) {
        let mut cursor = self.tail;
        while let Some(index) = cursor {
            let state = std::mem::replace(
                &mut self.slots[index].state,
                SlotState::Vacant { next_free: None },
            );
            match state {
                SlotState::Occupied { callback, prev, .. } => {
                    cursor = prev;
                    invoke_disposer_isolated(callback);
                }
                SlotState::Vacant { .. } => break,
            }
        }
    }
}

struct ScopeInner {
    disposed: bool,
    callbacks: DisposerSlab,
    parent: Option<(Weak<Mutex<ScopeInner>>, u64)>,
}

fn remove_disposer_from_inner(inner: &Mutex<ScopeInner>, id: u64) {
    let removed = {
        let mut guard = lock(inner);
        guard.callbacks.remove(id)
    };
    drop(removed);
}

/// Cancellation scope that tracks and disposes all timers registered within it.
#[derive(Clone)]
pub struct CancellationScope {
    disposed: Arc<AtomicBool>,
    inner: Arc<Mutex<ScopeInner>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) notify: Arc<tokio::sync::Notify>,
}

impl Default for CancellationScope {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationScope {
    pub fn new() -> Self {
        Self {
            disposed: Arc::new(AtomicBool::new(false)),
            inner: Arc::new(Mutex::new(ScopeInner {
                disposed: false,
                callbacks: DisposerSlab::default(),
                parent: None,
            })),
            #[cfg(not(target_arch = "wasm32"))]
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Creates a child scope that is automatically disposed when this parent scope is disposed.
    pub fn child(&self) -> Self {
        let child = Self::new();
        let child_clone = child.clone();
        if let Some(parent_id) = self.on_dispose(move || child_clone.dispose()) {
            let should_unregister = {
                let mut guard = lock(&child.inner);
                if guard.disposed {
                    true
                } else {
                    guard.parent = Some((Arc::downgrade(&self.inner), parent_id));
                    false
                }
            };
            if should_unregister {
                self.remove_disposer(parent_id);
            }
        }
        child
    }

    pub fn is_disposed(&self) -> bool {
        self.disposed.load(Ordering::Acquire)
    }

    /// Registers a cleanup callback executed when this scope is disposed.
    /// If already disposed, runs the callback immediately and returns `None`.
    pub fn on_dispose<F>(&self, callback: F) -> Option<u64>
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_disposed() {
            invoke_disposer_isolated(callback);
            return None;
        }
        let mut guard = lock(&self.inner);
        if guard.disposed {
            drop(guard);
            invoke_disposer_isolated(callback);
            return None;
        }
        let id = guard.callbacks.insert(Box::new(callback));
        Some(id)
    }

    /// Unregisters a previously registered disposal callback by ID.
    pub fn remove_disposer(&self, id: u64) {
        remove_disposer_from_inner(&self.inner, id);
    }

    /// Disposes this scope and runs all registered cleanup callbacks in reverse order.
    pub fn dispose(&self) {
        let (callbacks, parent) = {
            let mut guard = lock(&self.inner);
            if guard.disposed {
                return;
            }
            guard.disposed = true;
            self.disposed.store(true, Ordering::Release);
            (std::mem::take(&mut guard.callbacks), guard.parent.take())
        };
        #[cfg(not(target_arch = "wasm32"))]
        self.notify.notify_waiters();
        if let Some((parent_inner, parent_id)) = parent
            && let Some(parent_inner) = parent_inner.upgrade()
        {
            remove_disposer_from_inner(&parent_inner, parent_id);
        }
        callbacks.run_all_lifo();
    }

    #[cfg(test)]
    pub(crate) fn disposer_count(&self) -> usize {
        lock(&self.inner).callbacks.occupied_len()
    }

    #[cfg(test)]
    pub(crate) fn slab_slot_count(&self) -> usize {
        lock(&self.inner).callbacks.slot_count()
    }
}
