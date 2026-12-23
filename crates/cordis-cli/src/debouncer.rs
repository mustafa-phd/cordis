//! Bounded O(1) debounced watch coordinator with `max_wait` cap and overflow tracking.

use std::collections::HashSet;
use std::hash::Hash;
use std::time::{Duration, Instant};

pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

/// Result of draining a ready batch from [`WatchDebouncer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchBatch<T> {
    pub items: Vec<T>,
    pub overflowed: bool,
}

/// Generic bounded debounced watch coordinator shared by `cordis dev`,
/// worker env hot-reload, and `WasmHmr`.
#[derive(Debug)]
pub struct WatchDebouncer<T: Eq + Hash> {
    window: Duration,
    max_wait: Duration,
    max_pending: usize,
    pending: HashSet<T>,
    first_event_at: Option<Instant>,
    deadline: Option<Instant>,
    overflowed: bool,
}

impl<T: Eq + Hash> WatchDebouncer<T> {
    pub fn new(window: Duration) -> Self {
        Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
    }

    pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
        Self {
            window,
            max_wait: max_wait.max(window),
            max_pending,
            pending: HashSet::new(),
            first_event_at: None,
            deadline: None,
            overflowed: false,
        }
    }

    pub fn push(&mut self, item: T, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        if !self.pending.contains(&item) {
            if self.pending.len() >= self.max_pending {
                self.overflowed = true;
            } else {
                self.pending.insert(item);
            }
        }
        self.update_deadline(first, now);
    }

    pub fn mark_overflow(&mut self, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        self.overflowed = true;
        self.update_deadline(first, now);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
        if now < self.deadline? {
            return None;
        }
        self.deadline = None;
        self.first_event_at = None;
        let overflowed = std::mem::take(&mut self.overflowed);
        Some(WatchBatch {
            items: self.pending.drain().collect(),
            overflowed,
        })
    }

    fn update_deadline(&mut self, first: Instant, now: Instant) {
        let sliding = now + self.window;
        let capped = first + self.max_wait;
        self.deadline = Some(sliding.min(capped));
    }
}
