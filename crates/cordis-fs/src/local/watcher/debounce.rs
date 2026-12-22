use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant as StdInstant};

use url::Url;

use crate::{FsError, FsErrorCode, WatchEvent, WatchEventKind, Watcher};

use super::error::notify_error_to_fs_error;
use super::merge_event_kind;
use super::processor::{EventProcessor, WatchMsg};

struct PendingEntry {
    url: Url,
    kind: WatchEventKind,
    deadline: StdInstant,
    generation: u64,
}

#[derive(Eq, PartialEq)]
struct HeapItem {
    deadline: Reverse<StdInstant>,
    generation: u64,
    path: PathBuf,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| other.generation.cmp(&self.generation))
            .then_with(|| other.path.cmp(&self.path))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// O(log n) min-heap debounce queue with lazy stale-entry invalidation via generation counters.
#[derive(Default)]
pub struct DebounceQueue {
    pending: HashMap<PathBuf, PendingEntry>,
    heap: BinaryHeap<HeapItem>,
    next_generation: u64,
}

impl DebounceQueue {
    pub fn push(&mut self, path: PathBuf, event: WatchEvent, deadline: StdInstant) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);

        self.pending
            .entry(path.clone())
            .and_modify(|existing| {
                existing.url = event.url.clone();
                existing.kind = merge_event_kind(existing.kind, event.kind);
                existing.deadline = deadline;
                existing.generation = generation;
            })
            .or_insert(PendingEntry {
                url: event.url,
                kind: event.kind,
                deadline,
                generation,
            });

        self.heap.push(HeapItem {
            deadline: Reverse(deadline),
            generation,
            path,
        });
    }

    pub fn peek_deadline(&mut self) -> Option<StdInstant> {
        while let Some(top) = self.heap.peek() {
            match self.pending.get(&top.path) {
                Some(entry) if entry.generation == top.generation => return Some(entry.deadline),
                _ => {
                    self.heap.pop();
                }
            }
        }
        None
    }

    pub fn pop_expired(&mut self, now: StdInstant, out: &mut Vec<WatchEvent>) {
        while let Some(top) = self.heap.peek() {
            if top.deadline.0 > now {
                break;
            }
            let Some(item) = self.heap.pop() else {
                break;
            };
            let is_current = self
                .pending
                .get(&item.path)
                .is_some_and(|entry| entry.generation == item.generation);
            if is_current && let Some(entry) = self.pending.remove(&item.path) {
                out.push(WatchEvent {
                    url: entry.url,
                    kind: entry.kind,
                });
            }
        }
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.heap.clear();
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.pending.len()
    }
}

pub(super) fn emit_overflow_error(watcher: &Watcher) {
    watcher.emit_error(FsError::new(
        FsErrorCode::Busy,
        Some(watcher.url().clone()),
        "watch event queue overflowed; some filesystem events may have been dropped",
    ));
}

enum FlushOutcome {
    WaitUntil(StdInstant),
    WaitIndefinitely,
    Flushed,
    Stopped,
}

struct DebounceLoopState {
    queue: DebounceQueue,
    expired: Vec<WatchEvent>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
}

impl DebounceLoopState {
    fn new(
        debounce: Option<Duration>,
        overflow: Arc<AtomicBool>,
        stop_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            queue: DebounceQueue::default(),
            expired: Vec::new(),
            debounce,
            overflow,
            stop_flag,
        }
    }

    fn active_watcher(&mut self, processor: &EventProcessor) -> Option<Arc<Watcher>> {
        if self.stop_flag.load(Ordering::Acquire) {
            self.queue.clear();
            return None;
        }
        let Some(watcher) = processor.watcher.upgrade() else {
            self.stop_flag.store(true, Ordering::Release);
            self.queue.clear();
            return None;
        };
        if watcher.is_closed() {
            self.stop_flag.store(true, Ordering::Release);
            self.queue.clear();
            return None;
        }
        Some(watcher)
    }

    fn check_overflow(&mut self, processor: &EventProcessor) -> bool {
        let Some(watcher) = self.active_watcher(processor) else {
            return false;
        };
        if self.overflow.swap(false, Ordering::AcqRel) {
            emit_overflow_error(&watcher);
        }
        true
    }

    fn flush_expired_debounces(&mut self, processor: &EventProcessor) -> FlushOutcome {
        let Some(next_deadline) = self.queue.peek_deadline() else {
            return FlushOutcome::WaitIndefinitely;
        };
        let now = StdInstant::now();
        if next_deadline > now {
            return FlushOutcome::WaitUntil(next_deadline);
        }
        self.expired.clear();
        self.queue.pop_expired(now, &mut self.expired);
        let Some(watcher) = self.active_watcher(processor) else {
            return FlushOutcome::Stopped;
        };
        for ev in self.expired.drain(..) {
            if self.stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                self.stop_flag.store(true, Ordering::Release);
                self.queue.clear();
                return FlushOutcome::Stopped;
            }
            watcher.emit_event(ev);
        }
        FlushOutcome::Flushed
    }

    fn apply_processed_event(
        &mut self,
        processor: &EventProcessor,
        events: Vec<(PathBuf, WatchEvent)>,
    ) -> bool {
        let Some(watcher) = self.active_watcher(processor) else {
            return false;
        };
        match self.debounce {
            Some(window) => {
                let deadline = StdInstant::now() + window;
                for (path, ev) in events {
                    self.queue.push(path, ev, deadline);
                }
            }
            None => {
                for (_, ev) in events {
                    if self.stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                        self.stop_flag.store(true, Ordering::Release);
                        self.queue.clear();
                        return false;
                    }
                    watcher.emit_event(ev);
                }
            }
        }
        true
    }

    fn handle_error(&mut self, processor: &EventProcessor, err: notify::Error) -> bool {
        let Some(watcher) = self.active_watcher(processor) else {
            return false;
        };
        watcher.emit_error(notify_error_to_fs_error(err, watcher.url()));
        true
    }

    fn handle_dispose(&mut self) -> bool {
        self.stop_flag.store(true, Ordering::Release);
        self.queue.clear();
        false
    }

    fn finish(mut self, processor: &EventProcessor) {
        self.queue.clear();
        self.stop_flag.store(true, Ordering::Release);
        let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.dispose();
    }
}

pub fn run_event_loop(
    processor: EventProcessor,
    rx: mpsc::Receiver<WatchMsg>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut state = DebounceLoopState::new(debounce, overflow, stop_flag);

    loop {
        if !state.check_overflow(&processor) {
            break;
        }

        let msg = match state.flush_expired_debounces(&processor) {
            FlushOutcome::Flushed => continue,
            FlushOutcome::Stopped => break,
            FlushOutcome::WaitUntil(next_deadline) => {
                let timeout = next_deadline.saturating_duration_since(StdInstant::now());
                match rx.recv_timeout(timeout) {
                    Ok(msg) => msg,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        state.queue.clear();
                        break;
                    }
                }
            }
            FlushOutcome::WaitIndefinitely => match rx.recv() {
                Ok(msg) => msg,
                Err(mpsc::RecvError) => {
                    state.queue.clear();
                    break;
                }
            },
        };

        let keep_running = match msg {
            WatchMsg::Event(event) => {
                if state.active_watcher(&processor).is_none() {
                    false
                } else {
                    let events = processor.process(event);
                    state.apply_processed_event(&processor, events)
                }
            }
            WatchMsg::Error(err) => state.handle_error(&processor, err),
            WatchMsg::Dispose => state.handle_dispose(),
        };
        if !keep_running {
            break;
        }
    }

    state.finish(&processor);
}

pub async fn run_async_event_loop(
    processor: Arc<EventProcessor>,
    mut rx: tokio::sync::mpsc::Receiver<WatchMsg>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut state = DebounceLoopState::new(debounce, overflow, stop_flag);

    loop {
        if !state.check_overflow(&processor) {
            break;
        }

        let msg = match state.flush_expired_debounces(&processor) {
            FlushOutcome::Flushed => continue,
            FlushOutcome::Stopped => break,
            FlushOutcome::WaitUntil(next_deadline) => {
                let tokio_deadline = tokio::time::Instant::from_std(next_deadline);
                tokio::select! {
                    biased;
                    maybe_msg = rx.recv() => match maybe_msg {
                        Some(msg) => msg,
                        None => {
                            state.queue.clear();
                            break;
                        }
                    },
                    () = tokio::time::sleep_until(tokio_deadline) => continue,
                }
            }
            FlushOutcome::WaitIndefinitely => match rx.recv().await {
                Some(msg) => msg,
                None => {
                    state.queue.clear();
                    break;
                }
            },
        };

        let keep_running = match msg {
            WatchMsg::Event(event) => {
                if state.active_watcher(&processor).is_none() {
                    false
                } else {
                    let proc_clone = Arc::clone(&processor);
                    match tokio::task::spawn_blocking(move || proc_clone.process(event)).await {
                        Ok(events) => state.apply_processed_event(&processor, events),
                        Err(_) => {
                            state.queue.clear();
                            false
                        }
                    }
                }
            }
            WatchMsg::Error(err) => state.handle_error(&processor, err),
            WatchMsg::Dispose => state.handle_dispose(),
        };
        if !keep_running {
            break;
        }
    }

    state.finish(&processor);
}
