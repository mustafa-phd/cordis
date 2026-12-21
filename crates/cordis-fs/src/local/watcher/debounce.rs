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
pub(super) struct DebounceQueue {
    pending: HashMap<PathBuf, PendingEntry>,
    heap: BinaryHeap<HeapItem>,
    next_generation: u64,
}

impl DebounceQueue {
    pub(super) fn push(&mut self, path: PathBuf, event: WatchEvent, deadline: StdInstant) {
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

    pub(super) fn peek_deadline(&mut self) -> Option<StdInstant> {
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

    pub(super) fn pop_expired(&mut self, now: StdInstant, out: &mut Vec<WatchEvent>) {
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

    pub(super) fn clear(&mut self) {
        self.pending.clear();
        self.heap.clear();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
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

pub(super) fn run_event_loop(
    processor: EventProcessor,
    rx: mpsc::Receiver<WatchMsg>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut queue = DebounceQueue::default();
    let mut expired = Vec::new();

    loop {
        if stop_flag.load(Ordering::Acquire) {
            queue.clear();
            break;
        }
        {
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                break;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                break;
            }
            if overflow.swap(false, Ordering::AcqRel) {
                emit_overflow_error(&watcher);
            }
        }

        if let Some(next_deadline) = queue.peek_deadline() {
            let now = StdInstant::now();
            if next_deadline <= now {
                expired.clear();
                queue.pop_expired(now, &mut expired);
                let Some(watcher) = processor.watcher.upgrade() else {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    break;
                };
                for ev in expired.drain(..) {
                    if stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                        stop_flag.store(true, Ordering::Release);
                        queue.clear();
                        break;
                    }
                    watcher.emit_event(ev);
                }
                continue;
            }
            let timeout = next_deadline.saturating_duration_since(now);
            match rx.recv_timeout(timeout) {
                Ok(msg) => {
                    if !handle_msg(&processor, msg, debounce, &mut queue, &stop_flag) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    queue.clear();
                    break;
                }
            }
        } else {
            match rx.recv() {
                Ok(msg) => {
                    if !handle_msg(&processor, msg, debounce, &mut queue, &stop_flag) {
                        break;
                    }
                }
                Err(mpsc::RecvError) => {
                    queue.clear();
                    break;
                }
            }
        }
    }

    stop_flag.store(true, Ordering::Release);
    let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
    reg.dispose();
}

pub(super) async fn run_async_event_loop(
    processor: Arc<EventProcessor>,
    mut rx: tokio::sync::mpsc::Receiver<WatchMsg>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut queue = DebounceQueue::default();
    let mut expired = Vec::new();

    loop {
        if stop_flag.load(Ordering::Acquire) {
            queue.clear();
            break;
        }
        {
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                break;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                break;
            }
            if overflow.swap(false, Ordering::AcqRel) {
                emit_overflow_error(&watcher);
            }
        }

        if let Some(next_deadline) = queue.peek_deadline() {
            let now = StdInstant::now();
            if next_deadline <= now {
                expired.clear();
                queue.pop_expired(now, &mut expired);
                let Some(watcher) = processor.watcher.upgrade() else {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    break;
                };
                for ev in expired.drain(..) {
                    if stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                        stop_flag.store(true, Ordering::Release);
                        queue.clear();
                        break;
                    }
                    watcher.emit_event(ev);
                }
                continue;
            }
            let tokio_deadline = tokio::time::Instant::from_std(next_deadline);
            tokio::select! {
                biased;
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(msg) => {
                            if !handle_msg_async(&processor, msg, debounce, &mut queue, &stop_flag).await {
                                break;
                            }
                        }
                        None => {
                            queue.clear();
                            break;
                        }
                    }
                }
                () = tokio::time::sleep_until(tokio_deadline) => {
                    continue;
                }
            }
        } else {
            match rx.recv().await {
                Some(msg) => {
                    if !handle_msg_async(&processor, msg, debounce, &mut queue, &stop_flag).await {
                        break;
                    }
                }
                None => {
                    queue.clear();
                    break;
                }
            }
        }
    }

    stop_flag.store(true, Ordering::Release);
    let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
    reg.dispose();
}

async fn handle_msg_async(
    processor: &Arc<EventProcessor>,
    msg: WatchMsg,
    debounce: Option<Duration>,
    queue: &mut DebounceQueue,
    stop_flag: &AtomicBool,
) -> bool {
    match msg {
        WatchMsg::Event(event) => {
            if stop_flag.load(Ordering::Acquire) {
                queue.clear();
                return false;
            }
            {
                let Some(watcher) = processor.watcher.upgrade() else {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    return false;
                };
                if watcher.is_closed() {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    return false;
                }
            }
            let proc_clone = Arc::clone(processor);
            let Ok(events) = tokio::task::spawn_blocking(move || proc_clone.process(event)).await
            else {
                queue.clear();
                return false;
            };
            if stop_flag.load(Ordering::Acquire) {
                queue.clear();
                return false;
            }
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            }
            dispatch_processed_events(&watcher, events, debounce, queue, stop_flag)
        }
        WatchMsg::Error(err) => {
            if stop_flag.load(Ordering::Acquire) {
                queue.clear();
                return false;
            }
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            }
            watcher.emit_error(notify_error_to_fs_error(err, watcher.url()));
            true
        }
        WatchMsg::Dispose => {
            stop_flag.store(true, Ordering::Release);
            queue.clear();
            false
        }
    }
}

fn dispatch_processed_events(
    watcher: &Watcher,
    events: Vec<(PathBuf, WatchEvent)>,
    debounce: Option<Duration>,
    queue: &mut DebounceQueue,
    stop_flag: &AtomicBool,
) -> bool {
    match debounce {
        Some(window) => {
            let deadline = StdInstant::now() + window;
            for (path, ev) in events {
                queue.push(path, ev, deadline);
            }
        }
        None => {
            for (_, ev) in events {
                if stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
                    return false;
                }
                watcher.emit_event(ev);
            }
        }
    }
    true
}

fn handle_msg(
    processor: &EventProcessor,
    msg: WatchMsg,
    debounce: Option<Duration>,
    queue: &mut DebounceQueue,
    stop_flag: &AtomicBool,
) -> bool {
    match msg {
        WatchMsg::Event(event) => {
            if stop_flag.load(Ordering::Acquire) {
                queue.clear();
                return false;
            }
            {
                let Some(watcher) = processor.watcher.upgrade() else {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    return false;
                };
                if watcher.is_closed() {
                    stop_flag.store(true, Ordering::Release);
                    queue.clear();
                    return false;
                }
            }
            let events = processor.process(event);
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            }
            dispatch_processed_events(&watcher, events, debounce, queue, stop_flag)
        }
        WatchMsg::Error(err) => {
            if stop_flag.load(Ordering::Acquire) {
                queue.clear();
                return false;
            }
            let Some(watcher) = processor.watcher.upgrade() else {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            };
            if watcher.is_closed() {
                stop_flag.store(true, Ordering::Release);
                queue.clear();
                return false;
            }
            watcher.emit_error(notify_error_to_fs_error(err, watcher.url()));
            true
        }
        WatchMsg::Dispose => {
            stop_flag.store(true, Ordering::Release);
            queue.clear();
            false
        }
    }
}
