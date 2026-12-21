use std::cell::RefCell;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use crate::lock::lock;

pub(crate) const SCRATCH_MAX_CAPACITY: usize = 64 * 1024;

thread_local! {
    #[cfg(target_arch = "wasm32")]
    pub(crate) static FORMAT_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(512));
    pub(crate) static MSG_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(256));
}

#[cfg(not(target_arch = "wasm32"))]
const THREAD_BUFFER_POOL_LIMIT: usize = 256;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const THREAD_SENDER_CACHE_LIMIT: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
const RECYCLER_SHRINK_THRESHOLD: usize = 64;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(not(target_arch = "wasm32"))]
static NEXT_BUFFER_POOL_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(not(target_arch = "wasm32"))]
static RECYCLER_DROP_EPOCH: AtomicU64 = AtomicU64::new(0);

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct CachedSender<T> {
    pub(crate) writer_id: u64,
    pub(crate) tx: std::sync::mpsc::SyncSender<T>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub(crate) struct ThreadRecycler {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    alive: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ThreadRecycler {
    #[inline]
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type PendingRecyclerList = Arc<Mutex<HashMap<u64, ThreadRecycler>>>;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct WorkerRecyclers {
    map: HashMap<u64, ThreadRecycler>,
    last_prune_epoch: u64,
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkerRecyclers {
    pub(crate) fn new() -> Self {
        Self {
            map: HashMap::new(),
            last_prune_epoch: RECYCLER_DROP_EPOCH.load(Ordering::Acquire),
        }
    }

    #[inline]
    fn prune_if_needed(&mut self) {
        if self.map.is_empty() {
            return;
        }
        let drop_epoch = RECYCLER_DROP_EPOCH.load(Ordering::Acquire);
        if drop_epoch == self.last_prune_epoch {
            return;
        }
        self.last_prune_epoch = drop_epoch;
        self.map.retain(|_, recycler| recycler.is_alive());
        if self.map.capacity() > RECYCLER_SHRINK_THRESHOLD
            && self.map.len().saturating_mul(4) < self.map.capacity()
        {
            self.map.shrink_to(self.map.len().saturating_mul(2).max(16));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct ThreadBufferPool {
    id: u64,
    local_free: Vec<Vec<u8>>,
    return_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    return_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    alive: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for ThreadBufferPool {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        RECYCLER_DROP_EPOCH.fetch_add(1, Ordering::Release);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ThreadBufferPool {
    fn new() -> Self {
        let id = NEXT_BUFFER_POOL_ID.fetch_add(1, Ordering::Relaxed);
        let (return_tx, return_rx) = std::sync::mpsc::sync_channel(THREAD_BUFFER_POOL_LIMIT);
        Self {
            id,
            local_free: Vec::with_capacity(8),
            return_rx,
            return_tx,
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    #[inline]
    fn acquire_bytes(&mut self) -> (Vec<u8>, u64) {
        if let Some(mut buf) = self.local_free.pop() {
            buf.clear();
            return (buf, self.id);
        }
        while let Ok(buf) = self.return_rx.try_recv() {
            if self.local_free.len() < THREAD_BUFFER_POOL_LIMIT {
                self.local_free.push(buf);
            }
        }
        if let Some(mut buf) = self.local_free.pop() {
            buf.clear();
            return (buf, self.id);
        }
        (Vec::with_capacity(512), self.id)
    }

    #[inline]
    fn acquire(&mut self) -> (String, u64) {
        let (buf, id) = self.acquire_bytes();
        (empty_vec_to_string(buf), id)
    }

    #[inline]
    fn release(&mut self, mut buf: Vec<u8>) {
        if self.local_free.len() < THREAD_BUFFER_POOL_LIMIT {
            buf.clear();
            if buf.capacity() > SCRATCH_MAX_CAPACITY {
                buf.shrink_to(SCRATCH_MAX_CAPACITY);
            }
            self.local_free.push(buf);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn empty_vec_to_string(mut buf: Vec<u8>) -> String {
    buf.clear();
    String::from_utf8(buf).unwrap_or_else(|_| String::with_capacity(512))
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static BUFFER_POOL: RefCell<ThreadBufferPool> = RefCell::new(ThreadBufferPool::new());
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn acquire_format_buffer() -> (String, u64) {
    BUFFER_POOL.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.acquire()
        } else {
            (String::with_capacity(512), 0)
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn acquire_byte_buffer() -> (Vec<u8>, u64) {
    BUFFER_POOL.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.acquire_bytes()
        } else {
            (Vec::with_capacity(512), 0)
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn release_format_buffer(buf: Vec<u8>) {
    let _ = BUFFER_POOL.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.release(buf);
        }
    });
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn current_thread_recycler() -> Option<(u64, ThreadRecycler)> {
    BUFFER_POOL
        .try_with(|cell| {
            cell.try_borrow().ok().map(|pool| {
                (
                    pool.id,
                    ThreadRecycler {
                        tx: pool.return_tx.clone(),
                        alive: Arc::clone(&pool.alive),
                    },
                )
            })
        })
        .ok()
        .flatten()
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn register_pending_recycler(
    pending_recyclers: &PendingRecyclerList,
    has_pending_recyclers: &AtomicBool,
    recycler: (u64, ThreadRecycler),
) {
    let mut guard = lock(pending_recyclers);
    guard.insert(recycler.0, recycler.1);
    has_pending_recyclers.store(true, Ordering::Release);
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn worker_recycle_buffer(
    recyclers: &mut WorkerRecyclers,
    pending_recyclers: &PendingRecyclerList,
    has_pending_recyclers: &AtomicBool,
    recycler_id: u64,
    mut bytes: Vec<u8>,
) {
    if recycler_id == 0 {
        return;
    }
    if has_pending_recyclers.load(Ordering::Acquire)
        && has_pending_recyclers.swap(false, Ordering::AcqRel)
    {
        let mut guard = lock(pending_recyclers);
        for (id, recycler) in guard.drain() {
            if recycler.is_alive() {
                recyclers.map.insert(id, recycler);
            } else {
                recyclers.map.remove(&id);
            }
        }
    }
    recyclers.prune_if_needed();
    if let Some(recycler) = recyclers.map.get(&recycler_id) {
        bytes.clear();
        if bytes.capacity() > SCRATCH_MAX_CAPACITY {
            bytes.shrink_to(SCRATCH_MAX_CAPACITY);
        }
        if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = recycler.tx.try_send(bytes) {
            recyclers.map.remove(&recycler_id);
        }
    }
}

pub(crate) fn with_scratch_buf<R>(
    tls: &'static std::thread::LocalKey<RefCell<String>>,
    f: impl FnOnce(&mut String) -> R,
) -> R {
    tls.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            buf.clear();
            let result = f(&mut buf);
            if buf.capacity() > SCRATCH_MAX_CAPACITY {
                buf.clear();
                buf.shrink_to(SCRATCH_MAX_CAPACITY);
            }
            result
        } else {
            let mut fallback = String::with_capacity(256);
            f(&mut fallback)
        }
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn register_pending_recycler_deduplicates_by_id() {
        let pending: PendingRecyclerList = Arc::new(Mutex::new(HashMap::new()));
        let has_pending = AtomicBool::new(false);
        let (id, recycler) = current_thread_recycler().expect("thread recycler");

        for _ in 0..32 {
            register_pending_recycler(&pending, &has_pending, (id, recycler.clone()));
        }

        assert!(has_pending.load(Ordering::Acquire));
        assert_eq!(lock(&pending).len(), 1);
        assert!(lock(&pending).contains_key(&id));
    }

    #[test]
    fn worker_recycle_buffer_unconditionally_drains_known_recycler_id() {
        let pending: PendingRecyclerList = Arc::new(Mutex::new(HashMap::new()));
        let has_pending = AtomicBool::new(false);
        let mut recyclers = WorkerRecyclers::new();
        let (id, recycler) = current_thread_recycler().expect("thread recycler");

        // Initial registration and drain.
        register_pending_recycler(&pending, &has_pending, (id, recycler.clone()));
        worker_recycle_buffer(&mut recyclers, &pending, &has_pending, id, Vec::new());
        assert!(recyclers.map.contains_key(&id));
        assert!(lock(&pending).is_empty());
        assert!(!has_pending.load(Ordering::Acquire));

        // Repeated registrations for the already-known recycler_id must still be drained.
        for _ in 0..16 {
            register_pending_recycler(&pending, &has_pending, (id, recycler.clone()));
            assert_eq!(lock(&pending).len(), 1);
            worker_recycle_buffer(&mut recyclers, &pending, &has_pending, id, Vec::new());
            assert!(lock(&pending).is_empty());
            assert!(!has_pending.load(Ordering::Acquire));
        }
    }

    #[test]
    fn worker_recycle_buffer_preserves_zero_id_early_return() {
        let pending: PendingRecyclerList = Arc::new(Mutex::new(HashMap::new()));
        let has_pending = AtomicBool::new(false);
        let mut recyclers = WorkerRecyclers::new();
        let (id, recycler) = current_thread_recycler().expect("thread recycler");

        register_pending_recycler(&pending, &has_pending, (id, recycler));
        worker_recycle_buffer(&mut recyclers, &pending, &has_pending, 0, Vec::new());

        assert!(has_pending.load(Ordering::Acquire));
        assert_eq!(lock(&pending).len(), 1);
        assert!(recyclers.map.is_empty());
    }

    #[test]
    fn worker_recycle_buffer_evicts_exited_threads() {
        let pending: PendingRecyclerList = Arc::new(Mutex::new(HashMap::new()));
        let has_pending = Arc::new(AtomicBool::new(false));
        let mut recyclers = WorkerRecyclers::new();
        let (live_id, live_recycler) = current_thread_recycler().expect("thread recycler");
        register_pending_recycler(&pending, &has_pending, (live_id, live_recycler));

        let thread_count = 16;
        let registered = Arc::new(Barrier::new(thread_count + 1));
        let allow_exit = Arc::new(Barrier::new(thread_count + 1));
        let exited_ids = Arc::new(Mutex::new(Vec::with_capacity(thread_count)));

        let mut handles = Vec::with_capacity(thread_count);
        for _ in 0..thread_count {
            let pending = Arc::clone(&pending);
            let has_pending = Arc::clone(&has_pending);
            let registered = Arc::clone(&registered);
            let allow_exit = Arc::clone(&allow_exit);
            let exited_ids = Arc::clone(&exited_ids);
            handles.push(std::thread::spawn(move || {
                let (tid, recycler) = current_thread_recycler().expect("worker thread recycler");
                register_pending_recycler(&pending, &has_pending, (tid, recycler));
                lock(&exited_ids).push(tid);
                registered.wait();
                allow_exit.wait();
            }));
        }

        registered.wait();
        worker_recycle_buffer(&mut recyclers, &pending, &has_pending, live_id, Vec::new());
        assert_eq!(recyclers.map.len(), thread_count + 1);

        allow_exit.wait();
        for handle in handles {
            handle.join().expect("thread join");
        }

        // Next recycle from the surviving thread prunes all exited threads.
        worker_recycle_buffer(&mut recyclers, &pending, &has_pending, live_id, Vec::new());
        assert_eq!(recyclers.map.len(), 1);
        assert!(recyclers.map.contains_key(&live_id));
        for tid in lock(&exited_ids).iter() {
            assert!(!recyclers.map.contains_key(tid));
        }
    }
}
