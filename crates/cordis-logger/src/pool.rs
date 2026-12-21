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
pub(crate) static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(not(target_arch = "wasm32"))]
static NEXT_BUFFER_POOL_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct CachedSender<T> {
    pub(crate) writer_id: u64,
    pub(crate) tx: std::sync::mpsc::SyncSender<T>,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type PendingRecyclerList = Arc<Mutex<Vec<(u64, std::sync::mpsc::SyncSender<Vec<u8>>)>>>;

#[cfg(not(target_arch = "wasm32"))]
struct ThreadBufferPool {
    id: u64,
    local_free: Vec<Vec<u8>>,
    return_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    return_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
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
pub(crate) fn current_thread_recycler() -> Option<(u64, std::sync::mpsc::SyncSender<Vec<u8>>)> {
    BUFFER_POOL
        .try_with(|cell| {
            cell.try_borrow()
                .ok()
                .map(|pool| (pool.id, pool.return_tx.clone()))
        })
        .ok()
        .flatten()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn worker_recycle_buffer(
    recyclers: &mut HashMap<u64, std::sync::mpsc::SyncSender<Vec<u8>>>,
    pending_recyclers: &PendingRecyclerList,
    has_pending_recyclers: &AtomicBool,
    recycler_id: u64,
    mut bytes: Vec<u8>,
) {
    if recycler_id == 0 {
        return;
    }
    if !recyclers.contains_key(&recycler_id) && has_pending_recyclers.swap(false, Ordering::AcqRel)
    {
        let mut guard = lock(pending_recyclers);
        for (id, tx) in guard.drain(..) {
            recyclers.insert(id, tx);
        }
    }
    if let Some(tx) = recyclers.get(&recycler_id) {
        bytes.clear();
        if bytes.capacity() > SCRATCH_MAX_CAPACITY {
            bytes.shrink_to(SCRATCH_MAX_CAPACITY);
        }
        if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = tx.try_send(bytes) {
            recyclers.remove(&recycler_id);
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
