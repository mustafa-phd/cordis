use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};

use cordis_logger::__internal::{
    PendingRecyclerList, WorkerRecyclers, current_thread_recycler, register_pending_recycler,
    worker_recycle_buffer,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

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
    assert!(recyclers.contains_key(&id));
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
    assert!(recyclers.is_empty());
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
    assert_eq!(recyclers.len(), thread_count + 1);

    allow_exit.wait();
    for handle in handles {
        handle.join().expect("thread join");
    }

    // Next recycle from the surviving thread prunes all exited threads.
    worker_recycle_buffer(&mut recyclers, &pending, &has_pending, live_id, Vec::new());
    assert_eq!(recyclers.len(), 1);
    assert!(recyclers.contains_key(&live_id));
    for tid in lock(&exited_ids).iter() {
        assert!(!recyclers.contains_key(tid));
    }
}
