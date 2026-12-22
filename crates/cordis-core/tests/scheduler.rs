use cordis_core::error::CoreError;
use cordis_core::lock::lock;
use cordis_core::scheduler::{Scheduler, oneshot};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

struct CountingWake(AtomicUsize);
impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn scheduler_register_waker_deduplicates_repeated_registrations() {
    let scheduler = Scheduler::new(None);
    let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
    for _ in 0..100 {
        scheduler.register_waker(&waker);
    }
    assert_eq!(scheduler.waiter_count(), 1);
}

#[test]
fn poll_pending_isolates_panicking_task_and_preserves_healthy_and_pending_tasks() {
    let scheduler = Scheduler::new(None);
    let reported: Arc<Mutex<Vec<CoreError>>> = Arc::new(Mutex::new(Vec::new()));
    let reported_cb = Arc::clone(&reported);
    scheduler.set_panic_hook(Arc::new(move |err| {
        lock(&reported_cb).push(err);
    }));

    let ran_before = Arc::new(AtomicBool::new(false));
    let ran_after = Arc::new(AtomicBool::new(false));
    let pending_polls = Arc::new(AtomicUsize::new(0));
    let release_pending = Arc::new(AtomicBool::new(false));

    let rb = Arc::clone(&ran_before);
    scheduler.spawn(Box::pin(async move {
        rb.store(true, Ordering::SeqCst);
    }));

    scheduler.spawn(Box::pin(async move {
        panic!("boom inside scheduler task");
    }));

    let ra = Arc::clone(&ran_after);
    scheduler.spawn(Box::pin(async move {
        ra.store(true, Ordering::SeqCst);
    }));

    struct GateFuture {
        polls: Arc<AtomicUsize>,
        release: Arc<AtomicBool>,
    }
    impl Future for GateFuture {
        type Output = ();
        fn poll(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<()> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.release.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    scheduler.spawn(Box::pin(GateFuture {
        polls: Arc::clone(&pending_polls),
        release: Arc::clone(&release_pending),
    }));

    let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
    let mut cx = TaskContext::from_waker(&waker);

    assert!(scheduler.poll_pending(&mut cx));
    assert!(ran_before.load(Ordering::SeqCst));
    assert!(ran_after.load(Ordering::SeqCst));
    assert!(pending_polls.load(Ordering::SeqCst) >= 1);
    assert!(scheduler.has_pending());

    let errs = lock(&reported);
    assert_eq!(errs.len(), 1);
    assert!(
        matches!(&errs[0], CoreError::Panic(msg) if msg.contains("boom inside scheduler task"))
    );
    drop(errs);

    // SchedulerInner must not be poisoned and pending task completes once released.
    release_pending.store(true, Ordering::SeqCst);
    assert!(scheduler.poll_pending(&mut cx));
    assert!(!scheduler.has_pending());
}

#[test]
fn oneshot_sender_drop_recovers_from_poisoned_state_during_unwind() {
    let (tx, mut rx) = oneshot::<u32>();
    let wake_counter = Arc::new(CountingWake(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wake_counter));
    let mut cx = TaskContext::from_waker(&waker);

    // Register a waker on the receiver before poisoning the mutex.
    assert_eq!(Pin::new(&mut rx).poll(&mut cx), Poll::Pending);

    // Deliberately poison the shared oneshot mutex.
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tx.with_state_lock(|| {
            panic!("poison oneshot mutex");
        });
    }));
    assert!(poison_res.is_err());
    assert!(tx.is_state_poisoned());

    // Drop OneshotSender during panic unwinding: must recover without double-panic abort.
    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _tx = tx;
        panic!("unwind while dropping OneshotSender on poisoned mutex");
    }));
    assert!(unwind_res.is_err());

    assert_eq!(wake_counter.0.load(Ordering::SeqCst), 1);
    assert_eq!(Pin::new(&mut rx).poll(&mut cx), Poll::Ready(Err(())));
}

#[test]
fn scheduler_recovers_from_poisoned_inner_mutex() {
    let scheduler = Scheduler::new(None);
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        scheduler.with_inner_lock(|| {
            panic!("poison scheduler mutex");
        });
    }));
    assert!(poison_res.is_err());
    assert!(scheduler.is_inner_poisoned());

    let ran = Arc::new(AtomicBool::new(false));
    let ran_clone = Arc::clone(&ran);
    scheduler.spawn(Box::pin(async move {
        ran_clone.store(true, Ordering::SeqCst);
    }));
    assert!(scheduler.has_pending());

    let waker = Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
    let mut cx = TaskContext::from_waker(&waker);
    assert!(scheduler.poll_pending(&mut cx));
    assert!(ran.load(Ordering::SeqCst));
    assert!(!scheduler.has_pending());
}
