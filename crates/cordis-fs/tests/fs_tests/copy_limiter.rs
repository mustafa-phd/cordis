use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use cordis_fs::fs::CopyLimiter;

#[derive(Default)]
struct CountingWaker {
    wakes: AtomicUsize,
}

impl CountingWaker {
    fn new() -> (Arc<Self>, Waker) {
        let counter = Arc::new(Self::default());
        let waker = Waker::from(Arc::clone(&counter));
        (counter, waker)
    }

    fn count(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once<F: Future + Unpin>(fut: &mut F, waker: &Waker) -> Poll<F::Output> {
    let mut cx = Context::from_waker(waker);
    Pin::new(fut).poll(&mut cx)
}

#[test]
fn fifo_wakeup_order_is_preserved() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed immediately"),
    };

    let (c1, w1) = CountingWaker::new();
    let (c2, w2) = CountingWaker::new();
    let (c3, w3) = CountingWaker::new();
    let mut f1 = limiter.acquire();
    let mut f2 = limiter.acquire();
    let mut f3 = limiter.acquire();

    assert!(poll_once(&mut f1, &w1).is_pending());
    assert!(poll_once(&mut f2, &w2).is_pending());
    assert!(poll_once(&mut f3, &w3).is_pending());

    drop(p0);
    assert_eq!(c1.count(), 1);
    assert_eq!(c2.count(), 0);
    assert_eq!(c3.count(), 0);

    let p1 = match poll_once(&mut f1, &w1) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("first waiter should acquire"),
    };
    drop(p1);
    assert_eq!(c2.count(), 1);
    assert_eq!(c3.count(), 0);

    let p2 = match poll_once(&mut f2, &w2) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("second waiter should acquire"),
    };
    drop(p2);
    assert_eq!(c3.count(), 1);

    let p3 = match poll_once(&mut f3, &w3) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("third waiter should acquire"),
    };
    drop(p3);
}

#[test]
fn middle_and_tail_drops_unlink_without_corrupting_fifo() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed"),
    };

    let (c1, w1) = CountingWaker::new();
    let (c2, w2) = CountingWaker::new();
    let (c3, w3) = CountingWaker::new();
    let (c4, w4) = CountingWaker::new();
    let mut f1 = limiter.acquire();
    let mut f2 = limiter.acquire();
    let mut f3 = limiter.acquire();
    let mut f4 = limiter.acquire();

    assert!(poll_once(&mut f1, &w1).is_pending());
    assert!(poll_once(&mut f2, &w2).is_pending());
    assert!(poll_once(&mut f3, &w3).is_pending());
    assert!(poll_once(&mut f4, &w4).is_pending());

    // Drop middle (f2) and tail (f4) while queued.
    drop(f2);
    drop(f4);
    assert_eq!(c1.count(), 0);
    assert_eq!(c2.count(), 0);
    assert_eq!(c3.count(), 0);
    assert_eq!(c4.count(), 0);

    // Enqueue a new waiter f5 (should reuse freed slot and sit behind f3).
    let (c5, w5) = CountingWaker::new();
    let mut f5 = limiter.acquire();
    assert!(poll_once(&mut f5, &w5).is_pending());

    // Drop head (f1) while queued as well.
    drop(f1);
    assert_eq!(c3.count(), 0);
    assert_eq!(c5.count(), 0);

    // Releasing p0 must wake f3 first, then f5.
    drop(p0);
    assert_eq!(c3.count(), 1);
    assert_eq!(c5.count(), 0);

    let p3 = match poll_once(&mut f3, &w3) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("f3 should acquire"),
    };
    drop(p3);
    assert_eq!(c5.count(), 1);
    assert!(poll_once(&mut f5, &w5).is_ready());
}

#[test]
fn repoll_updates_waker_in_place_without_losing_fifo_position() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed"),
    };

    let (c1_old, w1_old) = CountingWaker::new();
    let (c1_new, w1_new) = CountingWaker::new();
    let (c2, w2) = CountingWaker::new();
    let mut f1 = limiter.acquire();
    let mut f2 = limiter.acquire();

    assert!(poll_once(&mut f1, &w1_old).is_pending());
    assert!(poll_once(&mut f2, &w2).is_pending());

    // Spurious re-poll of f1 with a new waker must update in-place and keep f1 ahead of f2.
    assert!(poll_once(&mut f1, &w1_new).is_pending());

    drop(p0);
    assert_eq!(c1_old.count(), 0);
    assert_eq!(c1_new.count(), 1);
    assert_eq!(c2.count(), 0);
}

#[test]
fn dropped_woken_future_hands_off_available_permit_to_next_waiter() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed"),
    };

    let (c1, w1) = CountingWaker::new();
    let (c2, w2) = CountingWaker::new();
    let mut f1 = limiter.acquire();
    let mut f2 = limiter.acquire();

    assert!(poll_once(&mut f1, &w1).is_pending());
    assert!(poll_once(&mut f2, &w2).is_pending());

    // Release p0 -> pops and wakes f1, leaving available = 1.
    drop(p0);
    assert_eq!(c1.count(), 1);
    assert_eq!(c2.count(), 0);

    // f1 is cancelled before polling -> must wake f2 since available > 0.
    drop(f1);
    assert_eq!(c2.count(), 1);
    assert!(poll_once(&mut f2, &w2).is_ready());
}

#[test]
fn generation_check_protects_reused_slot_on_drop_and_repoll() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed"),
    };

    let (c1, w1) = CountingWaker::new();
    let (c2, w2) = CountingWaker::new();
    let mut f1 = limiter.acquire();
    let mut f2 = limiter.acquire();

    // f1 occupies slot 0 (id 0), f2 occupies slot 1 (id 1).
    assert!(poll_once(&mut f1, &w1).is_pending());
    assert!(poll_once(&mut f2, &w2).is_pending());

    // Drop p0 -> pops f1 (freeing slot 0) and wakes f1. available = 1.
    drop(p0);
    assert_eq!(c1.count(), 1);

    // Another caller steals the available permit before f1 polls. available = 0.
    let mut thief = limiter.acquire();
    let p_thief = match poll_once(&mut thief, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("thief should steal available permit"),
    };

    // f3 enqueues and reuses slot 0 with a new generation id (id 2).
    let (c3, w3) = CountingWaker::new();
    let mut f3 = limiter.acquire();
    assert!(poll_once(&mut f3, &w3).is_pending());
    assert_eq!(limiter.waiter_slab_slots(), 2);

    // Case A: f1 (still holding stale (slot=0, id=0)) re-polls while available == 0.
    // Must NOT overwrite f3's waker at slot 0; instead re-enqueues f1 at tail.
    let (c1_re, w1_re) = CountingWaker::new();
    assert!(poll_once(&mut f1, &w1_re).is_pending());

    // Release thief permit -> wakes f2 (head), then f2 releases -> wakes f3 (NOT f1_re).
    drop(p_thief);
    assert_eq!(c2.count(), 1);
    assert_eq!(c3.count(), 0);
    assert_eq!(c1_re.count(), 0);

    let p2 = match poll_once(&mut f2, &w2) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("f2 should acquire"),
    };
    drop(p2);
    assert_eq!(c3.count(), 1);
    assert_eq!(c1_re.count(), 0);

    // Now test Case B: f3 was popped (slot 0 freed) and f4 reuses slot 0, then f3 drops while available > 0.
    // First steal available so f4 parks in slot 0.
    let mut thief2 = limiter.acquire();
    let p_thief2 = match poll_once(&mut thief2, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("thief2 should steal available permit"),
    };
    let (c4, w4) = CountingWaker::new();
    let mut f4 = limiter.acquire();
    assert!(poll_once(&mut f4, &w4).is_pending());

    // Drop thief2 -> pops f1_re (wakes f1_re), leaving available = 1 and f4 in slot 0.
    drop(p_thief2);
    assert_eq!(c1_re.count(), 1);
    assert_eq!(c4.count(), 0);

    // Drop f3 (which still holds stale (slot=0, id=2)) while available == 1.
    // Generation check must prevent unlinking f4, and handoff must pop & wake f4!
    drop(f3);
    assert_eq!(c4.count(), 1);

    // Clean up remaining woken futures.
    drop(f1);
    let p4 = match poll_once(&mut f4, &w4) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("f4 should acquire after handoff"),
    };
    drop(p4);
}

#[test]
fn slot_reuse_keeps_slab_bounded_across_many_cycles() {
    let limiter = CopyLimiter::new(1);
    let (_, w0) = CountingWaker::new();
    let mut f0 = limiter.acquire();
    let p0 = match poll_once(&mut f0, &w0) {
        Poll::Ready(p) => p,
        Poll::Pending => panic!("initial acquire should succeed"),
    };

    for _ in 0..500 {
        let (_, w1) = CountingWaker::new();
        let (_, w2) = CountingWaker::new();
        let mut a = limiter.acquire();
        let mut b = limiter.acquire();
        assert!(poll_once(&mut a, &w1).is_pending());
        assert!(poll_once(&mut b, &w2).is_pending());
        drop(a);
        drop(b);
    }

    assert!(
        limiter.waiter_slab_slots() <= 2,
        "expected bounded slot reuse, got {} slots",
        limiter.waiter_slab_slots()
    );
    drop(p0);
}
