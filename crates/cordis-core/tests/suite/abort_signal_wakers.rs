use cordis_core::{AbortController, AbortedFuture, AbortedReasonFuture};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::thread;

struct CountingWake {
  wakes: AtomicUsize,
}

impl CountingWake {
  fn new() -> Arc<Self> {
    Arc::new(Self { wakes: AtomicUsize::new(0) })
  }

  fn count(&self) -> usize {
    self.wakes.load(Ordering::SeqCst)
  }
}

impl Wake for CountingWake {
  fn wake(self: Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::SeqCst);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::SeqCst);
  }
}

fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}

#[test]
fn aborted_futures_preserve_send_sync_unpin() {
  assert_send_sync_unpin::<AbortedFuture>();
  assert_send_sync_unpin::<AbortedReasonFuture>();
}

#[test]
fn poll_drop_20k_cycles_retains_zero_wakers_and_triggers_zero_spurious_wakes() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let wake_counter = CountingWake::new();
  let waker = Waker::from(Arc::clone(&wake_counter));
  let mut cx = TaskContext::from_waker(&waker);

  for i in 0..20_000usize {
    if i % 2 == 0 {
      let mut fut = signal.aborted();
      assert!(matches!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending));
      assert_eq!(signal.waker_count(), 1);
      drop(fut);
    } else {
      let mut fut = signal.aborted_with_reason();
      assert!(matches!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending));
      assert_eq!(signal.waker_count(), 1);
      drop(fut);
    }
    assert_eq!(signal.waker_count(), 0);
  }

  // Backing Chain arena must reuse the freed slot in O(1) without unbounded growth.
  assert_eq!(signal.waker_count(), 0);
  assert!(signal.waker_slot_count() <= 2, "expected O(1) slot reuse, got {} slots", signal.waker_slot_count());

  // Aborting after all futures were dropped must wake zero wakers.
  controller.abort_with_reason("shutdown");
  assert_eq!(wake_counter.count(), 0);
  assert_eq!(signal.waker_count(), 0);
}

#[test]
fn repoll_replaces_waker_in_place_without_leaking_or_spurious_wakes() {
  let controller = AbortController::new();
  let signal = controller.signal();

  let wake_a = CountingWake::new();
  let wake_b = CountingWake::new();
  let waker_a = Waker::from(Arc::clone(&wake_a));
  let waker_b = Waker::from(Arc::clone(&wake_b));
  let mut cx_a = TaskContext::from_waker(&waker_a);
  let mut cx_b = TaskContext::from_waker(&waker_b);

  let mut fut1 = signal.aborted();
  let mut fut2 = signal.aborted_with_reason();

  // First poll registers one slot per future.
  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_a), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_a), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);

  // Re-poll with the same waker does not allocate a new slot.
  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_a), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_a), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);
  assert_eq!(signal.waker_slot_count(), 2);

  // Re-poll with a different waker replaces in place without growing the chain.
  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_b), Poll::Pending));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_b), Poll::Pending));
  assert_eq!(signal.waker_count(), 2);
  assert_eq!(signal.waker_slot_count(), 2);

  // Triggering abort wakes only waker B (once per future), never stale waker A.
  controller.abort_with_reason("replaced");
  assert_eq!(wake_a.count(), 0);
  assert_eq!(wake_b.count(), 2);
  assert_eq!(signal.waker_count(), 0);

  // Polling after abort resolves immediately and clears internal state.
  assert!(matches!(Pin::new(&mut fut1).poll(&mut cx_b), Poll::Ready(())));
  assert!(matches!(Pin::new(&mut fut2).poll(&mut cx_b), Poll::Ready(r) if r == "replaced"));
  drop(fut1);
  drop(fut2);
  assert_eq!(signal.waker_count(), 0);
}

#[test]
fn concurrent_poll_drop_and_abort_race_safety() {
  for round in 0..64usize {
    let controller = AbortController::new();
    let signal = controller.signal();
    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::with_capacity(4);

    for tid in 0..4usize {
      let sig = signal.clone();
      let bar = Arc::clone(&barrier);
      handles.push(thread::spawn(move || {
        let wake = CountingWake::new();
        let waker = Waker::from(Arc::clone(&wake));
        let mut cx = TaskContext::from_waker(&waker);
        bar.wait();

        // Churn poll-drop cycles racing with abort.
        for iter in 0..200usize {
          if (tid + iter) % 2 == 0 {
            let mut f = sig.aborted();
            if Pin::new(&mut f).poll(&mut cx).is_ready() {
              break;
            }
          } else {
            let mut f = sig.aborted_with_reason();
            if let Poll::Ready(reason) = Pin::new(&mut f).poll(&mut cx) {
              assert_eq!(reason, format!("race-{round}"));
              break;
            }
          }
        }

        // A live future polled around or after abort must never lose readiness once aborted.
        let mut live = sig.aborted_with_reason();
        loop {
          match Pin::new(&mut live).poll(&mut cx) {
            Poll::Ready(reason) => {
              assert_eq!(reason, format!("race-{round}"));
              break;
            }
            Poll::Pending => thread::yield_now(),
          }
        }
      }));
    }

    barrier.wait();
    controller.abort_with_reason(format!("race-{round}"));

    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(signal.waker_count(), 0);
  }
}
