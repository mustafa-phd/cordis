use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, EffectOutput, Service};
use cordis_timer::{CronSchedule, TimerService, Timers};
use tokio::sync::Notify;

async fn yield_rounds(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

#[tokio::test(start_paused = true)]
async fn after_fires_once_and_respects_handle_cancel_and_fiber_disposal() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));

  let h1 = Arc::clone(&hits);
  let _handle = root.after(Duration::from_millis(50), async move {
    h1.fetch_add(1, Ordering::SeqCst);
  });

  // Handle cancelled before deadline must never fire.
  let h2 = Arc::clone(&hits);
  let cancelled = root.after(Duration::from_millis(50), async move {
    h2.fetch_add(10, Ordering::SeqCst);
  });
  cancelled.cancel();
  assert!(cancelled.is_cancelled());

  tokio::time::sleep(Duration::from_millis(60)).await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Child fiber disposal cancels pending child timers while sibling timers continue.
  let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let slot_c = Arc::clone(&child_ctx_slot);
  let child_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&child_hits);
  let child_fiber = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *slot_c.lock().unwrap() = Some(ctx.clone());
      let ch = Arc::clone(&ch);
      let _pending = ctx.after(Duration::from_millis(100), async move {
        ch.fetch_add(1, Ordering::SeqCst);
      });
      Ok(EffectOutput::None)
    })
    .expect("mount child plugin");
  yield_rounds(4).await;

  let sibling_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sibling_hits);
  let _sibling = root.after(Duration::from_millis(100), async move {
    sh.fetch_add(1, Ordering::SeqCst);
  });

  child_fiber.dispose().await.expect("dispose child");
  tokio::time::sleep(Duration::from_millis(150)).await;
  assert_eq!(child_hits.load(Ordering::SeqCst), 0, "disposed child timer must not fire");
  assert_eq!(sibling_hits.load(Ordering::SeqCst), 1, "sibling timer must continue firing");

  // Scheduling on an already-disposed child context returns a cancelled handle immediately.
  let disposed_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
  let late = disposed_ctx.after(Duration::from_millis(10), async {});
  assert!(late.is_cancelled());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_repeats_non_overlapping_and_stops_on_dispose() {
  let root = Context::new();
  let ticks = Arc::new(AtomicUsize::new(0));
  let t = Arc::clone(&ticks);

  let handle = root.every(Duration::from_secs(1), move || {
    let t = Arc::clone(&t);
    async move {
      t.fetch_add(1, Ordering::SeqCst);
    }
  });

  tokio::time::sleep(Duration::from_millis(3_500)).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 3);

  handle.dispose();
  tokio::time::sleep(Duration::from_secs(5)).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 3);

  // Verify non-overlapping MissedTickBehavior::Delay when a tick body sleeps longer than the period.
  let active = Arc::new(AtomicUsize::new(0));
  let max_active = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let (a, ma, c) = (Arc::clone(&active), Arc::clone(&max_active), Arc::clone(&completed));
  let slow_handle = root.every(Duration::from_millis(50), move || {
    let (a, ma, c) = (Arc::clone(&a), Arc::clone(&ma), Arc::clone(&c));
    async move {
      let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
      ma.fetch_max(cur, Ordering::SeqCst);
      tokio::time::sleep(Duration::from_millis(120)).await;
      a.fetch_sub(1, Ordering::SeqCst);
      c.fetch_add(1, Ordering::SeqCst);
    }
  });

  tokio::time::sleep(Duration::from_millis(400)).await;
  slow_handle.cancel();
  assert_eq!(max_active.load(Ordering::SeqCst), 1, "interval ticks must never overlap");
  assert!(completed.load(Ordering::SeqCst) >= 2);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn concurrent_non_blocking_execution_when_one_callback_sleeps() {
  let root = Context::new();
  let slow_done = Arc::new(AtomicBool::new(false));
  let fast_hits = Arc::new(AtomicUsize::new(0));

  let sd = Arc::clone(&slow_done);
  let _slow = root.after(Duration::from_millis(10), async move {
    tokio::time::sleep(Duration::from_secs(10)).await;
    sd.store(true, Ordering::SeqCst);
  });

  let fh = Arc::clone(&fast_hits);
  let _fast = root.every(Duration::from_millis(20), move || {
    let fh = Arc::clone(&fh);
    async move {
      fh.fetch_add(1, Ordering::SeqCst);
    }
  });

  tokio::time::sleep(Duration::from_millis(105)).await;
  assert!(!slow_done.load(Ordering::SeqCst), "slow timer should still be sleeping");
  assert_eq!(fast_hits.load(Ordering::SeqCst), 5, "fast timer must not be blocked by slow callback");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn self_disposal_from_inside_timer_callback_completes_without_deadlock() {
  let root = Context::new();
  let disposed = Arc::new(Notify::new());
  let done_flag = Arc::new(AtomicBool::new(false));
  let sibling_fired = Arc::new(AtomicBool::new(false));

  let ctx_clone = root.clone();
  let d_notify = Arc::clone(&disposed);
  let d_flag = Arc::clone(&done_flag);
  let _self_disposer = root.after(Duration::from_millis(20), async move {
    ctx_clone.fiber().dispose().await.expect("self-disposal must not deadlock");
    d_flag.store(true, Ordering::SeqCst);
    d_notify.notify_one();
  });

  let sf = Arc::clone(&sibling_fired);
  let _sibling = root.after(Duration::from_millis(100), async move {
    sf.store(true, Ordering::SeqCst);
  });

  let notified = disposed.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  tokio::time::advance(Duration::from_millis(20)).await;
  tokio::time::timeout(Duration::from_secs(2), notified).await.expect("self-disposal must complete promptly");
  assert!(done_flag.load(Ordering::SeqCst));

  tokio::time::sleep(Duration::from_millis(200)).await;
  assert!(!sibling_fired.load(Ordering::SeqCst), "sibling timer must be cancelled by self-disposal");
}

#[tokio::test(start_paused = true)]
async fn panic_isolation_does_not_affect_concurrent_timers() {
  let root = Context::new();
  let survivor_hits = Arc::new(AtomicUsize::new(0));

  let _panicker = root.after(Duration::from_millis(10), async move {
    panic!("intentional timer panic");
  });

  let sh = Arc::clone(&survivor_hits);
  let _survivor = root.after(Duration::from_millis(20), async move {
    sh.fetch_add(1, Ordering::SeqCst);
  });

  tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(survivor_hits.load(Ordering::SeqCst), 1);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn paused_time_cron_executes_accurately_and_stops_on_dispose() {
  let root = Context::new();
  let svc = TimerService::for_context(&root);
  assert_eq!(TimerService::NAME, "std:timer");
  root.provide(Arc::new(svc.clone())).expect("provide TimerService");

  let sec_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sec_hits);
  let h_sec = svc.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let sh = Arc::clone(&sh);
    async move {
      sh.fetch_add(1, Ordering::SeqCst);
    }
  });

  for expected in 1..=5 {
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(sec_hits.load(Ordering::SeqCst), expected);
  }

  h_sec.dispose();
  tokio::time::advance(Duration::from_secs(5)).await;
  yield_rounds(4).await;
  assert_eq!(sec_hits.load(Ordering::SeqCst), 5);

  let five_sec_hits = Arc::new(AtomicUsize::new(0));
  let fsh = Arc::clone(&five_sec_hits);
  let _h_5s = root.cron(CronSchedule::parse("*/5 * * * * *").unwrap(), move || {
    let fsh = Arc::clone(&fsh);
    async move {
      fsh.fetch_add(1, Ordering::SeqCst);
    }
  });

  let two_min_hits = Arc::new(AtomicUsize::new(0));
  let tmh = Arc::clone(&two_min_hits);
  let _h_2m = root.cron(CronSchedule::parse("*/2 * * * *").unwrap(), move || {
    let tmh = Arc::clone(&tmh);
    async move {
      tmh.fetch_add(1, Ordering::SeqCst);
    }
  });

  for expected in 1..=3 {
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(4).await;
    assert_eq!(five_sec_hits.load(Ordering::SeqCst), expected);
  }

  let before_2m = two_min_hits.load(Ordering::SeqCst);
  for step in 1..=3 {
    tokio::time::advance(Duration::from_secs(120)).await;
    yield_rounds(4).await;
    assert_eq!(two_min_hits.load(Ordering::SeqCst), before_2m + step);
  }

  let hits_5s_before = five_sec_hits.load(Ordering::SeqCst);
  let hits_2m_before = two_min_hits.load(Ordering::SeqCst);
  root.fiber().dispose().await.unwrap();
  yield_rounds(4).await;

  tokio::time::advance(Duration::from_secs(240)).await;
  yield_rounds(4).await;
  assert_eq!(five_sec_hits.load(Ordering::SeqCst), hits_5s_before);
  assert_eq!(two_min_hits.load(Ordering::SeqCst), hits_2m_before);
}
