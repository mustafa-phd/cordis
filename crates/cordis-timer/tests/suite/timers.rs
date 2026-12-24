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
  struct DropFlag {
    dropped: Arc<AtomicBool>,
    notify: Arc<Notify>,
  }
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.dropped.store(true, Ordering::SeqCst);
      self.notify.notify_one();
    }
  }

  let root = Context::new();
  let disposed = Arc::new(Notify::new());
  let dropped_flag = Arc::new(AtomicBool::new(false));
  let completed_after_dispose = Arc::new(AtomicBool::new(false));
  let sibling_fired = Arc::new(AtomicBool::new(false));

  let ctx_clone = root.clone();
  let d_notify = Arc::clone(&disposed);
  let d_dropped = Arc::clone(&dropped_flag);
  let d_after = Arc::clone(&completed_after_dispose);
  let self_disposer = root.after(Duration::from_millis(20), async move {
    let _guard = DropFlag { dropped: d_dropped, notify: d_notify };
    ctx_clone.fiber().dispose().await.expect("self-disposal must not deadlock");
    d_after.store(true, Ordering::SeqCst);
  });

  let sf = Arc::clone(&sibling_fired);
  let sibling = root.after(Duration::from_millis(100), async move {
    sf.store(true, Ordering::SeqCst);
  });

  let notified = disposed.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  tokio::time::advance(Duration::from_millis(20)).await;
  tokio::time::timeout(Duration::from_secs(2), notified).await.expect("self-disposal must complete promptly");
  tokio::time::timeout(Duration::from_secs(2), root.fiber().settle()).await.expect("fiber settle must complete promptly");
  assert!(dropped_flag.load(Ordering::SeqCst), "self-disposing callback must be cancelled and dropped");
  assert!(!completed_after_dispose.load(Ordering::SeqCst), "cancelled callback must not run past self-disposal");
  assert!(self_disposer.is_cancelled(), "self-disposing timer handle must report cancelled");
  assert!(sibling.is_cancelled(), "sibling timer handle must report cancelled");

  tokio::time::sleep(Duration::from_millis(200)).await;
  assert!(!sibling_fired.load(Ordering::SeqCst), "sibling timer must be cancelled by self-disposal");
}

#[tokio::test(start_paused = true)]
async fn fiber_disposal_cancels_in_flight_callbacks_and_marks_handles_cancelled() {
  struct DropMarker(Arc<AtomicBool>);
  impl Drop for DropMarker {
    fn drop(&mut self) {
      self.0.store(true, Ordering::SeqCst);
    }
  }

  let root = Context::new();
  let after_started = Arc::new(Notify::new());
  let after_dropped = Arc::new(AtomicBool::new(false));
  let after_completed = Arc::new(AtomicBool::new(false));
  let every_started = Arc::new(Notify::new());
  let every_dropped = Arc::new(AtomicBool::new(false));
  let every_completed = Arc::new(AtomicBool::new(false));
  let cron_started = Arc::new(Notify::new());
  let cron_dropped = Arc::new(AtomicBool::new(false));
  let cron_completed = Arc::new(AtomicBool::new(false));

  let child_handles = Arc::new(std::sync::Mutex::new(None::<(cordis_timer::TimerHandle, cordis_timer::TimerHandle, cordis_timer::TimerHandle)>));
  let child_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));

  let (as_n, ad, ac) = (Arc::clone(&after_started), Arc::clone(&after_dropped), Arc::clone(&after_completed));
  let (es_n, ed, ec) = (Arc::clone(&every_started), Arc::clone(&every_dropped), Arc::clone(&every_completed));
  let (cs_n, cd, cc) = (Arc::clone(&cron_started), Arc::clone(&cron_dropped), Arc::clone(&cron_completed));
  let handles_slot = Arc::clone(&child_handles);
  let ctx_slot = Arc::clone(&child_ctx_slot);

  let child_fiber = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *ctx_slot.lock().unwrap() = Some(ctx.clone());

      let (as_n, ad, ac) = (Arc::clone(&as_n), Arc::clone(&ad), Arc::clone(&ac));
      let h_after = ctx.after(Duration::from_millis(10), async move {
        let _drop = DropMarker(ad);
        as_n.notify_one();
        std::future::pending::<()>().await;
        ac.store(true, Ordering::SeqCst);
      });

      let (es_n, ed, ec) = (Arc::clone(&es_n), Arc::clone(&ed), Arc::clone(&ec));
      let h_every = ctx.every(Duration::from_millis(10), move || {
        let (es_n, ed, ec) = (Arc::clone(&es_n), Arc::clone(&ed), Arc::clone(&ec));
        async move {
          let _drop = DropMarker(ed);
          es_n.notify_one();
          std::future::pending::<()>().await;
          ec.store(true, Ordering::SeqCst);
        }
      });

      let (cs_n, cd, cc) = (Arc::clone(&cs_n), Arc::clone(&cd), Arc::clone(&cc));
      let h_cron = ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
        let (cs_n, cd, cc) = (Arc::clone(&cs_n), Arc::clone(&cd), Arc::clone(&cc));
        async move {
          let _drop = DropMarker(cd);
          cs_n.notify_one();
          std::future::pending::<()>().await;
          cc.store(true, Ordering::SeqCst);
        }
      });

      *handles_slot.lock().unwrap() = Some((h_after, h_every, h_cron));
      Ok(EffectOutput::None)
    })
    .expect("mount child plugin");

  let a_wait = after_started.notified();
  let e_wait = every_started.notified();
  let c_wait = cron_started.notified();
  tokio::pin!(a_wait);
  tokio::pin!(e_wait);
  tokio::pin!(c_wait);
  a_wait.as_mut().enable();
  e_wait.as_mut().enable();
  c_wait.as_mut().enable();

  yield_rounds(4).await;
  tokio::time::advance(Duration::from_secs(1)).await;
  tokio::time::timeout(Duration::from_secs(2), async {
    a_wait.await;
    e_wait.await;
    c_wait.await;
  })
  .await
  .expect("all three callbacks must enter execution before disposal");

  assert!(!after_dropped.load(Ordering::SeqCst));
  assert!(!every_dropped.load(Ordering::SeqCst));
  assert!(!cron_dropped.load(Ordering::SeqCst));

  let (h_after, h_every, h_cron) = child_handles.lock().unwrap().clone().unwrap();
  assert!(!h_after.is_cancelled());
  assert!(!h_every.is_cancelled());
  assert!(!h_cron.is_cancelled());

  // Fiber disposal must cancel and drain all three in-flight callbacks before returning.
  tokio::time::timeout(Duration::from_secs(2), child_fiber.dispose()).await.expect("dispose must not hang on in-flight callbacks").expect("child dispose must succeed");

  assert!(after_dropped.load(Ordering::SeqCst), "in-flight after callback must be dropped before dispose returns");
  assert!(every_dropped.load(Ordering::SeqCst), "in-flight every callback must be dropped before dispose returns");
  assert!(cron_dropped.load(Ordering::SeqCst), "in-flight cron callback must be dropped before dispose returns");
  assert!(!after_completed.load(Ordering::SeqCst));
  assert!(!every_completed.load(Ordering::SeqCst));
  assert!(!cron_completed.load(Ordering::SeqCst));
  assert!(h_after.is_cancelled(), "disposed after handle must report is_cancelled() == true");
  assert!(h_every.is_cancelled(), "disposed every handle must report is_cancelled() == true");
  assert!(h_cron.is_cancelled(), "disposed cron handle must report is_cancelled() == true");

  // Scheduling on an already-disposed fiber must return cancelled handles without spawning work.
  let disposed_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
  let late_ran = Arc::new(AtomicBool::new(false));
  let lr1 = Arc::clone(&late_ran);
  let lr2 = Arc::clone(&late_ran);
  let lr3 = Arc::clone(&late_ran);
  let late_after = disposed_ctx.after(Duration::from_millis(1), async move {
    lr1.store(true, Ordering::SeqCst);
  });
  let late_every = disposed_ctx.every(Duration::from_millis(1), move || {
    let lr2 = Arc::clone(&lr2);
    async move {
      lr2.store(true, Ordering::SeqCst);
    }
  });
  let late_cron = disposed_ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let lr3 = Arc::clone(&lr3);
    async move {
      lr3.store(true, Ordering::SeqCst);
    }
  });
  assert!(late_after.is_cancelled());
  assert!(late_every.is_cancelled());
  assert!(late_cron.is_cancelled());
  tokio::time::advance(Duration::from_secs(2)).await;
  yield_rounds(4).await;
  assert!(!late_ran.load(Ordering::SeqCst), "timers on disposed fiber must never run");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fiber_disposal_marks_sleeping_timers_cancelled_while_completed_timer_stays_uncancelled() {
  let root = Context::new();

  let completed_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&completed_hits);
  let completed_after = root.after(Duration::from_millis(10), async move {
    ch.fetch_add(1, Ordering::SeqCst);
  });

  let sleeping_after = root.after(Duration::from_secs(60), async {});
  let sleeping_every = root.every(Duration::from_secs(60), || async {});
  let sleeping_cron = root.cron(CronSchedule::parse("0 0 1 1 *").unwrap(), || async {});

  tokio::time::sleep(Duration::from_millis(20)).await;
  yield_rounds(4).await;
  assert_eq!(completed_hits.load(Ordering::SeqCst), 1);
  assert!(!completed_after.is_cancelled(), "naturally completed timer must not be marked cancelled");

  root.fiber().dispose().await.unwrap();

  assert!(!completed_after.is_cancelled(), "naturally completed timer must stay uncancelled after disposal");
  assert!(sleeping_after.is_cancelled(), "sleeping after timer must be marked cancelled on disposal");
  assert!(sleeping_every.is_cancelled(), "sleeping every timer must be marked cancelled on disposal");
  assert!(sleeping_cron.is_cancelled(), "sleeping cron timer must be marked cancelled on disposal");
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
  let svc = TimerService;
  assert_eq!(std::mem::size_of::<TimerService>(), 0);
  assert_eq!(TimerService::NAME, "std:timer");
  root.provide(Arc::new(svc)).expect("provide TimerService");

  let sec_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sec_hits);
  let h_sec = svc.cron_in(&root, CronSchedule::parse("* * * * * *").unwrap(), move || {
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

#[tokio::test(start_paused = true)]
async fn every_and_cron_register_zero_abort_wakers_during_active_ticks() {
  let root = Context::new();
  let signal = root.fiber().signal();
  let every_ticks = Arc::new(AtomicUsize::new(0));
  let cron_ticks = Arc::new(AtomicUsize::new(0));
  let max_wakers = Arc::new(AtomicUsize::new(0));

  let (et, mw1, sig1) = (Arc::clone(&every_ticks), Arc::clone(&max_wakers), signal.clone());
  let _h_every = root.every(Duration::from_millis(250), move || {
    let (et, mw1, sig1) = (Arc::clone(&et), Arc::clone(&mw1), sig1.clone());
    async move {
      mw1.fetch_max(sig1.waker_count(), Ordering::SeqCst);
      et.fetch_add(1, Ordering::SeqCst);
    }
  });

  let (ct, mw2, sig2) = (Arc::clone(&cron_ticks), Arc::clone(&max_wakers), signal.clone());
  let _h_cron = root.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let (ct, mw2, sig2) = (Arc::clone(&ct), Arc::clone(&mw2), sig2.clone());
    async move {
      mw2.fetch_max(sig2.waker_count(), Ordering::SeqCst);
      ct.fetch_add(1, Ordering::SeqCst);
    }
  });

  yield_rounds(4).await;
  assert_eq!(signal.waker_count(), 0, "timers must not register entries in AbortInner.wakers");
  assert_eq!(signal.waker_slot_count(), 0, "AbortInner.wakers must stay empty");
  assert_eq!(signal.listener_count(), 2, "each active timer should hold one scoped abort listener");

  for _ in 0..3 {
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(signal.waker_count(), 0, "AbortInner.wakers must stay empty across ticks");
    assert_eq!(signal.waker_slot_count(), 0);
  }

  assert!(every_ticks.load(Ordering::SeqCst) >= 3);
  assert!(cron_ticks.load(Ordering::SeqCst) >= 3);
  assert_eq!(max_wakers.load(Ordering::SeqCst), 0, "waker_count must be 0 during active timer callbacks");

  root.fiber().dispose().await.unwrap();
  assert_eq!(signal.waker_count(), 0);
  assert_eq!(signal.listener_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn cancelling_timer_handles_drops_abort_subscriptions() {
  let root = Context::new();
  let signal = root.fiber().signal();
  assert_eq!(signal.listener_count(), 0);

  let h_every = root.every(Duration::from_secs(10), || async {});
  let h_cron = root.cron(CronSchedule::parse("* * * * * *").unwrap(), || async {});
  yield_rounds(4).await;
  assert_eq!(signal.listener_count(), 2);
  assert_eq!(signal.waker_count(), 0);

  h_every.cancel();
  yield_rounds(4).await;
  assert_eq!(signal.listener_count(), 1, "cancelling every timer must drop its AbortSubscription");

  h_cron.cancel();
  yield_rounds(4).await;
  assert_eq!(signal.listener_count(), 0, "cancelling cron timer must drop its AbortSubscription");
  assert_eq!(signal.waker_count(), 0);

  // Cancelling before the spawned task runs its first poll must also leave zero listeners.
  let h_imm_every = root.every(Duration::from_secs(10), || async {});
  let h_imm_cron = root.cron(CronSchedule::parse("* * * * * *").unwrap(), || async {});
  h_imm_every.cancel();
  h_imm_cron.cancel();
  yield_rounds(4).await;
  assert_eq!(signal.listener_count(), 0);
  assert_eq!(signal.waker_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fiber_disposal_stops_every_and_cron_immediately_including_pre_registration_abort() {
  let root = Context::new();

  // Active every and cron tasks stop immediately on owning fiber disposal.
  let active_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let slot_c = Arc::clone(&active_ctx_slot);
  let active_fiber = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *slot_c.lock().unwrap() = Some(ctx.clone());
      Ok(EffectOutput::None)
    })
    .expect("mount active child fiber");
  yield_rounds(4).await;

  let active_ctx = active_ctx_slot.lock().unwrap().clone().unwrap();
  let active_signal = active_ctx.fiber().signal();
  let active_every_hits = Arc::new(AtomicUsize::new(0));
  let active_cron_hits = Arc::new(AtomicUsize::new(0));

  let aeh = Arc::clone(&active_every_hits);
  let h_every = active_ctx.every(Duration::from_millis(200), move || {
    let aeh = Arc::clone(&aeh);
    async move {
      aeh.fetch_add(1, Ordering::SeqCst);
    }
  });
  let ach = Arc::clone(&active_cron_hits);
  let h_cron = active_ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let ach = Arc::clone(&ach);
    async move {
      ach.fetch_add(1, Ordering::SeqCst);
    }
  });

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(4).await;
  assert!(active_every_hits.load(Ordering::SeqCst) >= 1);
  assert!(active_cron_hits.load(Ordering::SeqCst) >= 1);
  assert_eq!(active_signal.waker_count(), 0);
  assert_eq!(active_signal.listener_count(), 2);

  let every_before = active_every_hits.load(Ordering::SeqCst);
  let cron_before = active_cron_hits.load(Ordering::SeqCst);
  active_fiber.dispose().await.expect("dispose active child fiber");

  assert!(h_every.is_cancelled());
  assert!(h_cron.is_cancelled());
  assert_eq!(active_signal.listener_count(), 0);
  assert_eq!(active_signal.waker_count(), 0);

  tokio::time::advance(Duration::from_secs(5)).await;
  yield_rounds(4).await;
  assert_eq!(active_every_hits.load(Ordering::SeqCst), every_before);
  assert_eq!(active_cron_hits.load(Ordering::SeqCst), cron_before);

  // Disposing immediately after scheduling (before spawned tasks poll and register on_abort_scoped)
  // must stop both tasks immediately without invoking callbacks.
  let race_ctx_slot = Arc::new(std::sync::Mutex::new(None::<Context>));
  let race_slot_c = Arc::clone(&race_ctx_slot);
  let race_fiber = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *race_slot_c.lock().unwrap() = Some(ctx.clone());
      Ok(EffectOutput::None)
    })
    .expect("mount race child fiber");
  yield_rounds(4).await;

  let race_ctx = race_ctx_slot.lock().unwrap().clone().unwrap();
  let race_signal = race_ctx.fiber().signal();
  let race_hits = Arc::new(AtomicUsize::new(0));
  let rh1 = Arc::clone(&race_hits);
  let rh2 = Arc::clone(&race_hits);

  let h_race_every = race_ctx.every(Duration::from_millis(10), move || {
    let rh1 = Arc::clone(&rh1);
    async move {
      rh1.fetch_add(1, Ordering::SeqCst);
    }
  });
  let h_race_cron = race_ctx.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let rh2 = Arc::clone(&rh2);
    async move {
      rh2.fetch_add(1, Ordering::SeqCst);
    }
  });

  // Dispose without yielding first so race_signal is already aborted when the spawned tasks first poll.
  race_fiber.dispose().await.expect("dispose race child fiber");

  assert!(race_signal.is_aborted());
  assert!(h_race_every.is_cancelled());
  assert!(h_race_cron.is_cancelled());
  assert_eq!(race_signal.listener_count(), 0);
  assert_eq!(race_signal.waker_count(), 0);

  tokio::time::advance(Duration::from_secs(5)).await;
  yield_rounds(4).await;
  assert_eq!(race_hits.load(Ordering::SeqCst), 0, "pre-registration aborted timers must never run");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn unpaused_real_time_timer_smoke() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();

  let h = Arc::clone(&hits);
  let handle = root.after(Duration::from_millis(5), async move {
    h.fetch_add(1, Ordering::SeqCst);
    let _ = tx.send(());
  });

  tokio::time::timeout(Duration::from_secs(2), rx).await.expect("real-time timer must fire promptly").expect("timer sender must not drop");
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  assert!(!handle.is_cancelled());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_zero_duration_clamps_fires_and_cancels_cleanly() {
  let root = Context::new();
  let ticks = Arc::new(AtomicUsize::new(0));

  let t = Arc::clone(&ticks);
  let handle = root.every(Duration::ZERO, move || {
    let t = Arc::clone(&t);
    async move {
      t.fetch_add(1, Ordering::SeqCst);
    }
  });

  yield_rounds(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 0, "clamped zero-duration interval must not spin before time advances");

  tokio::time::advance(Duration::from_millis(1)).await;
  yield_rounds(2).await;
  let fired = ticks.load(Ordering::SeqCst);
  assert!(fired >= 1, "clamped zero-duration interval must fire once time advances");

  handle.cancel();
  assert!(handle.is_cancelled());
  yield_rounds(4).await;
  let after_cancel = ticks.load(Ordering::SeqCst);
  tokio::time::advance(Duration::from_millis(10)).await;
  yield_rounds(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), after_cancel, "cancelled zero-duration interval must not fire again");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cron_skips_missed_ticks_instead_of_firing_backlog_burst() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let first_started = Arc::new(Notify::new());
  let release_first = Arc::new(Notify::new());

  let (h, started, release) = (Arc::clone(&hits), Arc::clone(&first_started), Arc::clone(&release_first));
  let handle = root.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
    let (h, started, release) = (Arc::clone(&h), Arc::clone(&started), Arc::clone(&release));
    async move {
      if h.fetch_add(1, Ordering::SeqCst) == 0 {
        started.notify_one();
        release.notified().await;
      }
    }
  });

  let wait_started = first_started.notified();
  tokio::pin!(wait_started);
  wait_started.as_mut().enable();

  tokio::time::advance(Duration::from_secs(1)).await;
  tokio::time::timeout(Duration::from_secs(2), wait_started).await.expect("first cron tick must start");
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Jump past 5 scheduled 1-second occurrences while the first callback is still running.
  tokio::time::advance(Duration::from_secs(5)).await;
  release_first.notify_one();
  yield_rounds(8).await;
  assert_eq!(hits.load(Ordering::SeqCst), 1, "missed cron ticks must be skipped rather than firing a backlog burst");

  // Exactly one tick should fire over the following second once normal cadence resumes.
  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(8).await;
  assert_eq!(hits.load(Ordering::SeqCst), 2, "normal cron cadence must resume without queued backlog");

  handle.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_service_after_and_every_fire_repeat_and_cancel() {
  let root = Context::new();
  let svc = TimerService;
  assert_eq!(TimerService::NAME, "std:timer");

  let after_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&after_hits);
  let h_after = svc.after_in(&root, Duration::from_millis(50), async move {
    ah.fetch_add(1, Ordering::SeqCst);
  });

  let cancelled_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&cancelled_hits);
  let h_cancelled = svc.after_in(&root, Duration::from_millis(50), async move {
    ch.fetch_add(1, Ordering::SeqCst);
  });
  h_cancelled.cancel();
  assert!(h_cancelled.is_cancelled());

  let every_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&every_hits);
  let h_every = svc.every_in(&root, Duration::from_millis(100), move || {
    let eh = Arc::clone(&eh);
    async move {
      eh.fetch_add(1, Ordering::SeqCst);
    }
  });

  let fiber_every_hits = Arc::new(AtomicUsize::new(0));
  let feh = Arc::clone(&fiber_every_hits);
  let h_fiber_every = svc.every_in(&root, Duration::from_millis(100), move || {
    let feh = Arc::clone(&feh);
    async move {
      feh.fetch_add(1, Ordering::SeqCst);
    }
  });

  tokio::time::sleep(Duration::from_millis(350)).await;
  assert_eq!(after_hits.load(Ordering::SeqCst), 1);
  assert!(!h_after.is_cancelled());
  assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
  assert_eq!(every_hits.load(Ordering::SeqCst), 3);
  assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 3);

  h_every.dispose();
  assert!(h_every.is_cancelled());
  tokio::time::sleep(Duration::from_millis(200)).await;
  assert_eq!(every_hits.load(Ordering::SeqCst), 3, "disposed TimerService::every_in must stop firing");
  assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 5);

  root.fiber().dispose().await.unwrap();
  assert!(h_fiber_every.is_cancelled());
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert_eq!(fiber_every_hits.load(Ordering::SeqCst), 5, "fiber disposal must stop TimerService::every_in");
}

#[tokio::test(start_paused = true)]
async fn scoped_timer_service_cancels_on_child_disposal_while_provider_stays_active() {
  let root = Context::new();
  root.provide(Arc::new(TimerService)).expect("provide stateless TimerService");

  let provider_every_hits = Arc::new(AtomicUsize::new(0));
  let peh = Arc::clone(&provider_every_hits);
  let provider_scoped = root.service::<TimerService>().expect("root resolves Scoped<TimerService>");
  let provider_handle = provider_scoped.every(Duration::from_millis(100), move || {
    let peh = Arc::clone(&peh);
    async move {
      peh.fetch_add(1, Ordering::SeqCst);
    }
  });

  let child_after_hits = Arc::new(AtomicUsize::new(0));
  let child_every_hits = Arc::new(AtomicUsize::new(0));
  let child_cron_hits = Arc::new(AtomicUsize::new(0));
  let child_handles = Arc::new(std::sync::Mutex::new(None::<(cordis_timer::TimerHandle, cordis_timer::TimerHandle, cordis_timer::TimerHandle)>));

  let (cah, ceh, cch, ch_slot) = (Arc::clone(&child_after_hits), Arc::clone(&child_every_hits), Arc::clone(&child_cron_hits), Arc::clone(&child_handles));
  let child_fiber = root
    .inject(cordis_core::Inject::default(), move |child_ctx| {
      let scoped = child_ctx.service::<TimerService>().expect("child resolves Scoped<TimerService>");
      let cah = Arc::clone(&cah);
      let h_after = scoped.after(Duration::from_millis(500), async move {
        cah.fetch_add(1, Ordering::SeqCst);
      });
      let ceh = Arc::clone(&ceh);
      let h_every = scoped.every(Duration::from_millis(100), move || {
        let ceh = Arc::clone(&ceh);
        async move {
          ceh.fetch_add(1, Ordering::SeqCst);
        }
      });
      let cch = Arc::clone(&cch);
      let h_cron = scoped.cron(CronSchedule::parse("* * * * * *").unwrap(), move || {
        let cch = Arc::clone(&cch);
        async move {
          cch.fetch_add(1, Ordering::SeqCst);
        }
      });
      *ch_slot.lock().unwrap() = Some((h_after, h_every, h_cron));
      Ok(EffectOutput::None)
    })
    .expect("mount child fiber");

  yield_rounds(4).await;
  tokio::time::sleep(Duration::from_millis(250)).await;
  yield_rounds(4).await;
  assert_eq!(child_every_hits.load(Ordering::SeqCst), 2);
  assert_eq!(provider_every_hits.load(Ordering::SeqCst), 2);
  assert_eq!(child_after_hits.load(Ordering::SeqCst), 0);

  let (h_after, h_every, h_cron) = child_handles.lock().unwrap().clone().unwrap();
  child_fiber.dispose().await.expect("dispose child fiber");

  assert!(h_after.is_cancelled(), "child Scoped<TimerService>::after must cancel on child disposal");
  assert!(h_every.is_cancelled(), "child Scoped<TimerService>::every must cancel on child disposal");
  assert!(h_cron.is_cancelled(), "child Scoped<TimerService>::cron must cancel on child disposal");
  assert!(!provider_handle.is_cancelled(), "provider timer must remain active after child disposal");

  let child_every_at_dispose = child_every_hits.load(Ordering::SeqCst);
  let child_cron_at_dispose = child_cron_hits.load(Ordering::SeqCst);

  tokio::time::sleep(Duration::from_secs(2)).await;
  yield_rounds(4).await;
  assert_eq!(child_after_hits.load(Ordering::SeqCst), 0, "disposed child after timer must never fire");
  assert_eq!(child_every_hits.load(Ordering::SeqCst), child_every_at_dispose, "disposed child every timer must not fire");
  assert_eq!(child_cron_hits.load(Ordering::SeqCst), child_cron_at_dispose, "disposed child cron timer must not fire");
  assert!(provider_every_hits.load(Ordering::SeqCst) >= 20, "provider timer must keep firing while provider fiber stays active");

  root.fiber().dispose().await.unwrap();
  assert!(provider_handle.is_cancelled());
}
