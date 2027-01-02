#[cfg(not(target_arch = "wasm32"))]
mod native_regressions {
  use cordis_core::Context;
  use cordis_timer::{FailurePolicy, JobOptions, OverlapPolicy, ScheduleError, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  struct DropPayload {
    drops: Arc<AtomicUsize>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
  }

  impl DropPayload {
    fn new(drops: &Arc<AtomicUsize>) -> Self {
      Self { drops: Arc::clone(drops), on_drop: None }
    }
    fn with_hook(drops: &Arc<AtomicUsize>, hook: impl FnOnce() + Send + 'static) -> Self {
      Self { drops: Arc::clone(drops), on_drop: Some(Box::new(hook)) }
    }
  }

  impl Drop for DropPayload {
    fn drop(&mut self) {
      self.drops.fetch_add(1, Ordering::AcqRel);
      if let Some(f) = self.on_drop.take() {
        f();
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_by_name_no_deadlock_on_pending_eviction_self_eviction_and_listener() {
    let (root, timer) = (Context::new(), TimerService);

    // (a) Pending eviction on the same shard while calling reschedule_by_name.
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let h_pending = timer.after_in(&root, Duration::from_millis(10), async move {
      let _ = rx.await;
    });
    let h_target = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("target-a"), || async {}).unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let _ = tx.send(());
    tokio::task::yield_now().await;
    assert_eq!(timer.reschedule_by_name("target-a", TimerSchedule::After(Duration::from_secs(120))), Ok(true));
    assert!(timer.has_job("target-a"));
    h_pending.cancel();
    h_target.cancel();

    // (b) Self-eviction when the new schedule falls past end_at_ms, AND
    // (c) TimerRemovedEvent listener calling has_job and reschedule_by_name.
    let listener_called = Arc::new(AtomicBool::new(false));
    let listener_has_job = Arc::new(AtomicBool::new(true));
    let listener_resched = Arc::new(Mutex::new(None::<Result<bool, ScheduleError>>));
    let lc = Arc::clone(&listener_called);
    let lhj = Arc::clone(&listener_has_job);
    let lrs = Arc::clone(&listener_resched);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("self-evict-job") {
        lc.store(true, Ordering::Release);
        lhj.store(timer.has_job("self-evict-job"), Ordering::Release);
        *lrs.lock().unwrap() = Some(timer.reschedule_by_name("self-evict-job", TimerSchedule::After(Duration::from_secs(1))));
      }
      Ok(())
    });

    let probe = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms = probe.next_run().unwrap() - 1_000;
    probe.cancel();

    let h_self = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(5)), JobOptions::new().with_name("self-evict-job").with_end_at_ms(now_ms + 10_000), || async {}).unwrap();

    // Reschedule past end_at_ms -> triggers immediate self-eviction via drop_evicted + TimerRemovedEvent.
    assert_eq!(timer.reschedule_by_name("self-evict-job", TimerSchedule::After(Duration::from_secs(60))), Ok(true));
    assert!(listener_called.load(Ordering::Acquire));
    assert!(!listener_has_job.load(Ordering::Acquire));
    assert_eq!(*listener_resched.lock().unwrap(), Some(Ok(false)));
    assert!(!timer.has_job("self-evict-job"));
    assert!(!h_self.is_active());

    root.fiber().dispose().await.unwrap();
  }

  #[test]
  fn scheduled_handle_drops_arg_immediately_outside_tokio_runtime() {
    let (root, timer) = (Context::new(), TimerService);
    let drops = Arc::new(AtomicUsize::new(0));

    // debounce_in outside any Tokio runtime drops arg immediately.
    let deb = timer.debounce_in(&root, Duration::from_millis(50), |_p: DropPayload| {});
    let deb_clone = deb.clone();
    deb.call(DropPayload::with_hook(&drops, move || {
      // Re-entrant call into ScheduledHandle during Drop must not deadlock.
      deb_clone.cancel();
    }));
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // trailing throttle_in outside any Tokio runtime runs leading edge immediately,
    // then drops trailing arg immediately when arm_timer returns inactive.
    let led = Arc::new(AtomicUsize::new(0));
    let led_c = Arc::clone(&led);
    let thr = timer.throttle_in(&root, Duration::from_secs(60), true, move |_p: DropPayload| {
      led_c.fetch_add(1, Ordering::AcqRel);
    });
    thr.call(DropPayload::new(&drops));
    assert_eq!(led.load(Ordering::Acquire), 1);
    assert_eq!(drops.load(Ordering::Acquire), 2);
    let thr_clone = thr.clone();
    thr.call(DropPayload::with_hook(&drops, move || {
      thr_clone.cancel();
    }));
    assert_eq!(drops.load(Ordering::Acquire), 3);
  }

  #[tokio::test(start_paused = true)]
  async fn scheduled_handle_drops_buffered_and_incoming_args_during_drain() {
    let (root, timer) = (Context::new(), TimerService);
    let drops = Arc::new(AtomicUsize::new(0));

    // Keep an in-flight oneshot alive so drain() stays in draining state.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let _blocker = timer.after_in(&root, Duration::from_millis(1), async move {
      let _ = release_rx.await;
    });

    // Buffer an argument in debounce_in and trailing throttle_in before drain begins.
    let deb = timer.debounce_in(&root, Duration::from_secs(10), |_p: DropPayload| {});
    deb.call(DropPayload::new(&drops));

    let led = Arc::new(AtomicUsize::new(0));
    let led_c = Arc::clone(&led);
    let thr = timer.throttle_in(&root, Duration::from_secs(10), true, move |_p: DropPayload| {
      led_c.fetch_add(1, Ordering::AcqRel);
    });
    thr.call(DropPayload::new(&drops)); // leading edge runs & drops payload #2
    assert_eq!(led.load(Ordering::Acquire), 1);
    assert_eq!(drops.load(Ordering::Acquire), 1);
    thr.call(DropPayload::new(&drops)); // trailing payload #3 buffered
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // Let blocker start running.
    tokio::time::advance(Duration::from_millis(2)).await;
    tokio::task::yield_now().await;

    // Begin drain with short timeout so scheduler stays in draining mode while blocker is in-flight.
    let drain_fut = timer.drain(Some(Duration::from_millis(5)));
    tokio::pin!(drain_fut);
    tokio::time::advance(Duration::from_millis(5)).await;
    let outcome = drain_fut.await;
    assert!(!outcome.is_idle());

    // Calling debounce_in during drain must drop both previously buffered arg and new arg immediately.
    let deb_c = deb.clone();
    deb.call(DropPayload::with_hook(&drops, move || {
      assert!(!deb_c.is_disposed());
    }));
    assert_eq!(drops.load(Ordering::Acquire), 3);

    // Calling trailing throttle_in during drain must drop both previously buffered arg and new arg immediately.
    let thr_c = thr.clone();
    thr.call(DropPayload::with_hook(&drops, move || {
      assert!(!thr_c.is_disposed());
    }));
    assert_eq!(drops.load(Ordering::Acquire), 5);

    let _ = release_tx.send(());
    tokio::task::yield_now().await;
    deb.dispose();
    thr.dispose();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_draining_max_runs_rejects_mutations_and_evicts_without_backoff_resurrection() {
    let (root, timer) = (Context::new(), TimerService);
    let runs = Arc::new(AtomicUsize::new(0));
    let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
    let rr = Arc::clone(&removed_reason);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-max-runs") {
        *rr.lock().unwrap() = Some(ev.reason);
      }
      Ok(())
    });

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let runs_c = Arc::clone(&runs);
    let backoff = FailurePolicy::Backoff { initial_delay: Duration::from_millis(10), max_delay: Duration::from_millis(10), multiplier: 1 };
    let h = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(50)),
        JobOptions::new().with_name("co-max-runs").with_overlap(OverlapPolicy::CancelOther).with_max_runs(1).with_failure_policy(backoff),
        move || {
          runs_c.fetch_add(1, Ordering::AcqRel);
          let rx = rx_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("boom")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs.load(Ordering::Acquire), 1);

    // Draining after hitting max_runs: pause, reschedule, and trigger must all be rejected.
    assert!(!h.pause());
    assert_eq!(h.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h.trigger());

    let _ = tx.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs.load(Ordering::Acquire), 1);
    assert!(!h.is_active());
    assert!(!timer.has_job("co-max-runs"));
    assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::MaxRuns));

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_draining_end_at_and_reschedule_rejects_mutations_and_no_backoff_resurrection() {
    let (root, timer) = (Context::new(), TimerService);
    let backoff = FailurePolicy::Backoff { initial_delay: Duration::from_millis(10), max_delay: Duration::from_millis(10), multiplier: 1 };

    let probe = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms = probe.next_run().unwrap() - 1_000;
    probe.cancel();

    // Case 1: replan_repeat_slot leaves CancelOther unscheduled past end_at_ms -> mark_stopped_if_unscheduled sets FLAG_STOPPED.
    let runs_a = Arc::new(AtomicUsize::new(0));
    let removed_a = Arc::new(AtomicBool::new(false));
    let ra = Arc::clone(&removed_a);
    let _sub_a = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-end-at") {
        ra.store(true, Ordering::Release);
      }
      Ok(())
    });
    let (tx_a, rx_a) = tokio::sync::oneshot::channel::<()>();
    let rx_a_slot = Arc::new(Mutex::new(Some(rx_a)));
    let runs_ac = Arc::clone(&runs_a);
    let h_a = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(100)),
        JobOptions::new().with_name("co-end-at").with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(now_ms + 150).with_failure_policy(backoff),
        move || {
          runs_ac.fetch_add(1, Ordering::AcqRel);
          let rx = rx_a_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("fail")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs_a.load(Ordering::Acquire), 1);

    // Still before end_at_ms (+150ms), but next periodic run (+200ms) is past end_at_ms -> draining.
    assert!(!h_a.pause());
    assert_eq!(h_a.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h_a.trigger());

    // In-flight run fails before end_at_ms; FailurePolicy::Backoff must NOT resurrect the stopped job.
    let _ = tx_a.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(40)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs_a.load(Ordering::Acquire), 1);
    assert!(!h_a.is_active());
    assert!(!timer.has_job("co-end-at"));
    assert!(removed_a.load(Ordering::Acquire));

    // Case 2: active CancelOther rescheduled past end_at_ms while running -> schedule_repeat_or_evict sets FLAG_STOPPED.
    let probe2 = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms2 = probe2.next_run().unwrap() - 1_000;
    probe2.cancel();

    let runs_b = Arc::new(AtomicUsize::new(0));
    let removed_b = Arc::new(AtomicBool::new(false));
    let rb = Arc::clone(&removed_b);
    let _sub_b = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-resched-end") {
        rb.store(true, Ordering::Release);
      }
      Ok(())
    });
    let (tx_b, rx_b) = tokio::sync::oneshot::channel::<()>();
    let rx_b_slot = Arc::new(Mutex::new(Some(rx_b)));
    let runs_bc = Arc::clone(&runs_b);
    let h_b = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(50)),
        JobOptions::new().with_name("co-resched-end").with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(now_ms2 + 120).with_failure_policy(backoff),
        move || {
          runs_bc.fetch_add(1, Ordering::AcqRel);
          let rx = rx_b_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("fail")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs_b.load(Ordering::Acquire), 1);

    // Reschedule past end_at_ms while run 1 is in-flight -> deferred eviction sets FLAG_STOPPED.
    assert_eq!(h_b.reschedule(TimerSchedule::Every(Duration::from_millis(200))), Ok(()));
    assert!(!h_b.pause());
    assert_eq!(h_b.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h_b.trigger());

    let _ = tx_b.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs_b.load(Ordering::Acquire), 1);
    assert!(!h_b.is_active());
    assert!(!timer.has_job("co-resched-end"));
    assert!(removed_b.load(Ordering::Acquire));

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn virtual_clock_does_not_rebase_every_second_after_initial_skew() {
    let root = Context::new();
    let timer = TimerService;

    // Initialize the scheduler's VirtualClock, then trigger an initial 6.1s skew rebase.
    let init = timer.after_in(&root, Duration::from_secs(60), async {});
    init.cancel();
    tokio::time::advance(Duration::from_millis(6_100)).await;

    let probe1 = timer.after_in(&root, Duration::from_secs(10), async {});
    let t1 = probe1.next_run().unwrap() - 10_000;
    probe1.cancel();

    // Advance 1,000ms across an integer-second boundary (6.1s -> 7.1s, delta skew = 1s < 5s threshold).
    // VirtualClock must NOT spuriously rebase back to SystemTime::now().
    tokio::time::advance(Duration::from_millis(1_000)).await;

    let probe2 = timer.after_in(&root, Duration::from_secs(10), async {});
    let t2 = probe2.next_run().unwrap() - 10_000;
    probe2.cancel();

    let delta = t2 - t1;
    assert!((950..=1_050).contains(&delta), "expected ~1000ms advance without spurious 1s rebase, got {delta}ms");

    root.fiber().dispose().await.unwrap();
  }
}
