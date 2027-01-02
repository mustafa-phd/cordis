use crate::common::{adv_ms, clock_now_ms, spawn_child_ctx, yield_until};
use cordis_core::{Context, EventOptions};
use cordis_timer::{
  CronSchedule, JobOptions, JobOptionsUpdate, MisfirePolicy, OverlapPolicy, TimerKind, TimerMisfiredEvent, TimerMisfiredPayload, TimerSchedule, TimerService, TimerStartedEvent, TimerVetoEvent,
  TimerVetoPayload,
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::oneshot;

#[tokio::test(start_paused = true)]
async fn misfired_event_at_skip_fire_once_now_and_threshold() {
  let (root, timer) = (Context::new(), TimerService);
  let events = Arc::new(Mutex::new(Vec::<TimerMisfiredPayload>::new()));
  let ev_c = Arc::clone(&events);
  let _sub = root.on_default::<TimerMisfiredEvent, _>(move |ev| {
    ev_c.lock().unwrap().push(ev.clone());
    Ok(())
  });

  let now_ms = clock_now_ms(&root, &timer);

  // 1. At overdue within misfire_threshold -> no TimerMisfiredEvent, runs normally.
  let ran_within = Arc::new(AtomicUsize::new(0));
  let rw = Arc::clone(&ran_within);
  let h_within = timer
    .schedule_in(&root, TimerSchedule::At(now_ms - 100), JobOptions::new().with_name("at-within").with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(500)), move || {
      let c = Arc::clone(&rw);
      async move {
        c.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();
  adv_ms(1).await;
  yield_until(|| !h_within.is_active(), "at-within completed").await;
  assert_eq!(ran_within.load(Ordering::Acquire), 1);
  assert!(events.lock().unwrap().is_empty(), "within misfire_threshold must not emit TimerMisfiredEvent");

  // 2. At overdue past misfire_threshold with Skip -> emits TimerMisfiredEvent and skips callback.
  let now2_ms = clock_now_ms(&root, &timer);
  let target_skip = now2_ms - 600;
  let ran_skip = Arc::new(AtomicUsize::new(0));
  let rs = Arc::clone(&ran_skip);
  let h_skip = timer
    .schedule_in(
      &root,
      TimerSchedule::At(target_skip),
      JobOptions::new().with_name("at-skip").with_group("grp-a").with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(500)),
      move || {
        let c = Arc::clone(&rs);
        async move {
          c.fetch_add(1, Ordering::AcqRel);
        }
      },
    )
    .unwrap();
  assert!(!h_skip.is_active());
  assert_eq!(ran_skip.load(Ordering::Acquire), 0);
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].job_id, h_skip.id());
    assert_eq!(evs[0].name.as_deref(), Some("at-skip"));
    assert_eq!(evs[0].group.as_deref(), Some("grp-a"));
    assert_eq!(evs[0].kind, TimerKind::At);
    assert_eq!(evs[0].scheduled_fire_time_ms, target_skip);
    assert_eq!(evs[0].policy, MisfirePolicy::Skip);
    assert!(evs[0].overdue >= Duration::from_millis(600));
  }

  // 3. At overdue past misfire_threshold with FireOnceNow -> emits TimerMisfiredEvent AND executes once.
  let now3_ms = clock_now_ms(&root, &timer);
  let target_fire = now3_ms - 700;
  let ran_fire = Arc::new(AtomicUsize::new(0));
  let rf = Arc::clone(&ran_fire);
  let h_fire = timer
    .schedule_in(
      &root,
      TimerSchedule::At(target_fire),
      JobOptions::new().with_name("at-fire-once").with_misfire(MisfirePolicy::FireOnceNow).with_misfire_threshold(Duration::from_millis(500)),
      move || {
        let c = Arc::clone(&rf);
        async move {
          c.fetch_add(1, Ordering::AcqRel);
        }
      },
    )
    .unwrap();
  adv_ms(1).await;
  yield_until(|| !h_fire.is_active(), "at-fire-once completed").await;
  assert_eq!(ran_fire.load(Ordering::Acquire), 1);
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[1].job_id, h_fire.id());
    assert_eq!(evs[1].kind, TimerKind::At);
    assert_eq!(evs[1].scheduled_fire_time_ms, target_fire);
    assert_eq!(evs[1].policy, MisfirePolicy::FireOnceNow);
    assert!(evs[1].overdue >= Duration::from_millis(700));
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn misfired_event_every_policies_and_threshold() {
  for policy in [MisfirePolicy::Delay, MisfirePolicy::Skip, MisfirePolicy::Burst, MisfirePolicy::FireOnceNow] {
    let (root, timer) = (Context::new(), TimerService);
    let events = Arc::new(Mutex::new(Vec::<TimerMisfiredPayload>::new()));
    let ev_c = Arc::clone(&events);
    let _sub = root.on_default::<TimerMisfiredEvent, _>(move |ev| {
      ev_c.lock().unwrap().push(ev.clone());
      Ok(())
    });

    let (tx, rx) = oneshot::channel::<()>();
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let h = timer
      .schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(50)),
        JobOptions::new().with_name("every-misfire").with_overlap(OverlapPolicy::Skip).with_misfire(policy).with_misfire_threshold(Duration::from_millis(10)),
        move || {
          let rx = rx_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
          }
        },
      )
      .unwrap();

    // Start run 1 at t=50ms, then hold it for 220ms so elapsed % 50ms (20ms) exceeds the 10ms threshold.
    adv_ms(50).await;
    adv_ms(220).await;
    let _ = tx.send(());
    tokio::task::yield_now().await;
    adv_ms(1).await;

    {
      let evs = events.lock().unwrap();
      assert!(!evs.is_empty(), "policy {policy:?} must emit TimerMisfiredEvent when overdue past threshold");
      assert_eq!(evs[0].job_id, h.id());
      assert_eq!(evs[0].kind, TimerKind::Every);
      assert_eq!(evs[0].policy, policy);
      assert!(evs[0].overdue >= Duration::from_millis(100), "expected overdue >= 100ms, got {:?}", evs[0].overdue);
    }

    h.cancel();
    root.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn misfired_event_cron_trigger() {
  let (root, timer) = (Context::new(), TimerService);
  let events = Arc::new(Mutex::new(Vec::<TimerMisfiredPayload>::new()));
  let ev_c = Arc::clone(&events);
  let _sub = root.on_default::<TimerMisfiredEvent, _>(move |ev| {
    ev_c.lock().unwrap().push(ev.clone());
    Ok(())
  });

  // Cron: every minute (* * * * *), block first run for 3 minutes so next tick is overdue.
  let (tx_c, rx_c) = oneshot::channel::<()>();
  let rx_c_slot = Arc::new(Mutex::new(Some(rx_c)));
  let cron = CronSchedule::parse("* * * * *").unwrap();
  let h_cron = timer
    .schedule_in(&root, TimerSchedule::Cron(cron), JobOptions::new().with_name("cron-misfire").with_misfire(MisfirePolicy::Skip), move || {
      let rx = rx_c_slot.lock().unwrap().take();
      async move {
        if let Some(rx) = rx {
          let _ = rx.await;
        }
      }
    })
    .unwrap();

  // Advance to trigger first run, then advance 180s while blocked so subsequent ticks are missed.
  adv_ms(60_000).await;
  adv_ms(180_000).await;
  let _ = tx_c.send(());
  tokio::task::yield_now().await;
  adv_ms(1).await;

  {
    let evs = events.lock().unwrap();
    assert!(evs.iter().any(|e| e.job_id == h_cron.id() && e.kind == TimerKind::Cron && e.policy == MisfirePolicy::Skip), "expected Cron misfire event, got {evs:?}");
  }

  h_cron.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn misfired_event_reentrant_cancel_and_jobs_no_deadlock() {
  let (root, timer) = (Context::new(), TimerService);
  let handle_slot = Arc::new(Mutex::new(None::<cordis_timer::TimerHandle>));
  let observed_jobs = Arc::new(AtomicUsize::new(0));
  let hs = Arc::clone(&handle_slot);
  let oj = Arc::clone(&observed_jobs);

  let _sub = root.on_default::<TimerMisfiredEvent, _>(move |_ev| {
    let list = TimerService.jobs();
    oj.store(list.len(), Ordering::Release);
    if let Some(h) = hs.lock().unwrap().as_ref() {
      h.cancel();
    }
    Ok(())
  });

  let (tx, rx) = oneshot::channel::<()>();
  let rx_slot = Arc::new(Mutex::new(Some(rx)));
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("reentrant-misfire").with_misfire(MisfirePolicy::Skip), move || {
      let rx = rx_slot.lock().unwrap().take();
      async move {
        if let Some(rx) = rx {
          let _ = rx.await;
        }
      }
    })
    .unwrap();
  *handle_slot.lock().unwrap() = Some(h.clone());

  adv_ms(50).await;
  adv_ms(200).await;
  let _ = tx.send(());
  tokio::task::yield_now().await;
  adv_ms(1).await;

  assert!(observed_jobs.load(Ordering::Acquire) >= 1);
  assert!(!h.is_active(), "re-entrant cancel inside TimerMisfiredEvent must cancel the job without deadlocking");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn veto_event_skips_oneshot_after_and_at() {
  let (root, timer) = (Context::new(), TimerService);
  let started = Arc::new(AtomicUsize::new(0));
  let st_c = Arc::clone(&started);
  let _sub_started = root.on_default::<TimerStartedEvent, _>(move |_| {
    st_c.fetch_add(1, Ordering::AcqRel);
    Ok(())
  });

  let veto_seen = Arc::new(Mutex::new(Vec::<TimerVetoPayload>::new()));
  let vs = Arc::clone(&veto_seen);
  let _sub_veto = root.on_default::<TimerVetoEvent, _>(move |ev| {
    vs.lock().unwrap().push(ev.clone());
    Ok(Some("maintenance window".to_string()))
  });

  let ran = Arc::new(AtomicUsize::new(0));
  let r1 = Arc::clone(&ran);
  let h_after = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(50)), JobOptions::new().with_name("veto-after"), move || {
      let c = Arc::clone(&r1);
      async move {
        c.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  let now_ms = clock_now_ms(&root, &timer);
  let r2 = Arc::clone(&ran);
  let h_at = timer
    .schedule_in(&root, TimerSchedule::At(now_ms + 80), JobOptions::new().with_name("veto-at"), move || {
      let c = Arc::clone(&r2);
      async move {
        c.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  adv_ms(100).await;
  yield_until(|| !h_after.is_active() && !h_at.is_active(), "vetoed oneshots finished").await;

  assert_eq!(ran.load(Ordering::Acquire), 0);
  assert_eq!(started.load(Ordering::Acquire), 0, "vetoed runs must not emit TimerStartedEvent");
  assert_eq!(h_after.runs(), 0);
  assert_eq!(h_after.previous_run(), None);
  assert_eq!(h_at.runs(), 0);
  assert_eq!(h_at.previous_run(), None);

  {
    let seen = veto_seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].kind, TimerKind::After);
    assert_eq!(seen[0].runs, 0);
    assert!(!seen[0].is_manual_trigger);
    assert_eq!(seen[1].kind, TimerKind::At);
    assert_eq!(seen[1].runs, 0);
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn veto_event_skips_repeating_tick_and_advances_next_schedule() {
  for overlap in [OverlapPolicy::Skip, OverlapPolicy::AllowAll, OverlapPolicy::CancelOther] {
    let (root, timer) = (Context::new(), TimerService);
    let veto_enabled = Arc::new(AtomicBool::new(true));
    let started = Arc::new(AtomicUsize::new(0));
    let manual_seen = Arc::new(AtomicBool::new(false));

    let st_c = Arc::clone(&started);
    let _sub_started = root.on_default::<TimerStartedEvent, _>(move |_| {
      st_c.fetch_add(1, Ordering::AcqRel);
      Ok(())
    });

    let ve = Arc::clone(&veto_enabled);
    let ms = Arc::clone(&manual_seen);
    let _sub_veto = root.on_default::<TimerVetoEvent, _>(move |ev| {
      if ev.is_manual_trigger {
        ms.store(true, Ordering::Release);
      }
      if ve.load(Ordering::Acquire) { Ok(Some("skip this tick".to_string())) } else { Ok(None) }
    });

    let runs = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&runs);
    let h = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("veto-repeat").with_overlap(overlap), move || {
        let c = Arc::clone(&rc);
        async move {
          c.fetch_add(1, Ordering::AcqRel);
        }
      })
      .unwrap();

    // Tick 1 at t=50ms -> vetoed.
    adv_ms(50).await;
    assert_eq!(runs.load(Ordering::Acquire), 0);
    assert_eq!(started.load(Ordering::Acquire), 0);
    assert_eq!(h.runs(), 0);
    assert_eq!(h.previous_run(), None);
    assert!(h.is_active(), "vetoed repeating job ({overlap:?}) must stay active");

    // Manual trigger while veto is enabled -> also vetoed, is_manual_trigger == true.
    assert!(h.trigger());
    tokio::task::yield_now().await;
    adv_ms(1).await;
    assert!(manual_seen.load(Ordering::Acquire));
    assert_eq!(runs.load(Ordering::Acquire), 0);
    assert_eq!(h.runs(), 0);

    // Disable veto -> next scheduled tick runs normally.
    veto_enabled.store(false, Ordering::Release);
    adv_ms(50).await;
    assert_eq!(runs.load(Ordering::Acquire), 1, "subsequent unvetoed tick must run for {overlap:?}");
    assert_eq!(started.load(Ordering::Acquire), 1);
    assert_eq!(h.runs(), 1);
    assert!(h.previous_run().is_some());

    h.cancel();
    root.fiber().dispose().await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn veto_priority_short_circuit_cross_fiber_and_listener_disposal() {
  let (root, timer) = (Context::new(), TimerService);
  let (_lf, listener_fiber) = spawn_child_ctx(&root).await;
  let (_jf, job_fiber) = spawn_child_ctx(&root).await;

  let high_calls = Arc::new(AtomicUsize::new(0));
  let low_calls = Arc::new(AtomicUsize::new(0));

  let lc = Arc::clone(&low_calls);
  let _sub_low = listener_fiber.on_default::<TimerVetoEvent, _>(move |_ev| {
    lc.fetch_add(1, Ordering::AcqRel);
    Ok(Some("low-priority veto".to_string()))
  });
  let hc = Arc::clone(&high_calls);
  let _sub_high = listener_fiber.on::<TimerVetoEvent, _>(
    move |_ev| {
      hc.fetch_add(1, Ordering::AcqRel);
      Ok(Some("high-priority veto".to_string()))
    },
    EventOptions::prepend(),
  );

  let runs = Arc::new(AtomicUsize::new(0));
  let rc = Arc::clone(&runs);
  let h = timer
    .schedule_in(&job_fiber, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("cross-fiber-veto"), move || {
      let c = Arc::clone(&rc);
      async move {
        c.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  // Tick 1: cross-fiber veto fires; high-priority listener short-circuits low-priority listener.
  adv_ms(50).await;
  assert_eq!(runs.load(Ordering::Acquire), 0);
  assert_eq!(high_calls.load(Ordering::Acquire), 1);
  assert_eq!(low_calls.load(Ordering::Acquire), 0, "bail must short-circuit lower-priority veto listeners");

  // Dispose the listener fiber -> hooks automatically removed -> tick 2 executes normally.
  listener_fiber.fiber().dispose().await.unwrap();
  adv_ms(50).await;
  assert_eq!(runs.load(Ordering::Acquire), 1, "after listener fiber disposal, job must run unvetoed");
  assert_eq!(high_calls.load(Ordering::Acquire), 1);

  h.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn burst_overdue_cancel_other_defers_stacked_preemptions_and_resumes_catchup() {
  let (root, timer) = (Context::new(), TimerService);
  let misfired = Arc::new(AtomicUsize::new(0));
  let mf_c = Arc::clone(&misfired);
  let _sub_mf = root.on_default::<TimerMisfiredEvent, _>(move |_| {
    mf_c.fetch_add(1, Ordering::AcqRel);
    Ok(())
  });

  let veto_once = Arc::new(AtomicBool::new(false));
  let vo_c = Arc::clone(&veto_once);
  let _sub_veto = root.on_default::<TimerVetoEvent, _>(move |_| if vo_c.swap(false, Ordering::AcqRel) { Ok(Some("veto chained run".to_string())) } else { Ok(None) });

  let (gate_tx, gate_rx) = oneshot::channel::<()>();
  let gate_slot = Arc::new(Mutex::new(Some(gate_rx)));
  let started = Arc::new(AtomicUsize::new(0));
  let preempted = Arc::new(AtomicBool::new(false));

  let gs = Arc::clone(&gate_slot);
  let st = Arc::clone(&started);
  let pr = Arc::clone(&preempted);
  let h = timer
    .schedule_in_with_context(
      &root,
      TimerSchedule::Every(Duration::from_millis(10)),
      JobOptions::new().with_name("burst-cancel-other").with_overlap(OverlapPolicy::CancelOther).with_misfire(MisfirePolicy::Burst).with_cancel_grace_period(Duration::from_secs(60)),
      move |jctx| {
        let rx = gs.lock().unwrap().take();
        let st = Arc::clone(&st);
        let pr = Arc::clone(&pr);
        async move {
          st.fetch_add(1, Ordering::AcqRel);
          if let Some(rx) = rx {
            jctx.cancelled().await;
            pr.store(true, Ordering::Release);
            let _ = rx.await;
          }
        }
      },
    )
    .unwrap();

  // Start run 1 at t=10ms, then jump 5s ahead (500 missed burst ticks).
  adv_ms(10).await;
  yield_until(|| started.load(Ordering::Acquire) == 1, "run 1 started").await;
  adv_ms(5_000).await;
  yield_until(|| preempted.load(Ordering::Acquire), "run 1 preempted").await;

  // Stacked burst preemptions must be deferred (bounded misfires, no chained handle storm).
  assert_eq!(started.load(Ordering::Acquire), 1, "chained run must wait for run 1 without starting early");
  assert!(misfired.load(Ordering::Acquire) <= 2, "must not spin misfire events while CancelOther chain is pending, got {}", misfired.load(Ordering::Acquire));

  // Concurrent shard operations and companion timers must proceed without starvation.
  assert!(timer.jobs().iter().any(|j| j.id() == h.id()));
  let companion_ran = Arc::new(AtomicBool::new(false));
  let cr = Arc::clone(&companion_ran);
  let companion = timer.after_in(&root, Duration::ZERO, async move {
    cr.store(true, Ordering::Release);
  });
  yield_until(|| companion_ran.load(Ordering::Acquire), "companion timer ran during pending CancelOther chain").await;
  assert!(!companion.is_active());

  // Veto the chained replacement once to verify veto clears pending-chain deferral without leaking.
  veto_once.store(true, Ordering::Release);
  let _ = gate_tx.send(());
  yield_until(|| started.load(Ordering::Acquire) >= 20, "burst catch-up resumed after run 1 finished and chained veto cleared").await;

  h.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn burst_overdue_allow_all_defers_when_saturated_and_resumes_on_release() {
  let (root, timer) = (Context::new(), TimerService);
  let misfired = Arc::new(AtomicUsize::new(0));
  let mf_c = Arc::clone(&misfired);
  let _sub_mf = root.on_default::<TimerMisfiredEvent, _>(move |_| {
    mf_c.fetch_add(1, Ordering::AcqRel);
    Ok(())
  });

  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let (tx3, rx3) = oneshot::channel::<()>();
  let gates = Arc::new(Mutex::new(std::collections::VecDeque::from([rx1, rx2, rx3])));
  let started = Arc::new(AtomicUsize::new(0));

  let gs = Arc::clone(&gates);
  let st = Arc::clone(&started);
  let h = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(10)),
      JobOptions::new().with_name("burst-allow-all-saturated").with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(2).with_misfire(MisfirePolicy::Burst),
      move || {
        let rx = gs.lock().unwrap().pop_front();
        let st = Arc::clone(&st);
        async move {
          st.fetch_add(1, Ordering::AcqRel);
          if let Some(rx) = rx {
            let _ = rx.await;
          }
        }
      },
    )
    .unwrap();

  // Saturate max_concurrent_runs = 2, then jump 2s ahead (200 missed burst ticks).
  adv_ms(10).await;
  yield_until(|| started.load(Ordering::Acquire) == 1, "run 1 started").await;
  adv_ms(10).await;
  yield_until(|| started.load(Ordering::Acquire) == 2, "run 2 started").await;
  adv_ms(2_000).await;

  assert_eq!(started.load(Ordering::Acquire), 2, "must stay capped at max_concurrent_runs");
  assert!(misfired.load(Ordering::Acquire) <= 2, "must defer saturated AllowAll burst slot without spinning, got {}", misfired.load(Ordering::Acquire));

  // Concurrent shard operations must remain responsive while saturated.
  assert!(timer.jobs().iter().any(|j| j.id() == h.id()));
  let companion_ran = Arc::new(AtomicBool::new(false));
  let cr = Arc::clone(&companion_ran);
  let _companion = timer.after_in(&root, Duration::ZERO, async move {
    cr.store(true, Ordering::Release);
  });
  yield_until(|| companion_ran.load(Ordering::Acquire), "companion timer ran while AllowAll saturated").await;

  // Release only run 1 (active drops 2 -> 1, still non-zero): deferred slot must wake and start run 3.
  let _ = tx1.send(());
  yield_until(|| started.load(Ordering::Acquire) == 3, "run 3 started when active dropped below max_concurrent_runs").await;

  // Release remaining gates so burst catch-up completes.
  let _ = tx2.send(());
  let _ = tx3.send(());
  yield_until(|| started.load(Ordering::Acquire) >= 20, "burst catch-up resumed after saturation cleared").await;

  h.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn burst_overdue_allow_all_wakes_when_update_options_raises_max_concurrent_runs() {
  let (root, timer) = (Context::new(), TimerService);
  let misfired = Arc::new(AtomicUsize::new(0));
  let mf_c = Arc::clone(&misfired);
  let _sub_mf = root.on_default::<TimerMisfiredEvent, _>(move |_| {
    mf_c.fetch_add(1, Ordering::AcqRel);
    Ok(())
  });

  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let (tx3, rx3) = oneshot::channel::<()>();
  let gates = Arc::new(Mutex::new(std::collections::VecDeque::from([rx1, rx2, rx3])));
  let started = Arc::new(AtomicUsize::new(0));

  let gs = Arc::clone(&gates);
  let st = Arc::clone(&started);
  let h = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(10)),
      JobOptions::new().with_name("burst-allow-all-update-max").with_overlap(OverlapPolicy::AllowAll).with_max_concurrent_runs(1).with_misfire(MisfirePolicy::Burst),
      move || {
        let rx = gs.lock().unwrap().pop_front();
        let st = Arc::clone(&st);
        async move {
          st.fetch_add(1, Ordering::AcqRel);
          if let Some(rx) = rx {
            let _ = rx.await;
          }
        }
      },
    )
    .unwrap();

  // Saturate max_concurrent_runs = 1, then jump 1s ahead (100 missed burst ticks).
  adv_ms(10).await;
  yield_until(|| started.load(Ordering::Acquire) == 1, "run 1 started").await;
  adv_ms(1_000).await;

  assert_eq!(started.load(Ordering::Acquire), 1);
  assert!(misfired.load(Ordering::Acquire) <= 2, "must defer saturated AllowAll burst slot, got {}", misfired.load(Ordering::Acquire));

  // Unrelated live update must not wake or skip ticks while still saturated.
  h.update_options(JobOptionsUpdate::new().with_priority(Some(1))).unwrap();
  tokio::task::yield_now().await;
  assert_eq!(started.load(Ordering::Acquire), 1);
  assert!(misfired.load(Ordering::Acquire) <= 2);

  // Raising max_concurrent_runs live must wake the deferred slot and start runs 2 & 3 immediately.
  h.update_options(JobOptionsUpdate::new().with_max_concurrent_runs(Some(3))).unwrap();
  yield_until(|| started.load(Ordering::Acquire) == 3, "runs 2 and 3 started after raising max_concurrent_runs").await;

  let _ = tx1.send(());
  let _ = tx2.send(());
  let _ = tx3.send(());
  yield_until(|| started.load(Ordering::Acquire) >= 20, "burst catch-up resumed after gates released").await;

  h.cancel();
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn veto_bail_with_no_listener_and_dynamic_listener_lifecycle() {
  let (root, timer) = (Context::new(), TimerService);
  let ran = Arc::new(AtomicUsize::new(0));
  let ran_c = Arc::clone(&ran);
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("lazy-veto-job").with_group("lazy-veto-grp"), move || {
      let c = Arc::clone(&ran_c);
      async move {
        c.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  // 1. No TimerVetoEvent listener registered: lazy bail_with fast path allows execution.
  adv_ms(50).await;
  yield_until(|| ran.load(Ordering::Acquire) == 1, "first tick ran without veto listener").await;

  // 2. Attach a TimerVetoEvent listener: payload is constructed accurately and veto skips the run.
  let seen = Arc::new(Mutex::new(Vec::<TimerVetoPayload>::new()));
  let seen_c = Arc::clone(&seen);
  let sub = root.on_default::<TimerVetoEvent, _>(move |ev| {
    seen_c.lock().unwrap().push(ev.clone());
    Ok(Some("maintenance".to_owned()))
  });

  adv_ms(50).await;
  tokio::task::yield_now().await;
  assert_eq!(ran.load(Ordering::Acquire), 1, "vetoed tick must not execute callback");
  {
    let captured = seen.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].job_id, h.id());
    assert_eq!(captured[0].name.as_deref(), Some("lazy-veto-job"));
    assert_eq!(captured[0].group.as_deref(), Some("lazy-veto-grp"));
    assert_eq!(captured[0].kind, TimerKind::Every);
    assert!(!captured[0].is_manual_trigger);
    assert_eq!(captured[0].runs, 1);
  }

  // 3. Remove veto listener: returns to fast path and resumes firing.
  sub.unwrap().dispose().await.unwrap();
  adv_ms(50).await;
  yield_until(|| ran.load(Ordering::Acquire) == 2, "tick ran after removing veto listener").await;

  h.cancel();
  root.fiber().dispose().await.unwrap();
}
