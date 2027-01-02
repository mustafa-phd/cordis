use crate::common::{adv_ms, clock_now_ms, ms, spawn_child_ctx, yield_until};
use cordis_core::Context;
use cordis_timer::{JobOptions, OverlapPolicy, ScheduleError, TimerHandle, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
use std::sync::{
  Arc, Barrier, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[tokio::test(start_paused = true)]
async fn default_duplicate_name_rejected_and_preserves_existing_job() {
  assert!(!JobOptions::default().replace_existing);
  assert!(JobOptions::new().with_replace_existing(true).replace_existing);

  let (root, timer) = (Context::new(), TimerService);
  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let rem_c = Arc::clone(&removed);
  let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
    if ev.name.as_deref() == Some("dup-default") {
      rem_c.lock().unwrap().push((ev.job_id, ev.reason));
    }
    Ok(())
  });

  let (tx, mut rx) = mpsc::unbounded_channel::<&'static str>();
  let tx1 = tx.clone();
  let h1 = timer
    .schedule_in(&root, TimerSchedule::After(ms(500)), JobOptions::new().with_name("dup-default"), move || {
      let tx = tx1.clone();
      async move {
        let _ = tx.send("first");
      }
    })
    .unwrap();

  let err = timer
    .schedule_in(&root, TimerSchedule::After(ms(100)), JobOptions::new().with_name("dup-default"), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send("second");
      }
    })
    .unwrap_err();
  assert_eq!(err, ScheduleError::DuplicateName);
  assert!(h1.is_active());
  assert_eq!(timer.job_by_name("dup-default").map(|h| h.id()), Some(h1.id()));
  assert!(removed.lock().unwrap().is_empty());

  adv_ms(500).await;
  assert_eq!(rx.try_recv(), Ok("first"));
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  yield_until(|| !h1.is_active(), "first job completed").await;
  assert_eq!(*removed.lock().unwrap(), vec![(h1.id(), TimerRemovalReason::Completed)]);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn replace_existing_same_shard_oneshot_and_repeating_emits_cancelled() {
  let (root, timer) = (Context::new(), TimerService);
  let removed = Arc::new(Mutex::new(Vec::<(u64, Option<Arc<str>>, TimerRemovalReason)>::new()));
  let rem_c = Arc::clone(&removed);
  let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
    rem_c.lock().unwrap().push((ev.job_id, ev.name.clone(), ev.reason));
    Ok(())
  });

  // 1. One-shot replacement on the same shard.
  let (tx, mut rx) = mpsc::unbounded_channel::<&'static str>();
  let tx1 = tx.clone();
  let h1 = timer
    .schedule_in(&root, TimerSchedule::After(ms(500)), JobOptions::new().with_name("upsert-one"), move || {
      let tx = tx1.clone();
      async move {
        let _ = tx.send("old-oneshot");
      }
    })
    .unwrap();

  let tx2 = tx.clone();
  let h2 = timer
    .schedule_in(&root, TimerSchedule::After(ms(200)), JobOptions::new().with_name("upsert-one").with_replace_existing(true), move || {
      let tx = tx2.clone();
      async move {
        let _ = tx.send("new-oneshot");
      }
    })
    .unwrap();

  assert_ne!(h1.id(), h2.id());
  assert!(!h1.is_active());
  assert!(h2.is_active());
  assert_eq!(timer.job_by_name("upsert-one").map(|h| h.id()), Some(h2.id()));
  assert_eq!(timer.active_count(), 1);
  assert_eq!(*removed.lock().unwrap(), vec![(h1.id(), Some(Arc::<str>::from("upsert-one")), TimerRemovalReason::Cancelled)]);

  adv_ms(200).await;
  assert_eq!(rx.try_recv(), Ok("new-oneshot"));
  yield_until(|| !h2.is_active(), "new oneshot completed").await;
  adv_ms(1_000).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(timer.active_count(), 0);

  // 2. Repeating replacement on the same shard (Every -> Every, then Every -> After).
  let old_ticks = Arc::new(AtomicUsize::new(0));
  let new_ticks = Arc::new(AtomicUsize::new(0));
  let ot = Arc::clone(&old_ticks);
  let r1 = timer
    .schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("upsert-rep"), move || {
      let ot = Arc::clone(&ot);
      async move {
        ot.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  adv_ms(100).await;
  yield_until(|| old_ticks.load(Ordering::Acquire) == 1, "r1 first tick").await;

  let nt = Arc::clone(&new_ticks);
  let r2 = timer
    .schedule_in(&root, TimerSchedule::Every(ms(150)), JobOptions::new().with_name("upsert-rep").with_replace_existing(true), move || {
      let nt = Arc::clone(&nt);
      async move {
        nt.fetch_add(1, Ordering::AcqRel);
      }
    })
    .unwrap();

  assert!(!r1.is_active());
  assert!(r2.is_active());
  assert_eq!(timer.job_by_name("upsert-rep").map(|h| h.id()), Some(r2.id()));
  assert!(removed.lock().unwrap().iter().any(|&(id, ref n, reason)| id == r1.id() && n.as_deref() == Some("upsert-rep") && reason == TimerRemovalReason::Cancelled));

  adv_ms(150).await;
  adv_ms(150).await;
  yield_until(|| new_ticks.load(Ordering::Acquire) == 2, "r2 two ticks").await;
  assert_eq!(old_ticks.load(Ordering::Acquire), 1, "replaced repeating job must never fire again");

  // Replace repeating job with a one-shot job.
  let tx3 = tx.clone();
  let r3 = timer
    .schedule_in(&root, TimerSchedule::After(ms(50)), JobOptions::new().with_name("upsert-rep").with_replace_existing(true), move || {
      let tx = tx3.clone();
      async move {
        let _ = tx.send("rep-to-oneshot");
      }
    })
    .unwrap();
  assert!(!r2.is_active());
  assert!(r3.is_active());
  adv_ms(50).await;
  assert_eq!(rx.try_recv(), Ok("rep-to-oneshot"));
  yield_until(|| !r3.is_active(), "r3 completed").await;
  assert_eq!(new_ticks.load(Ordering::Acquire), 2);
  assert_eq!(timer.active_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_existing_cross_shard_evicts_and_wakes_existing_shard() {
  let (root, timer) = (Context::new(), TimerService);
  let rt_handle = tokio::runtime::Handle::current();

  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let rem_c = Arc::clone(&removed);
  let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
    if ev.name.as_deref() == Some("cross-shard-job") {
      rem_c.lock().unwrap().push((ev.job_id, ev.reason));
    }
    Ok(())
  });

  let fired = Arc::new(Mutex::new(Vec::<usize>::new()));
  let mut handles: Vec<TimerHandle> = Vec::new();

  // Spawn 16 distinct OS threads sequentially so successive upserts hit different shards
  // (guaranteed cross-shard evictions and heap-top changes on existing shards).
  const STEPS: usize = 16;
  for step in 0..STEPS {
    let root_c = root.clone();
    let rt_c = rt_handle.clone();
    let fired_c = Arc::clone(&fired);
    let delay = if step + 1 == STEPS { ms(20) } else { Duration::from_secs(60) };
    let h = std::thread::spawn(move || {
      let _guard = rt_c.enter();
      timer
        .schedule_in(&root_c, TimerSchedule::After(delay), JobOptions::new().with_name("cross-shard-job").with_replace_existing(true), move || {
          let fired_c = Arc::clone(&fired_c);
          async move {
            fired_c.lock().unwrap().push(step);
          }
        })
        .unwrap()
    })
    .join()
    .unwrap();
    if let Some(prev) = handles.last() {
      assert!(!prev.is_active(), "previous cross-shard job must be cancelled immediately");
    }
    assert!(h.is_active());
    assert_eq!(timer.job_by_name("cross-shard-job").map(|x| x.id()), Some(h.id()));
    assert_eq!(timer.active_count(), 1);
    handles.push(h);
  }

  // Wait for the final winner to fire and emit its removal event.
  let winner = handles.last().unwrap().clone();
  yield_until(|| !winner.is_active() && removed.lock().unwrap().len() == STEPS, "final cross-shard winner completed").await;
  assert_eq!(*fired.lock().unwrap(), vec![STEPS - 1]);
  assert_eq!(timer.active_count(), 0);

  {
    let evs = removed.lock().unwrap();
    assert_eq!(evs.len(), STEPS);
    for (idx, h) in handles.iter().enumerate() {
      let expected = if idx + 1 == STEPS { TimerRemovalReason::Completed } else { TimerRemovalReason::Cancelled };
      assert!(evs.contains(&(h.id(), expected)), "missing removal event ({}, {expected:?}) in {evs:?}", h.id());
    }
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn replace_existing_preserves_live_job_on_invalid_options_inactive_context_and_draining() {
  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);

  let removed = Arc::new(Mutex::new(Vec::<(u64, TimerRemovalReason)>::new()));
  let rem_c = Arc::clone(&removed);
  let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
    if ev.name.as_deref() == Some("protected-job") {
      rem_c.lock().unwrap().push((ev.job_id, ev.reason));
    }
    Ok(())
  });

  let (tx, mut rx) = mpsc::unbounded_channel::<&'static str>();
  let tx1 = tx.clone();
  let live = timer
    .schedule_in(&root, TimerSchedule::After(ms(500)), JobOptions::new().with_name("protected-job"), move || {
      let tx = tx1.clone();
      async move {
        let _ = tx.send("live-survived");
      }
    })
    .unwrap();

  // 1. Invalid options: InvalidWindow (start_at_ms > end_at_ms), InvalidTimeout (Duration::ZERO), InvalidConcurrencyLimit (0).
  let bad_window = timer.schedule_in(
    &root,
    TimerSchedule::After(ms(100)),
    JobOptions::new().with_name("protected-job").with_replace_existing(true).with_start_at_ms(now_ms + 5_000).with_end_at_ms(now_ms + 1_000),
    || async {},
  );
  assert_eq!(bad_window.unwrap_err(), ScheduleError::InvalidWindow);

  let bad_timeout = timer.schedule_in(&root, TimerSchedule::After(ms(100)), JobOptions::new().with_name("protected-job").with_replace_existing(true).with_run_timeout(Duration::ZERO), || async {});
  assert_eq!(bad_timeout.unwrap_err(), ScheduleError::InvalidTimeout);

  let bad_overlap =
    timer.schedule_in(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_name("protected-job").with_replace_existing(true).with_overlap(OverlapPolicy::AllowAll), || async {});
  assert_eq!(bad_overlap.unwrap_err(), ScheduleError::InvalidOverlapPolicy);

  // 2. InactiveContext: disposed child fiber must fail BEFORE evicting the live job on root.
  let (child_fiber, child_ctx) = spawn_child_ctx(&root).await;
  child_fiber.dispose().await.unwrap();
  let inactive_err = timer.schedule_in(&child_ctx, TimerSchedule::After(ms(100)), JobOptions::new().with_name("protected-job").with_replace_existing(true), || async {});
  assert_eq!(inactive_err.unwrap_err(), ScheduleError::InactiveContext);

  // Original live job must still be active, un-evicted, and fire normally.
  assert!(live.is_active());
  assert_eq!(timer.job_by_name("protected-job").map(|h| h.id()), Some(live.id()));
  assert!(removed.lock().unwrap().is_empty());

  adv_ms(500).await;
  assert_eq!(rx.try_recv(), Ok("live-survived"));
  yield_until(|| !live.is_active(), "protected job completed").await;
  assert_eq!(*removed.lock().unwrap(), vec![(live.id(), TimerRemovalReason::Completed)]);

  // 3. Draining: schedule_in with replace_existing(true) during drain returns ScheduleError::Draining
  // without removing or replacing the in-flight job.
  let (started_tx, started_rx) = oneshot::channel::<()>();
  let (release_tx, release_rx) = oneshot::channel::<()>();
  let started_slot = Arc::new(Mutex::new(Some(started_tx)));
  let release_slot = Arc::new(Mutex::new(Some(release_rx)));
  let in_flight = timer
    .schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name("drain-job"), move || {
      let s_tx = started_slot.lock().unwrap().take();
      let r_rx = release_slot.lock().unwrap().take();
      async move {
        if let Some(tx) = s_tx {
          let _ = tx.send(());
        }
        if let Some(rx) = r_rx {
          let _ = rx.await;
        }
      }
    })
    .unwrap();

  adv_ms(10).await;
  started_rx.await.unwrap();

  let drain_fut = timer.drain(Some(ms(5)));
  tokio::pin!(drain_fut);
  tokio::time::advance(ms(5)).await;
  let outcome = drain_fut.await;
  assert!(!outcome.is_idle());

  let drain_err = timer.schedule_in(&root, TimerSchedule::After(ms(100)), JobOptions::new().with_name("drain-job").with_replace_existing(true), || async {});
  assert_eq!(drain_err.unwrap_err(), ScheduleError::Draining);
  assert!(in_flight.is_running());

  let _ = release_tx.send(());
  yield_until(|| !in_flight.is_running(), "in-flight drain job finished").await;

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_existing_concurrent_races_leave_single_winner_and_cancel_losers() {
  let (root, timer) = (Context::new(), TimerService);
  let rt_handle = tokio::runtime::Handle::current();

  let cancelled_ids = Arc::new(Mutex::new(Vec::<u64>::new()));
  let cids = Arc::clone(&cancelled_ids);
  let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
    if ev.name.as_deref() == Some("race-upsert") && ev.reason == TimerRemovalReason::Cancelled {
      cids.lock().unwrap().push(ev.job_id);
    }
    Ok(())
  });

  const THREADS: usize = 8;
  const ROUNDS: usize = 10;

  let mut prev_winner: Option<TimerHandle> = None;
  let mut expected_cancelled = 0usize;

  for _round in 0..ROUNDS {
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut join_handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
      let b = Arc::clone(&barrier);
      let root_c = root.clone();
      let rt_c = rt_handle.clone();
      join_handles.push(std::thread::spawn(move || {
        let _guard = rt_c.enter();
        b.wait();
        timer.schedule_in(&root_c, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("race-upsert").with_replace_existing(true), || async {}).unwrap()
      }));
    }

    let round_handles: Vec<TimerHandle> = join_handles.into_iter().map(|jh| jh.join().unwrap()).collect();
    let active: Vec<&TimerHandle> = round_handles.iter().filter(|h| h.is_active()).collect();
    assert_eq!(active.len(), 1, "exactly one concurrent upsert must win");
    let winner = active[0].clone();
    assert_eq!(timer.job_by_name("race-upsert").map(|h| h.id()), Some(winner.id()));
    assert_eq!(timer.active_count(), 1);

    if prev_winner.is_some() {
      expected_cancelled += THREADS;
    } else {
      expected_cancelled += THREADS - 1;
    }
    prev_winner = Some(winner);
  }

  if let Some(w) = prev_winner {
    w.cancel();
    expected_cancelled += 1;
  }

  assert_eq!(timer.active_count(), 0);
  assert_eq!(cancelled_ids.lock().unwrap().len(), expected_cancelled);

  root.fiber().dispose().await.unwrap();
}
