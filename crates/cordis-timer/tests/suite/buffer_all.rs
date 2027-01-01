use crate::common::{adv_ms, clock_now_ms, ms, recv_msg, wait_notified, yield_until};
use cordis_core::{Context, CoreError};
use cordis_timer::{
  BackfillRequest, CronSchedule, CustomTrigger, DEFAULT_MAX_BUFFERED_RUNS, DrainOutcome, ExclusionCalendar, FailurePolicy, FnTrigger, JobContext, JobOptions, JobOptionsUpdate, OverlapPolicy,
  ScheduleError, TimerSchedule, TimerService, TriggerContext,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunEvent {
  run: u64,
  scheduled_ms: i64,
  fire_ms: i64,
  manual: bool,
  backfill: bool,
  next_ms: Option<i64>,
}

fn event_from(jctx: &JobContext) -> RunEvent {
  RunEvent {
    run: jctx.run_number(),
    scheduled_ms: jctx.scheduled_fire_time_ms(),
    fire_ms: jctx.fire_time_ms(),
    manual: jctx.is_manual_trigger(),
    backfill: jctx.is_backfill(),
    next_ms: jctx.next_fire_time_ms(),
  }
}

#[tokio::test(start_paused = true)]
async fn buffer_all_every_cron_custom_serial_fifo_and_live_next_run() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Slow Every(100ms) job overruns 3 intervals -> buffers all 3 and executes serially in FIFO order with exact scheduled_ms.
  {
    let gate = Arc::new(Notify::new());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u64>();
    let (g, act, max_act) = (Arc::clone(&gate), Arc::clone(&active), Arc::clone(&max_active));

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx: JobContext| {
        let (gate, act, max_act, tx, dtx) = (Arc::clone(&g), Arc::clone(&act), Arc::clone(&max_act), tx.clone(), done_tx.clone());
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_act.fetch_max(cur, Ordering::SeqCst);
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
          let _ = dtx.send(ev.run);
        }
      })
      .unwrap();

    let first_next = handle.next_run().expect("initial next_run must be set");
    adv_ms(100).await;
    let r1 = recv_msg(&mut rx, "Every BufferAll run 1").await;
    assert_eq!(r1.run, 1);
    assert!(!r1.manual && !r1.backfill);
    assert_eq!(r1.scheduled_ms, first_next);
    assert!(handle.is_running());

    let next_while_r1 = handle.next_run().expect("BufferAll next_run must stay populated while running");
    assert_eq!(next_while_r1, first_next + 100);
    assert_eq!(r1.next_ms, Some(next_while_r1));

    // Overrun 3 intervals while run 1 is blocked; verify next_run advances on each tick and zero overlap occurs.
    for step in 1..=3i64 {
      adv_ms(100).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "BufferAll must not overlap while running");
      assert_eq!(handle.next_run(), Some(first_next + (step + 1) * 100));
    }

    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "Every run 1 done").await, 1);

    // Buffered runs 2, 3, 4 drain immediately in FIFO order with exact nominal scheduled timestamps.
    for expected_run in 2..=4u64 {
      let ev = recv_msg(&mut rx, "Every buffered run").await;
      assert_eq!(ev.run, expected_run);
      assert!(!ev.manual && !ev.backfill);
      assert_eq!(ev.scheduled_ms, first_next + ((expected_run - 1) as i64) * 100);
      assert_eq!(recv_msg(&mut done_rx, "Every buffered run done").await, expected_run);
    }

    assert_eq!(max_active.load(Ordering::SeqCst), 1, "BufferAll must never run concurrently");
    yield_until(|| !handle.is_running(), "Every BufferAll idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    handle.cancel();
  }

  // 2. Slow Cron("* * * * * *") job overruns 3 seconds -> buffers all 3 nominal second boundaries in FIFO order.
  {
    let cron = CronSchedule::parse("* * * * * *").unwrap();
    let gate = Arc::new(Notify::new());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let (g, act, max_act) = (Arc::clone(&gate), Arc::clone(&active), Arc::clone(&max_active));

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Cron(cron), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx: JobContext| {
        let (gate, act, max_act, tx) = (Arc::clone(&g), Arc::clone(&act), Arc::clone(&max_act), tx.clone());
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_act.fetch_max(cur, Ordering::SeqCst);
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    let now0 = clock_now_ms(&root, &timer);
    let t1 = handle.next_run().expect("cron initial next_run");
    adv_ms(t1.saturating_sub(now0).max(1) as u64).await;
    let r1 = recv_msg(&mut rx, "Cron BufferAll run 1").await;
    assert_eq!(r1.scheduled_ms, t1);
    assert_eq!(handle.next_run(), Some(t1 + 1_000));

    for step in 1..=3i64 {
      adv_ms(1_000).await;
      assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
      assert_eq!(handle.next_run(), Some(t1 + (step + 1) * 1_000));
    }

    gate.notify_one();
    for expected in 2..=4u64 {
      let ev = recv_msg(&mut rx, "Cron buffered run").await;
      assert_eq!(ev.run, expected);
      assert!(!ev.manual && !ev.backfill);
      assert_eq!(ev.scheduled_ms, t1 + ((expected - 1) as i64) * 1_000);
    }
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    handle.cancel();
  }

  // 3. Slow Custom trigger (+500ms) overruns 2 ticks -> buffers both nominal timestamps in FIFO order.
  {
    let now0 = clock_now_ms(&root, &timer);
    let base = now0 + 500;
    let trigger = CustomTrigger::new(FnTrigger::new(move |tctx: &TriggerContext| Some(tctx.last_scheduled_ms.map_or(base, |last| last + 500))));
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Custom(trigger), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx: JobContext| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    assert_eq!(handle.next_run(), Some(base));
    adv_ms(500).await;
    let r1 = recv_msg(&mut rx, "Custom BufferAll run 1").await;
    assert_eq!(r1.scheduled_ms, base);
    assert_eq!(handle.next_run(), Some(base + 500));

    adv_ms(500).await;
    assert_eq!(handle.next_run(), Some(base + 1_000));
    adv_ms(500).await;
    assert_eq!(handle.next_run(), Some(base + 1_500));
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    gate.notify_one();
    let r2 = recv_msg(&mut rx, "Custom buffered run 2").await;
    let r3 = recv_msg(&mut rx, "Custom buffered run 3").await;
    assert_eq!(r2.scheduled_ms, base + 500);
    assert_eq!(r3.scheduled_ms, base + 1_000);
    assert!(!r2.manual && !r2.backfill && !r3.manual && !r3.backfill);
    handle.cancel();
  }

  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn buffer_all_validation_bounds_max_runs_calendar_and_end_at() {
  let root = Context::new();
  let timer = TimerService;

  const { assert!(DEFAULT_MAX_BUFFERED_RUNS > 0) };
  assert_eq!(
    timer.schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_buffered_runs(0), || async {}).unwrap_err(),
    ScheduleError::InvalidConcurrencyLimit
  );

  // 1. max_buffered_runs cap drops excess overlapping ticks; getter and live update work.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_buffered_runs(2), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    assert_eq!(handle.max_buffered_runs(), Some(2));
    assert_eq!(handle.update_options(JobOptionsUpdate::new().with_max_buffered_runs(Some(0))), Err(ScheduleError::InvalidConcurrencyLimit));
    assert_eq!(handle.max_buffered_runs(), Some(2));

    let t1 = handle.next_run().unwrap();
    adv_ms(100).await;
    let r1 = recv_msg(&mut rx, "cap run 1").await;
    assert_eq!(r1.scheduled_ms, t1);

    // Overrun 5 intervals -> only first 2 (t1+100, t1+200) buffered; t1+300..t1+500 dropped.
    for _ in 0..5 {
      adv_ms(100).await;
    }
    gate.notify_one();

    let r2 = recv_msg(&mut rx, "cap run 2").await;
    let r3 = recv_msg(&mut rx, "cap run 3").await;
    assert_eq!(r2.scheduled_ms, t1 + 100);
    assert_eq!(r3.scheduled_ms, t1 + 200);
    yield_until(|| !handle.is_running(), "cap idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    handle.cancel();
  }

  // 2. max_runs honored across buffered ticks; job terminates cleanly at exact limit.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_runs(3), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    assert_eq!(handle.max_buffered_runs(), None);
    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "max_runs run 1").await;
    for _ in 0..5 {
      adv_ms(100).await;
    }
    gate.notify_one();
    let r2 = recv_msg(&mut rx, "max_runs run 2").await;
    let r3 = recv_msg(&mut rx, "max_runs run 3").await;
    assert_eq!(r2.run, 2);
    assert_eq!(r3.run, 3);
    assert_eq!(r3.next_ms, None);
    yield_until(|| !handle.is_active(), "max_runs inactive").await;
    assert_eq!(handle.runs(), 3);
    assert_eq!(handle.next_run(), None);
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  }

  // 3. ExclusionCalendar skips excluded ticks while running under BufferAll.
  {
    let now0 = clock_now_ms(&root, &timer);
    // Exclude [now0 + 150, now0 + 350] so t2 (now0 + 200) and t3 (now0 + 300) are excluded; t4 (now0 + 400) is allowed.
    let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now0 + 150, now0 + 350).unwrap());
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_exclusion_calendar(cal), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    let r1 = recv_msg(&mut rx, "cal run 1").await;
    assert_eq!(r1.scheduled_ms, now0 + 100);
    let next_after_r1 = handle.next_run().expect("next_run must jump past excluded window");
    assert!(next_after_r1 > now0 + 350, "expected next_run past exclusion window, got {next_after_r1}");

    adv_ms(300).await; // now0 + 400
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    gate.notify_one();
    let r2 = recv_msg(&mut rx, "cal run 2").await;
    assert_eq!(r2.scheduled_ms, next_after_r1);
    yield_until(|| !handle.is_running(), "cal idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    handle.cancel();
  }

  // 4. end_at_ms: buffered ticks <= end_at_ms still drain after run 1 finishes past end_at_ms, then job completes cleanly.
  {
    let now0 = clock_now_ms(&root, &timer);
    let end_at = now0 + 350;
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_end_at_ms(end_at), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    let r1 = recv_msg(&mut rx, "end_at run 1").await;
    assert_eq!(r1.scheduled_ms, now0 + 100);
    adv_ms(100).await; // +200 buffered
    adv_ms(100).await; // +300 buffered; next (+400) > end_at -> next_run == None
    assert_eq!(handle.next_run(), None);
    adv_ms(200).await; // now0 + 500 > end_at

    gate.notify_one();
    let r2 = recv_msg(&mut rx, "end_at buffered run 2").await;
    let r3 = recv_msg(&mut rx, "end_at buffered run 3").await;
    assert_eq!(r2.scheduled_ms, now0 + 200);
    assert_eq!(r3.scheduled_ms, now0 + 300);
    yield_until(|| !handle.is_active(), "end_at inactive").await;
    assert!(!handle.is_running());
    assert_eq!(handle.runs(), 3);
  }

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn buffer_all_manual_triggers_and_backfill_serial_fifo() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Manual triggers queue up to max_pending_triggers and drain serially in FIFO order.
  {
    let gate = Arc::new(Notify::new());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let (g, act, max_act) = (Arc::clone(&gate), Arc::clone(&active), Arc::clone(&max_active));

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_pending_triggers(3), move |jctx| {
        let (gate, act, max_act, tx) = (Arc::clone(&g), Arc::clone(&act), Arc::clone(&max_act), tx.clone());
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_act.fetch_max(cur, Ordering::SeqCst);
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    assert!(handle.trigger());
    let r1 = recv_msg(&mut rx, "manual trigger run 1").await;
    assert!(r1.manual && !r1.backfill);
    assert!(handle.is_running());

    // Queue 3 pending manual triggers; 4th must be rejected.
    assert!(handle.trigger());
    assert!(handle.trigger());
    assert!(handle.trigger());
    assert!(!handle.trigger(), "4th pending trigger must be rejected at max_pending_triggers == 3");

    gate.notify_one();
    for expected in 2..=4u64 {
      let ev = recv_msg(&mut rx, "queued manual trigger").await;
      assert_eq!(ev.run, expected);
      assert!(ev.manual && !ev.backfill);
    }
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    yield_until(|| !handle.is_running(), "manual triggers idle").await;
    handle.cancel();
  }

  // 2. Backfill on BufferAll job while running enqueues all candidates without skipping and drains serially in FIFO order.
  {
    let gate = Arc::new(Notify::new());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let (g, act, max_act) = (Arc::clone(&gate), Arc::clone(&active), Arc::clone(&max_active));

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx| {
        let (gate, act, max_act, tx) = (Arc::clone(&g), Arc::clone(&act), Arc::clone(&max_act), tx.clone());
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_act.fetch_max(cur, Ordering::SeqCst);
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    assert!(handle.trigger());
    let _ = recv_msg(&mut rx, "backfill base run 1").await;

    let out = handle.backfill(BackfillRequest::new(10_000, 190_000)).unwrap();
    assert_eq!(out.scheduled_times_ms, vec![10_000, 70_000, 130_000, 190_000]);
    assert_eq!(out.skipped, 0);
    assert!(!out.truncated);

    gate.notify_one();
    let mut got = Vec::new();
    for _ in 0..4 {
      let ev = recv_msg(&mut rx, "backfill entry").await;
      assert!(ev.backfill && !ev.manual);
      got.push(ev.scheduled_ms);
    }
    assert_eq!(got, vec![10_000, 70_000, 130_000, 190_000]);
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    handle.cancel();
  }

  // 3. BackfillRequest::with_overlap(OverlapPolicy::BufferAll) override on a Skip job while running.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::Skip), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    assert!(handle.trigger());
    let _ = recv_msg(&mut rx, "skip job run 1").await;
    let out = handle.backfill(BackfillRequest::new(10_000, 130_000).with_overlap(OverlapPolicy::BufferAll)).unwrap();
    assert_eq!(out.scheduled_times_ms, vec![10_000, 70_000, 130_000]);
    assert_eq!(out.skipped, 0);

    gate.notify_one();
    for expected in [10_000, 70_000, 130_000] {
      let ev = recv_msg(&mut rx, "override backfill entry").await;
      assert!(ev.backfill && !ev.manual);
      assert_eq!(ev.scheduled_ms, expected);
    }
    yield_until(|| !handle.is_running(), "override backfill idle").await;
    assert!(handle.next_run().is_some(), "underlying Skip schedule must remain armed");
    handle.cancel();
  }

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn buffer_all_fixed_delay_serial_and_manual_triggers() {
  let root = Context::new();
  let timer = TimerService;

  let gate = Arc::new(Notify::new());
  let active = Arc::new(AtomicUsize::new(0));
  let max_active = Arc::new(AtomicUsize::new(0));
  let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
  let (g, act, max_act) = (Arc::clone(&gate), Arc::clone(&active), Arc::clone(&max_active));

  let handle = timer
    .schedule_in_with_context(&root, TimerSchedule::FixedDelay(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_pending_triggers(2), move |jctx| {
      let (gate, act, max_act, tx) = (Arc::clone(&g), Arc::clone(&act), Arc::clone(&max_act), tx.clone());
      async move {
        let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
        max_act.fetch_max(cur, Ordering::SeqCst);
        let ev = event_from(&jctx);
        let _ = tx.send(ev);
        if ev.run == 1 {
          gate.notified().await;
        }
        act.fetch_sub(1, Ordering::SeqCst);
      }
    })
    .unwrap();

  adv_ms(100).await;
  let r1 = recv_msg(&mut rx, "FixedDelay BufferAll run 1").await;
  assert_eq!(r1.run, 1);
  assert_eq!(handle.next_run(), None, "FixedDelay defers next_run while running");

  // Advancing 300ms while run 1 is in flight must NOT buffer scheduled ticks for FixedDelay.
  adv_ms(300).await;
  assert!(handle.trigger());
  assert!(handle.trigger());
  assert!(!handle.trigger(), "FixedDelay BufferAll honors max_pending_triggers");

  gate.notify_one();
  let r2 = recv_msg(&mut rx, "FixedDelay manual 1").await;
  let r3 = recv_msg(&mut rx, "FixedDelay manual 2").await;
  assert!(r2.manual && r3.manual);
  yield_until(|| !handle.is_running(), "FixedDelay idle after manuals").await;

  // Next scheduled FixedDelay fires 100ms after completion of r3.
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(100).await;
  let r4 = recv_msg(&mut rx, "FixedDelay scheduled after delay").await;
  assert!(!r4.manual && !r4.backfill);
  assert_eq!(max_active.load(Ordering::SeqCst), 1);

  // Reschedule Every -> FixedDelay under BufferAll is also allowed.
  handle.reschedule(TimerSchedule::Every(ms(50))).unwrap();
  handle.reschedule(TimerSchedule::FixedDelay(ms(50))).unwrap();
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferOne)).unwrap();
  handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();

  handle.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn buffer_all_lifecycle_controls_and_live_policy_switches() {
  let root = Context::new();
  let timer = TimerService;

  // 1. pause() clears buffered ticks; resume() does not replay them.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "pause run 1").await;
    adv_ms(100).await;
    adv_ms(100).await;
    assert!(handle.pause());
    gate.notify_one();
    yield_until(|| !handle.is_running(), "pause idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "pause must clear buffered ticks");
    assert!(handle.resume());
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    handle.cancel();
  }

  // 2. reschedule() clears buffered ticks.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "resched run 1").await;
    adv_ms(100).await;
    adv_ms(100).await;
    handle.reschedule(TimerSchedule::Every(Duration::from_secs(10))).unwrap();
    gate.notify_one();
    yield_until(|| !handle.is_running(), "resched idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "reschedule must clear buffered ticks");
    handle.cancel();
  }

  // 3. FailurePolicy::Backoff clears buffered ticks; FailurePolicy::StopOnError stops cleanly.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
    let g = Arc::clone(&gate);
    let handle = timer
      .try_schedule_in_with_context(
        &root,
        TimerSchedule::Every(ms(100)),
        JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_failure_policy(FailurePolicy::Backoff { initial_delay: ms(500), max_delay: ms(500), multiplier: 2 }),
        move |jctx| {
          let (gate, tx) = (Arc::clone(&g), tx.clone());
          async move {
            let _ = tx.send(jctx.run_number());
            if jctx.run_number() == 1 {
              gate.notified().await;
              return Err(CoreError::custom("boom"));
            }
            Ok(())
          }
        },
      )
      .unwrap();

    adv_ms(100).await;
    assert_eq!(recv_msg(&mut rx, "backoff run 1").await, 1);
    adv_ms(100).await;
    adv_ms(100).await;
    gate.notify_one();
    yield_until(|| !handle.is_running(), "backoff idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "backoff must clear buffered ticks");
    adv_ms(400).await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    adv_ms(100).await;
    assert_eq!(recv_msg(&mut rx, "backoff retry run 2").await, 2);
    handle.cancel();
  }
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
    let g = Arc::clone(&gate);
    let handle = timer
      .try_schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_failure_policy(FailurePolicy::StopOnError), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let _ = tx.send(jctx.run_number());
          gate.notified().await;
          Err::<(), CoreError>(CoreError::custom("stop"))
        }
      })
      .unwrap();

    adv_ms(100).await;
    assert_eq!(recv_msg(&mut rx, "stop_on_error run 1").await, 1);
    adv_ms(100).await;
    adv_ms(100).await;
    gate.notify_one();
    yield_until(|| !handle.is_active(), "stop_on_error inactive").await;
    assert_eq!(handle.runs(), 1);
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  }

  // 4b. Reducing max_buffered_runs live truncates excess buffered ticks in FIFO order.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_buffered_runs(5), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    let t1 = handle.next_run().unwrap();
    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "truncate run 1").await;
    for _ in 0..4 {
      adv_ms(100).await;
    }
    handle.update_options(JobOptionsUpdate::new().with_max_buffered_runs(Some(2))).unwrap();
    assert_eq!(handle.max_buffered_runs(), Some(2));
    gate.notify_one();
    let r2 = recv_msg(&mut rx, "truncate run 2").await;
    let r3 = recv_msg(&mut rx, "truncate run 3").await;
    assert_eq!(r2.scheduled_ms, t1 + 100);
    assert_eq!(r3.scheduled_ms, t1 + 200);
    yield_until(|| !handle.is_running(), "truncate idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    handle.cancel();
  }

  // 4c. Live switch CancelOther -> BufferAll while running buffers overlapping ticks and drains serially.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    let t1 = handle.next_run().unwrap();
    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "CancelOther run 1").await;
    handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();
    adv_ms(100).await; // t1+100 buffered
    adv_ms(100).await; // t1+200 buffered
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    gate.notify_one();
    let r2 = recv_msg(&mut rx, "post-CancelOther buffered run 2").await;
    let r3 = recv_msg(&mut rx, "post-CancelOther buffered run 3").await;
    assert_eq!(r2.scheduled_ms, t1 + 100);
    assert_eq!(r3.scheduled_ms, t1 + 200);
    assert!(!r2.manual && !r2.backfill && !r3.manual && !r3.backfill);
    handle.cancel();
  }

  // 4. Live policy switch: BufferAll -> Skip clears buffered ticks; AllowAll -> BufferAll drains buffered ticks via post_allow_all_release_locked.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "switch-out run 1").await;
    adv_ms(100).await;
    adv_ms(100).await;
    handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::Skip)).unwrap();
    gate.notify_one();
    yield_until(|| !handle.is_running(), "switch-out idle").await;
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "leaving BufferAll must clear buffered ticks");
    handle.cancel();
  }
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<RunEvent>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let ev = event_from(&jctx);
          let _ = tx.send(ev);
          if ev.run <= 2 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    let t1 = handle.next_run().unwrap();
    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "AllowAll run 1").await;
    adv_ms(100).await;
    let _ = recv_msg(&mut rx, "AllowAll run 2").await;

    // Switch live from AllowAll -> BufferAll while 2 concurrent runs are in flight.
    handle.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::BufferAll)).unwrap();
    adv_ms(100).await; // t1+200 buffered
    adv_ms(100).await; // t1+300 buffered
    assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    // Release both AllowAll runs -> buffered ticks drain serially in FIFO order.
    gate.notify_waiters();
    let r3 = recv_msg(&mut rx, "post-AllowAll buffered run 3").await;
    let r4 = recv_msg(&mut rx, "post-AllowAll buffered run 4").await;
    assert_eq!(r3.scheduled_ms, t1 + 200);
    assert_eq!(r4.scheduled_ms, t1 + 300);
    assert!(!r3.manual && !r3.backfill && !r4.manual && !r4.backfill);
    handle.cancel();
  }

  // 5. TimerService::drain() during backlog clears buffered ticks and waits for in-flight run to finish.
  {
    let gate = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
    let g = Arc::clone(&gate);
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll), move |jctx| {
        let (gate, tx) = (Arc::clone(&g), tx.clone());
        async move {
          let _ = tx.send(jctx.run_number());
          if jctx.run_number() == 1 {
            gate.notified().await;
          }
        }
      })
      .unwrap();

    adv_ms(100).await;
    assert_eq!(recv_msg(&mut rx, "drain run 1").await, 1);
    adv_ms(100).await;
    adv_ms(100).await;

    let gate_rel = Arc::clone(&gate);
    let drain_fut = timer.drain(Some(Duration::from_secs(5)));
    let releaser = tokio::spawn(async move {
      tokio::task::yield_now().await;
      gate_rel.notify_one();
    });
    assert_eq!(drain_fut.await, DrainOutcome::Idle);
    releaser.await.unwrap();
    assert!(!handle.is_active());
    assert!(!handle.is_running());
    assert_eq!(handle.runs(), 1);
    assert_eq!(timer.active_count(), 0);
  }

  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buffer_all_multithreaded_stress_no_overlap_no_leaks() {
  for round in 0..16 {
    let root = Context::new();
    let timer = TimerService;
    let gate = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::<u64>::new()));

    let (g, st, act, max_act, seen_cl) = (Arc::clone(&gate), Arc::clone(&started), Arc::clone(&active), Arc::clone(&max_active), Arc::clone(&seen));
    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Every(ms(5)), JobOptions::new().with_overlap(OverlapPolicy::BufferAll).with_max_buffered_runs(8).with_max_pending_triggers(8), move |jctx| {
        let (gate, st, act, max_act, seen) = (Arc::clone(&g), Arc::clone(&st), Arc::clone(&act), Arc::clone(&max_act), Arc::clone(&seen_cl));
        async move {
          let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
          max_act.fetch_max(cur, Ordering::SeqCst);
          seen.lock().unwrap().push(jctx.run_number());
          if jctx.run_number() == 1 {
            st.notify_one();
            gate.notified().await;
          }
          act.fetch_sub(1, Ordering::SeqCst);
        }
      })
      .unwrap();

    assert!(handle.trigger(), "round {round}: initial trigger");
    wait_notified(&started, "stress run 1 start").await;

    let barrier = Arc::new(Barrier::new(5));
    let (b1, b2, b3, b4) = (Arc::clone(&barrier), Arc::clone(&barrier), Arc::clone(&barrier), Arc::clone(&barrier));
    let (h1, h2, h3, h4) = (handle.clone(), handle.clone(), handle.clone(), handle.clone());

    let t1 = std::thread::spawn(move || {
      b1.wait();
      for _ in 0..8 {
        let _ = h1.trigger();
      }
    });
    let t2 = std::thread::spawn(move || {
      b2.wait();
      let _ = h2.update_options(JobOptionsUpdate::new().with_max_buffered_runs(Some(4)));
      let _ = h2.pause();
      let _ = h2.resume();
    });
    let t3 = std::thread::spawn(move || {
      b3.wait();
      let _ = h3.reschedule(TimerSchedule::Every(ms(10)));
    });
    let t4 = std::thread::spawn(move || {
      b4.wait();
      if round % 2 == 0 {
        h4.cancel();
      } else {
        let _ = h4.update_options(JobOptionsUpdate::new().with_overlap(OverlapPolicy::Skip));
        h4.cancel();
      }
    });

    barrier.wait();
    gate.notify_one();

    t1.join().unwrap();
    t2.join().unwrap();
    t3.join().unwrap();
    t4.join().unwrap();

    assert!(timer.wait_idle(Some(Duration::from_secs(5))).await, "round {round}: wait_idle timed out");
    assert_eq!(max_active.load(Ordering::SeqCst), 1, "round {round}: BufferAll overlapped concurrently!");
    assert!(!handle.is_active());
    assert!(!handle.is_running());
    assert_eq!(handle.next_run(), None);
    assert_eq!(timer.active_count(), 0);
    root.fiber().dispose().await.unwrap();
  }
}
