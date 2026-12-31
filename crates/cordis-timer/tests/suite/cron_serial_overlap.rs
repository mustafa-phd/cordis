use crate::common::{adv_ms, clock_now_ms, recv_msg, wait_notified, yield_until};
use cordis_core::Context;
use cordis_timer::{CronSchedule, JobContext, JobOptions, OverlapPolicy, ScheduleError, TimerSchedule, TimerService};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FireRecord {
  run: u64,
  manual: bool,
  scheduled_ms: i64,
  fire_ms: i64,
  prev_ms: Option<i64>,
  next_ms: Option<i64>,
}

fn record_from(jctx: &JobContext) -> FireRecord {
  FireRecord {
    run: jctx.run_number(),
    manual: jctx.is_manual_trigger(),
    scheduled_ms: jctx.scheduled_fire_time_ms(),
    fire_ms: jctx.fire_time_ms(),
    prev_ms: jctx.previous_fire_time_ms(),
    next_ms: jctx.next_fire_time_ms(),
  }
}

#[tokio::test(start_paused = true)]
async fn cron_serial_skip_and_buffer_one_next_fire_time_and_overlap_boundaries() {
  let root = Context::new();
  let timer = TimerService;
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  let every_5s = CronSchedule::parse("*/5 * * * * *").unwrap();

  // 1. Cron + OverlapPolicy::Skip: manual trigger, overrun skipping, and max_runs final boundary.
  {
    let gate = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<FireRecord>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u64>();
    let gate_cb = Arc::clone(&gate);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Cron(every_sec.clone()), JobOptions::new().with_overlap(OverlapPolicy::Skip).with_max_runs(3), move |jctx: JobContext| {
        let gate = Arc::clone(&gate_cb);
        let stx = started_tx.clone();
        let dtx = done_tx.clone();
        async move {
          let rec = record_from(&jctx);
          let _ = stx.send(rec);
          if rec.run <= 2 {
            gate.notified().await;
          }
          let _ = dtx.send(rec.run);
        }
      })
      .unwrap();

    // Manual trigger before first scheduled boundary.
    assert!(handle.trigger(), "Skip idle manual trigger must succeed");
    let r1 = recv_msg(&mut started_rx, "Skip run 1 manual start").await;
    assert_eq!(r1.run, 1);
    assert!(r1.manual);
    assert_eq!(r1.prev_ms, None);
    assert_eq!(r1.next_ms, every_sec.next_utc_millis_after(r1.fire_ms), "manual trigger next_fire_time_ms must be next cron boundary");
    assert!(handle.is_running());
    assert_eq!(handle.next_run(), None, "serial Cron must defer next_run while running");
    assert!(!handle.trigger(), "Skip must reject manual trigger while running");

    // Overrun past a cron boundary while run 1 is still in flight, then release.
    adv_ms(1_500).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "Skip must not overlap while running");
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "Skip run 1 done").await, 1);
    yield_until(|| !handle.is_running(), "Skip run 1 idle").await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "Skip must not fire catch-up tick after overrun");

    let now_after_r1 = clock_now_ms(&root, &timer);
    let next_after_r1 = handle.next_run().expect("next_run restored after Skip run 1");
    assert_eq!(next_after_r1, every_sec.next_utc_millis_after(now_after_r1).unwrap());
    assert!(next_after_r1 > now_after_r1);

    // Scheduled run 2 overruns 1.5s across next boundary -> skips catch-up and schedules future boundary.
    adv_ms(next_after_r1.saturating_sub(now_after_r1).max(1) as u64).await;
    let r2 = recv_msg(&mut started_rx, "Skip run 2 scheduled start").await;
    assert_eq!(r2.run, 2);
    assert!(!r2.manual);
    assert_eq!(r2.prev_ms, Some(r1.fire_ms));
    assert_eq!(r2.next_ms, every_sec.next_utc_millis_after(r2.scheduled_ms.max(r2.fire_ms)));

    adv_ms(1_500).await;
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "Skip run 2 done").await, 2);
    yield_until(|| !handle.is_running(), "Skip run 2 idle").await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    let now_after_r2 = clock_now_ms(&root, &timer);
    let next_after_r2 = handle.next_run().expect("next_run restored after Skip run 2");
    assert_eq!(next_after_r2, every_sec.next_utc_millis_after(now_after_r2).unwrap());

    // Final run 3 hits max_runs -> next_fire_time_ms must be None and handle becomes inactive.
    adv_ms(next_after_r2.saturating_sub(now_after_r2).max(1) as u64).await;
    let r3 = recv_msg(&mut started_rx, "Skip run 3 final start").await;
    assert_eq!(r3.run, 3);
    assert_eq!(r3.prev_ms, Some(r2.fire_ms));
    assert_eq!(r3.next_ms, None, "final max_runs Cron fire must report next_fire_time_ms == None");
    assert_eq!(recv_msg(&mut done_rx, "Skip run 3 done").await, 3);
    yield_until(|| !handle.is_active(), "Skip job completed at max_runs").await;
    assert_eq!(handle.next_run(), None);
  }

  // 2. Cron + OverlapPolicy::BufferOne: buffered manual trigger coalescing and overrun single catch-up.
  {
    let gate = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<FireRecord>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u64>();
    let gate_cb = Arc::clone(&gate);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Cron(every_sec.clone()), JobOptions::new().with_overlap(OverlapPolicy::BufferOne), move |jctx: JobContext| {
        let gate = Arc::clone(&gate_cb);
        let stx = started_tx.clone();
        let dtx = done_tx.clone();
        async move {
          let rec = record_from(&jctx);
          let _ = stx.send(rec);
          if rec.run == 1 || rec.run == 3 {
            gate.notified().await;
          }
          let _ = dtx.send(rec.run);
        }
      })
      .unwrap();

    // Manual trigger while idle, then buffer one manual trigger while running; extra triggers coalesce.
    assert!(handle.trigger());
    let r1 = recv_msg(&mut started_rx, "BufferOne run 1 manual start").await;
    assert_eq!(r1.run, 1);
    assert!(r1.manual);
    assert_eq!(r1.next_ms, every_sec.next_utc_millis_after(r1.fire_ms));
    assert_eq!(handle.next_run(), None);
    assert!(handle.trigger(), "BufferOne must buffer one manual trigger while running");
    assert!(!handle.trigger(), "BufferOne must coalesce additional manual triggers while buffered");

    // Releasing run 1 immediately dispatches buffered run 2 without advancing time.
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "BufferOne run 1 done").await, 1);
    let r2 = recv_msg(&mut started_rx, "BufferOne run 2 buffered manual start").await;
    assert_eq!(r2.run, 2);
    assert!(r2.manual);
    assert_eq!(r2.prev_ms, Some(r1.fire_ms));
    assert_eq!(r2.next_ms, every_sec.next_utc_millis_after(r2.fire_ms));
    assert_eq!(recv_msg(&mut done_rx, "BufferOne run 2 done").await, 2);
    yield_until(|| !handle.is_running(), "BufferOne idle after run 2").await;

    let now_after_r2 = clock_now_ms(&root, &timer);
    let next_r3 = handle.next_run().expect("next_run restored after BufferOne run 2");
    assert_eq!(next_r3, every_sec.next_utc_millis_after(now_after_r2).unwrap());

    // Scheduled run 3 overruns 2.5s across two boundaries -> BufferOne fires exactly one catch-up run 4.
    adv_ms(next_r3.saturating_sub(now_after_r2).max(1) as u64).await;
    let r3 = recv_msg(&mut started_rx, "BufferOne run 3 scheduled start").await;
    assert_eq!(r3.run, 3);
    assert!(!r3.manual);
    assert_eq!(r3.next_ms, every_sec.next_utc_millis_after(r3.scheduled_ms.max(r3.fire_ms)));

    adv_ms(2_500).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "BufferOne run 3 done").await, 3);

    let r4 = recv_msg(&mut started_rx, "BufferOne run 4 catch-up start").await;
    assert_eq!(r4.run, 4);
    assert!(!r4.manual);
    assert_eq!(r4.prev_ms, Some(r3.fire_ms));
    assert_eq!(r4.next_ms, every_sec.next_utc_millis_after(r4.fire_ms));
    assert_eq!(recv_msg(&mut done_rx, "BufferOne run 4 done").await, 4);
    yield_until(|| !handle.is_running(), "BufferOne idle after catch-up run 4").await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "BufferOne must emit at most one catch-up run");

    let now_after_r4 = clock_now_ms(&root, &timer);
    assert_eq!(handle.next_run(), every_sec.next_utc_millis_after(now_after_r4));
    handle.cancel();
  }

  // 3. In-flight pause/resume and reschedule for both Skip and BufferOne preserve next_run and next_fire_time_ms.
  for policy in [OverlapPolicy::Skip, OverlapPolicy::BufferOne] {
    let gate = Arc::new(Notify::new());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<FireRecord>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u64>();
    let gate_cb = Arc::clone(&gate);

    let handle = timer
      .schedule_in_with_context(&root, TimerSchedule::Cron(every_sec.clone()), JobOptions::new().with_overlap(policy), move |jctx: JobContext| {
        let gate = Arc::clone(&gate_cb);
        let stx = started_tx.clone();
        let dtx = done_tx.clone();
        async move {
          let rec = record_from(&jctx);
          let _ = stx.send(rec);
          if rec.run <= 2 {
            gate.notified().await;
          }
          let _ = dtx.send(rec.run);
        }
      })
      .unwrap();

    // Pause while run 1 is in flight -> stays paused with next_run == None after completion.
    assert!(handle.trigger());
    let r1 = recv_msg(&mut started_rx, "in-flight pause run 1").await;
    assert_eq!(r1.next_ms, every_sec.next_utc_millis_after(r1.fire_ms));
    assert!(handle.pause());
    assert!(handle.is_paused());
    assert_eq!(handle.next_run(), None);
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "in-flight pause run 1 done").await, 1);
    yield_until(|| !handle.is_running(), "paused run 1 idle").await;
    assert_eq!(handle.next_run(), None);
    adv_ms(2_000).await;
    assert_eq!(started_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "paused Cron must not fire");

    // Resume restores next_run on the 1s cron boundary.
    assert!(handle.resume());
    let now_resumed = clock_now_ms(&root, &timer);
    let next_resumed = handle.next_run().expect("next_run restored on resume");
    assert_eq!(next_resumed, every_sec.next_utc_millis_after(now_resumed).unwrap());

    // Reschedule to 5s cron while run 2 is in flight -> applies immediately upon completion.
    assert!(handle.trigger());
    let _r2 = recv_msg(&mut started_rx, "in-flight reschedule run 2").await;
    handle.reschedule(TimerSchedule::Cron(every_5s.clone())).expect("in-flight Cron reschedule");
    assert_eq!(handle.next_run(), None, "rescheduled serial Cron defers next_run while running");
    gate.notify_one();
    assert_eq!(recv_msg(&mut done_rx, "in-flight reschedule run 2 done").await, 2);
    yield_until(|| !handle.is_running(), "rescheduled run 2 idle").await;

    let now_resched = clock_now_ms(&root, &timer);
    let next_5s = handle.next_run().expect("next_run planned on rescheduled 5s cron");
    assert_eq!(next_5s, every_5s.next_utc_millis_after(now_resched).unwrap());
    assert_eq!(next_5s % 5_000, 0);

    // Advance to the 5s boundary -> run 3 observes next_fire_time_ms on the 5s cron grid.
    adv_ms(next_5s.saturating_sub(now_resched).max(1) as u64).await;
    let r3 = recv_msg(&mut started_rx, "rescheduled 5s run 3").await;
    assert_eq!(r3.next_ms, Some(next_5s + 5_000));
    assert_eq!(recv_msg(&mut done_rx, "rescheduled 5s run 3 done").await, 3);

    handle.cancel();
    assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
    assert_eq!(handle.next_run(), None);
  }

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cron_serial_skip_and_buffer_one_concurrent_reschedule_pause_cancel() {
  let every_min = CronSchedule::parse("0 * * * * *").unwrap();
  let every_5m = CronSchedule::parse("0 */5 * * * *").unwrap();

  for policy in [OverlapPolicy::Skip, OverlapPolicy::BufferOne] {
    for round in 0..16 {
      let root = Context::new();
      let timer = TimerService;

      // Race 1: concurrent reschedule(5m) + pause() + trigger() while run 1 releases.
      {
        let gate = Arc::new(Notify::new());
        let run1_started = Arc::new(Notify::new());
        let active_runs = Arc::new(AtomicUsize::new(0));
        let (rec_tx, mut rec_rx) = mpsc::unbounded_channel::<FireRecord>();

        let (gate_cb, r1s_cb, act_cb) = (Arc::clone(&gate), Arc::clone(&run1_started), Arc::clone(&active_runs));
        let handle = timer
          .schedule_in_with_context(&root, TimerSchedule::Cron(every_min.clone()), JobOptions::new().with_overlap(policy), move |jctx: JobContext| {
            let gate = Arc::clone(&gate_cb);
            let r1s = Arc::clone(&r1s_cb);
            let act = Arc::clone(&act_cb);
            let tx = rec_tx.clone();
            async move {
              assert_eq!(act.fetch_add(1, Ordering::SeqCst), 0, "serial Cron ({policy:?}, round {round}) must never overlap");
              let rec = record_from(&jctx);
              let _ = tx.send(rec);
              if rec.run == 1 {
                r1s.notify_one();
                gate.notified().await;
              }
              act.fetch_sub(1, Ordering::SeqCst);
            }
          })
          .unwrap();

        assert!(handle.trigger(), "policy={policy:?} round={round}: initial trigger");
        wait_notified(&run1_started, "Race 1 run 1 start").await;
        let r1 = recv_msg(&mut rec_rx, "Race 1 run 1 record").await;
        let r1_next = r1.next_ms.expect("run 1 must have next_fire_time_ms");
        assert!(r1_next > r1.fire_ms && r1_next % 60_000 == 0);

        let barrier = Arc::new(Barrier::new(4));
        let (b1, b2, b3) = (Arc::clone(&barrier), Arc::clone(&barrier), Arc::clone(&barrier));
        let (h1, h2, h3) = (handle.clone(), handle.clone(), handle.clone());
        let cron_5m = every_5m.clone();

        let t_resched = std::thread::spawn(move || {
          b1.wait();
          h1.reschedule(TimerSchedule::Cron(cron_5m))
        });
        let t_pause = std::thread::spawn(move || {
          b2.wait();
          h2.pause()
        });
        let t_trigger = std::thread::spawn(move || {
          b3.wait();
          h3.trigger()
        });

        barrier.wait();
        gate.notify_waiters();

        assert_eq!(t_resched.join().unwrap(), Ok(()), "policy={policy:?} round={round}: reschedule must succeed");
        assert!(t_pause.join().unwrap(), "policy={policy:?} round={round}: pause must succeed");
        let _ = t_trigger.join().unwrap();

        assert!(timer.wait_idle(Some(Duration::from_secs(5))).await, "policy={policy:?} round={round}: wait_idle failed");
        assert!(handle.is_active() && handle.is_paused());
        assert_eq!(handle.next_run(), None, "paused job must report next_run == None");

        // Drain any record that already completed during the race and verify its next_fire_time_ms invariant.
        while let Ok(rec) = rec_rx.try_recv() {
          if let Some(next_ms) = rec.next_ms {
            assert!(next_ms > rec.fire_ms && next_ms % 60_000 == 0, "invalid pre-resume next_fire_time_ms: {rec:?}");
          }
        }

        // Resume restores the rescheduled 5m cron schedule and subsequent manual trigger sees 5m-aligned next_fire_time_ms.
        // If an in-flight manual trigger from t_trigger is still finishing, wait for resume's next_run to become visible.
        assert!(handle.resume());
        let resumed_next = tokio::time::timeout(Duration::from_secs(5), async {
          loop {
            if let Some(next) = handle.next_run() {
              break next;
            }
            tokio::task::yield_now().await;
          }
        })
        .await
        .expect("resumed 5m cron must have next_run");
        assert_eq!(resumed_next % 300_000, 0, "resumed next_run must align with rescheduled 5m cron");

        // If t_trigger won after reschedule, its queued trigger may still be draining; wait until a fresh post-resume trigger is accepted.
        tokio::time::timeout(Duration::from_secs(5), async {
          while !handle.trigger() {
            tokio::task::yield_now().await;
          }
        })
        .await
        .expect("post-resume manual trigger must be accepted");

        // At most one in-flight t_trigger run may have been dispatched while paused (next_ms == None) before resume().
        let mut skipped_paused = false;
        let post = loop {
          let rec = recv_msg(&mut rec_rx, "post-resume manual trigger").await;
          if rec.next_ms.is_none() && !skipped_paused {
            skipped_paused = true;
            continue;
          }
          break rec;
        };
        let post_next = post.next_ms.expect("post-resume manual trigger must expose next_fire_time_ms");
        assert!(post_next > post.fire_ms && post_next % 300_000 == 0, "post-resume next_fire_time_ms must align with 5m cron: {post:?}");

        handle.cancel();
        assert!(timer.wait_idle(Some(Duration::from_secs(5))).await);
        assert_eq!(handle.next_run(), None);
        assert_eq!(timer.active_count(), 0);
      }

      // Race 2: concurrent reschedule(5m) + pause() + cancel() while run 1 releases.
      {
        let gate = Arc::new(Notify::new());
        let run1_started = Arc::new(Notify::new());
        let (rec_tx, mut rec_rx) = mpsc::unbounded_channel::<FireRecord>();

        let (gate_cb, r1s_cb) = (Arc::clone(&gate), Arc::clone(&run1_started));
        let handle = timer
          .schedule_in_with_context(&root, TimerSchedule::Cron(every_min.clone()), JobOptions::new().with_overlap(policy), move |jctx: JobContext| {
            let gate = Arc::clone(&gate_cb);
            let r1s = Arc::clone(&r1s_cb);
            let tx = rec_tx.clone();
            async move {
              let rec = record_from(&jctx);
              let _ = tx.send(rec);
              if rec.run == 1 {
                r1s.notify_one();
                gate.notified().await;
              }
            }
          })
          .unwrap();

        assert!(handle.trigger());
        wait_notified(&run1_started, "Race 2 run 1 start").await;
        let r1 = recv_msg(&mut rec_rx, "Race 2 run 1 record").await;
        assert!(r1.next_ms.is_some_and(|ts| ts > r1.fire_ms && ts % 60_000 == 0));

        let barrier = Arc::new(Barrier::new(4));
        let (b1, b2, b3) = (Arc::clone(&barrier), Arc::clone(&barrier), Arc::clone(&barrier));
        let (h1, h2, h3) = (handle.clone(), handle.clone(), handle.clone());
        let cron_5m = every_5m.clone();

        let t_resched = std::thread::spawn(move || {
          b1.wait();
          h1.reschedule(TimerSchedule::Cron(cron_5m))
        });
        let t_pause = std::thread::spawn(move || {
          b2.wait();
          h2.pause()
        });
        let t_cancel = std::thread::spawn(move || {
          b3.wait();
          h3.cancel();
        });

        barrier.wait();
        gate.notify_waiters();

        let resched_res = t_resched.join().unwrap();
        assert!(matches!(resched_res, Ok(()) | Err(ScheduleError::UnsupportedReschedule)), "unexpected reschedule result during cancel race: {resched_res:?}");
        let _ = t_pause.join().unwrap();
        t_cancel.join().unwrap();

        assert!(timer.wait_idle(Some(Duration::from_secs(5))).await, "policy={policy:?} round={round}: cancel race wait_idle failed");
        assert!(handle.is_cancelled());
        assert!(!handle.is_active());
        assert!(!handle.is_running());
        assert_eq!(handle.next_run(), None);
        assert_eq!(timer.active_count(), 0);
      }

      root.fiber().dispose().await.unwrap();
    }
  }
}
