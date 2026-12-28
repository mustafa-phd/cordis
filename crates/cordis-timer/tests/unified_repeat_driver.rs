#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use cordis_core::Context;
use cordis_timer::{CronSchedule, JobOptions, OverlapPolicy, TimerSchedule, TimerService};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::Notify;

async fn yield_turns(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

#[tokio::test(start_paused = true)]
async fn parked_repeating_and_cron_timers_spawn_zero_per_job_tasks() {
  let ctx = Context::new();
  let timer = TimerService;
  let metrics = Handle::current().metrics();
  yield_turns(4).await;
  let baseline_tasks = metrics.num_alive_tasks();

  let fired = Arc::new(AtomicUsize::new(0));
  let mut handles = Vec::with_capacity(2_000);
  for _ in 0..1_000 {
    let c = Arc::clone(&fired);
    handles.push(timer.every_in(&ctx, Duration::from_secs(3_600), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    }));
  }
  let yearly_cron = CronSchedule::parse("0 0 1 1 *").expect("valid cron");
  for _ in 0..1_000 {
    let c = Arc::clone(&fired);
    handles.push(timer.cron_in(&ctx, yearly_cron.clone(), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::Relaxed);
      }
    }));
  }

  yield_turns(8).await;
  let parked_tasks = metrics.num_alive_tasks();
  assert_eq!(timer.jobs_in(&ctx).len(), 2_000);
  assert!(
    parked_tasks.saturating_sub(baseline_tasks) <= 16,
    "expected at most SHARD_COUNT driver tasks for 2,000 parked repeating/cron timers, got delta {}",
    parked_tasks.saturating_sub(baseline_tasks)
  );

  // Advance past the 60s wall-clock drift check window; still zero per-job tasks.
  tokio::time::advance(Duration::from_secs(120)).await;
  yield_turns(8).await;
  assert_eq!(fired.load(Ordering::Relaxed), 0);
  let after_advance_tasks = metrics.num_alive_tasks();
  assert!(after_advance_tasks.saturating_sub(baseline_tasks) <= 16, "expected bounded driver tasks after 120s advance, got delta {}", after_advance_tasks.saturating_sub(baseline_tasks));

  for h in &handles {
    h.cancel();
  }
  yield_turns(16).await;
  assert!(timer.jobs_in(&ctx).is_empty());
  assert_eq!(metrics.num_alive_tasks(), baseline_tasks);
}

#[tokio::test(start_paused = true)]
async fn unified_driver_overlap_pause_resume_reschedule_and_grace_period() {
  let ctx = Context::new();
  let timer = TimerService;

  // 1. CancelOther with cancel_grace_period cooperative cancellation.
  let grace_cleaned = Arc::new(AtomicBool::new(false));
  let run2_saw_cleanup = Arc::new(AtomicBool::new(false));
  let run2_done = Arc::new(Notify::new());
  let started = Arc::new(AtomicUsize::new(0));
  let (gc, r2s, r2d, st) = (Arc::clone(&grace_cleaned), Arc::clone(&run2_saw_cleanup), Arc::clone(&run2_done), Arc::clone(&started));
  let cancel_other = timer
    .schedule_in_with_context(
      &ctx,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(Duration::from_millis(200)),
      move |jctx| {
        let (gc, r2s, r2d, st) = (Arc::clone(&gc), Arc::clone(&r2s), Arc::clone(&r2d), Arc::clone(&st));
        async move {
          let n = st.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 {
            jctx.cancelled().await;
            tokio::task::yield_now().await;
            gc.store(true, Ordering::SeqCst);
          } else if n == 2 {
            r2s.store(gc.load(Ordering::SeqCst), Ordering::SeqCst);
            r2d.notify_one();
          }
        }
      },
    )
    .expect("schedule CancelOther");

  tokio::time::advance(Duration::from_millis(50)).await;
  yield_turns(4).await;
  assert_eq!(started.load(Ordering::SeqCst), 1);

  tokio::time::advance(Duration::from_millis(50)).await;
  yield_turns(8).await;
  run2_done.notified().await;
  assert!(grace_cleaned.load(Ordering::SeqCst), "preempted run should finish cooperative cleanup within grace period");
  assert!(run2_saw_cleanup.load(Ordering::SeqCst), "next run should start after preempted run finished cleanup");
  cancel_other.cancel();

  // 2. AllowAll concurrent execution on the unified driver.
  let gate = Arc::new(Notify::new());
  let concurrent = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let (g, conc, pk) = (Arc::clone(&gate), Arc::clone(&concurrent), Arc::clone(&peak));
  let allow_all = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_millis(20)), JobOptions::new().with_overlap(OverlapPolicy::AllowAll), move || {
      let (g, conc, pk) = (Arc::clone(&g), Arc::clone(&conc), Arc::clone(&pk));
      async move {
        let cur = conc.fetch_add(1, Ordering::SeqCst) + 1;
        pk.fetch_max(cur, Ordering::SeqCst);
        g.notified().await;
        conc.fetch_sub(1, Ordering::SeqCst);
      }
    })
    .expect("schedule AllowAll");

  tokio::time::advance(Duration::from_millis(20)).await;
  yield_turns(4).await;
  tokio::time::advance(Duration::from_millis(20)).await;
  yield_turns(4).await;
  assert!(peak.load(Ordering::SeqCst) >= 2, "AllowAll must overlap concurrent runs");
  gate.notify_waiters();
  yield_turns(8).await;
  assert_eq!(concurrent.load(Ordering::SeqCst), 0);
  allow_all.cancel();

  // 3. BufferOne buffers a manual trigger while running and executes it upon completion.
  let buf_gate = Arc::new(Notify::new());
  let buf_runs = Arc::new(AtomicUsize::new(0));
  let (bg, br) = (Arc::clone(&buf_gate), Arc::clone(&buf_runs));
  let buffer_one = timer
    .schedule_in(&ctx, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_overlap(OverlapPolicy::BufferOne), move || {
      let (bg, br) = (Arc::clone(&bg), Arc::clone(&br));
      async move {
        let n = br.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
          bg.notified().await;
        }
      }
    })
    .expect("schedule BufferOne");

  assert!(buffer_one.trigger());
  yield_turns(6).await;
  assert_eq!(buf_runs.load(Ordering::SeqCst), 1);
  assert!(buffer_one.trigger());
  assert!(!buffer_one.trigger(), "BufferOne coalesces additional triggers while buffered");
  buf_gate.notify_waiters();
  yield_turns(8).await;
  assert_eq!(buf_runs.load(Ordering::SeqCst), 2);
  buffer_one.cancel();

  // 4. Pause, resume, and reschedule (including Every -> Cron) on the unified driver.
  let ticks = Arc::new(AtomicUsize::new(0));
  let t = Arc::clone(&ticks);
  let handle = timer.every_in(&ctx, Duration::from_millis(40), move || {
    let t = Arc::clone(&t);
    async move {
      t.fetch_add(1, Ordering::SeqCst);
    }
  });
  tokio::time::advance(Duration::from_millis(40)).await;
  yield_turns(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 1);

  assert!(handle.pause());
  assert!(handle.is_paused());
  tokio::time::advance(Duration::from_millis(200)).await;
  yield_turns(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 1);

  assert!(handle.resume());
  assert!(!handle.is_paused());
  tokio::time::advance(Duration::from_millis(40)).await;
  yield_turns(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 2);

  handle.reschedule(TimerSchedule::Every(Duration::from_millis(100))).expect("reschedule Every");
  tokio::time::advance(Duration::from_millis(50)).await;
  yield_turns(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 2);
  tokio::time::advance(Duration::from_millis(50)).await;
  yield_turns(4).await;
  assert_eq!(ticks.load(Ordering::SeqCst), 3);

  handle.reschedule(TimerSchedule::Cron(CronSchedule::parse("* * * * *").expect("valid cron"))).expect("reschedule Cron");
  assert!(!handle.next_runs(1).is_empty());
  handle.cancel();
  yield_turns(8).await;
  assert!(timer.jobs_in(&ctx).is_empty());
}
