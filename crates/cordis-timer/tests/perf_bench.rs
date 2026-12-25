#![cfg(not(target_arch = "wasm32"))]

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_timer::{CronSchedule, CronTimeZone, JobOptions, TimerSchedule, TimerService};

fn bench(name: &str, iters: u32, mut f: impl FnMut()) {
  for _ in 0..(iters / 10).max(1) {
    f();
  }
  const SAMPLES: usize = 7;
  let mut times = [Duration::ZERO; SAMPLES];
  for slot in &mut times {
    let start = Instant::now();
    for _ in 0..iters {
      f();
    }
    *slot = start.elapsed();
  }
  times.sort_unstable();
  let median = times[SAMPLES / 2];
  let ns_per_op = median.as_secs_f64() * 1e9 / f64::from(iters);
  println!("{name:<42} {ns_per_op:>10.1} ns/op  (median of {SAMPLES} x {iters})");
}

#[test]
#[ignore]
fn run_perf_benchmarks() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
  let _guard = rt.enter();
  let root = Context::new();
  let timer = TimerService;

  // Keep one sentinel timer alive so scheduler creation/pruning doesn't dominate microbenchmarks.
  let _sentinel = timer.after_in(&root, Duration::from_secs(86_400), async {});

  // 1: Single after_in + immediate cancel (debounce/throttle churn)
  bench("after_schedule_cancel_pair", 50_000, || {
    let h = timer.after_in(&root, Duration::from_secs(60), async {});
    black_box(h.id());
    h.cancel();
  });

  // 2: Bulk 1000 timers scheduled with varied deadlines + out-of-order cancel
  let mut handles = Vec::with_capacity(1000);
  bench("after_bulk_1000_schedule_cancel", 100, || {
    handles.clear();
    for i in 0u64..1000 {
      let delay_ms = 1_000 + ((i.wrapping_mul(2654435761)) % 60_000);
      handles.push(timer.after_in(&root, Duration::from_millis(delay_ms), async {}));
    }
    for i in (0..1000).rev() {
      let idx = (i * 37) % 1000;
      handles[idx].cancel();
    }
    for h in handles.drain(..) {
      h.cancel();
    }
  });

  // 3: Bulk 1000 timers on child fiber + fiber disposal (cancel_fiber)
  bench("after_bulk_1000_fiber_dispose", 100, || {
    let child_ctx = Arc::new(std::sync::Mutex::new(None));
    let cc = Arc::clone(&child_ctx);
    let child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        *cc.lock().unwrap() = Some(ctx);
        Ok(cordis_core::EffectOutput::None)
      })
      .unwrap();
    rt.block_on(child.await_active()).unwrap();
    let ctx = child_ctx.lock().unwrap().take().unwrap();
    for i in 0u64..1000 {
      let delay_ms = 1_000 + ((i.wrapping_mul(11400714819323198485)) % 60_000);
      black_box(timer.after_in(&ctx, Duration::from_millis(delay_ms), async {}));
    }
    rt.block_on(child.dispose()).unwrap();
  });

  // 4: Fire 500 one-shot timers through driver_loop to completion
  bench("after_fire_500_to_completion", 20, || {
    let fired = Arc::new(AtomicUsize::new(0));
    for i in 0u64..500 {
      let c = Arc::clone(&fired);
      timer.after_in(&root, Duration::from_millis(10 + (i % 50)), async move {
        c.fetch_add(1, Ordering::Relaxed);
      });
    }
    rt.block_on(async {
      tokio::time::advance(Duration::from_millis(100)).await;
      while fired.load(Ordering::Relaxed) < 500 {
        tokio::task::yield_now().await;
      }
    });
    black_box(fired.load(Ordering::Relaxed));
  });

  // 5: In-place reschedule churn on an active Every timer
  let resched_handle = timer.every_in(&root, Duration::from_secs(30), || async {});
  let mut toggle = false;
  bench("every_reschedule_in_place", 50_000, || {
    toggle = !toggle;
    let d = if toggle { Duration::from_secs(45) } else { Duration::from_secs(30) };
    black_box(resched_handle.reschedule(TimerSchedule::Every(d))).unwrap();
  });
  resched_handle.cancel();

  // 6: Named timer schedule + has_job + job_by_name + cancel_by_name
  bench("named_schedule_lookup_cancel", 20_000, || {
    let h = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("bench-job"), || async {}).unwrap();
    black_box(h.id());
    black_box(timer.has_job("bench-job"));
    black_box(timer.job_by_name("bench-job"));
    black_box(timer.cancel_by_name("bench-job"));
  });

  // 7: Pause / resume cycle on active timer
  let pr_handle = timer.every_in(&root, Duration::from_secs(30), || async {});
  bench("pause_resume_cycle", 50_000, || {
    black_box(pr_handle.pause());
    black_box(pr_handle.resume());
  });
  pr_handle.cancel();

  // 8: Cron parse common expressions
  let exprs = ["*/5 * * * *", "0 9 * * 1-5", "0 0 1,15 * *", "@daily", "0 */15 9-17 * * MON-FRI"];
  bench("cron_parse_common_5", 50_000, || {
    for &e in &exprs {
      black_box(CronSchedule::parse(black_box(e))).unwrap();
    }
  });

  // 9: Cron next_utc_secs_after on uniform schedules
  let c_5m = CronSchedule::parse("*/5 * * * *").unwrap();
  let c_hourly = CronSchedule::parse("@hourly").unwrap();
  let c_daily = CronSchedule::parse("@daily").unwrap();
  let c_daily_930 = CronSchedule::parse("0 30 9 * * *").unwrap();
  let ts = 1_700_000_123i64;
  bench("cron_next_utc_uniform_4", 500_000, || {
    black_box(c_5m.next_utc_secs_after(black_box(ts)));
    black_box(c_hourly.next_utc_secs_after(black_box(ts)));
    black_box(c_daily.next_utc_secs_after(black_box(ts)));
    black_box(c_daily_930.next_utc_secs_after(black_box(ts)));
  });

  // 10: Cron next_utc_secs_after on DOW and calendar DOM schedules
  let c_dow = CronSchedule::parse("0 9 * * 1-5").unwrap();
  let c_dom = CronSchedule::parse("0 */15 * 1,15 * *").unwrap();
  let c_dom_hit = CronSchedule::parse("0 */5 * 14 * *").unwrap(); // 2023-11-14 matches ts
  let c_last = CronSchedule::parse("0 12 L * *").unwrap();
  bench("cron_next_utc_calendar_4", 200_000, || {
    black_box(c_dow.next_utc_secs_after(black_box(ts)));
    black_box(c_dom.next_utc_secs_after(black_box(ts)));
    black_box(c_dom_hit.next_utc_secs_after(black_box(ts)));
    black_box(c_last.next_utc_secs_after(black_box(ts)));
  });

  // 11: Cron next_utc_secs_after with DST timezones (winter, summer, transition)
  let c_ny = CronSchedule::parse_with_timezone("0 9 * * *", CronTimeZone::parse("America/New_York").unwrap()).unwrap();
  let c_berlin = CronSchedule::parse_with_timezone("*/15 * * * *", CronTimeZone::parse("Europe/Berlin").unwrap()).unwrap();
  let c_sydney = CronSchedule::parse_with_timezone("0 9 * * 1-5", CronTimeZone::parse("Australia/Sydney").unwrap()).unwrap();
  let ts_winter = 1_705_300_000i64; // 2024-01-15
  let ts_summer = 1_720_000_000i64; // 2024-07-03
  let ts_nov = 1_731_500_000i64; // 2024-11-13
  bench("cron_next_utc_dst_3x3", 100_000, || {
    black_box(c_ny.next_utc_secs_after(black_box(ts_winter)));
    black_box(c_ny.next_utc_secs_after(black_box(ts_summer)));
    black_box(c_ny.next_utc_secs_after(black_box(ts_nov)));
    black_box(c_berlin.next_utc_secs_after(black_box(ts_winter)));
    black_box(c_berlin.next_utc_secs_after(black_box(ts_summer)));
    black_box(c_berlin.next_utc_secs_after(black_box(ts_nov)));
    black_box(c_sydney.next_utc_secs_after(black_box(ts_winter)));
    black_box(c_sydney.next_utc_secs_after(black_box(ts_summer)));
    black_box(c_sydney.next_utc_secs_after(black_box(ts_nov)));
  });
}
