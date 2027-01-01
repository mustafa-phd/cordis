#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common_bench::bench_median_auto as bench_median;
use cordis_core::Context;
#[cfg(feature = "cron-tz")]
use cordis_timer::{CalendarIntervalTrigger, CronTimeZone, DailyTimeIntervalTrigger, DstFoldPolicy, DstGapPolicy, DstPolicy, ExclusionCalendar, TimeOfDay, Trigger, TriggerContext};
use cordis_timer::{CronSchedule, JobOptions, TimerSchedule, TimerService};
use tokio::sync::Notify;

fn bench(name: &str, iters: u32, f: impl FnMut()) {
  let _ = bench_median(name, 7, iters, f);
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --test perf_bench -- --ignored --nocapture"]
fn run_perf_benchmarks() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
  let _guard = rt.enter();
  let root = Context::new();
  let timer = TimerService;

  // Keep one sentinel timer alive so scheduler creation/pruning doesn't dominate microbenchmarks.
  let _sentinel = timer.after_in(&root, Duration::from_secs(86_400), async {});

  // 1: Single after_in + immediate cancel (debounce/throttle churn baseline)
  bench("after_schedule_cancel_pair", 50_000, || {
    let h = timer.after_in(&root, Duration::from_secs(60), async {});
    black_box(h.id());
    h.cancel();
  });

  // 1b: Native debounce_in churn (in-place O(1) reschedule)
  let debounced = timer.debounce_in(&root, Duration::from_secs(60), |v: u64| {
    black_box(v);
  });
  let mut seq = 0u64;
  bench("debounce_in_churn", 50_000, || {
    seq = seq.wrapping_add(1);
    debounced.call(seq);
  });
  debounced.dispose();

  // 1c: Native throttle_in churn (trailing = true inside window)
  let throttled_trailing = timer.throttle_in(&root, Duration::from_secs(60), true, |v: u64| {
    black_box(v);
  });
  throttled_trailing.call(0);
  bench("throttle_in_trailing_churn", 50_000, || {
    seq = seq.wrapping_add(1);
    throttled_trailing.call(seq);
  });
  throttled_trailing.dispose();

  // 1d: Native throttle_in churn (trailing = false inside window)
  let throttled_leading = timer.throttle_in(&root, Duration::from_secs(60), false, |v: u64| {
    black_box(v);
  });
  throttled_leading.call(0);
  bench("throttle_in_no_trailing_churn", 50_000, || {
    seq = seq.wrapping_add(1);
    throttled_leading.call(seq);
  });
  throttled_leading.dispose();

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
      let deadline = Instant::now() + Duration::from_secs(10);
      while fired.load(Ordering::Relaxed) < 500 {
        assert!(Instant::now() < deadline, "timed out waiting for 500 one-shot timers");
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
  #[cfg(feature = "cron-tz")]
  {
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
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --test perf_bench -- --ignored --nocapture"]
fn bench_timer_hot_paths() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let timer = TimerService;

  // 1. jobs() with 10 active timers at HWM=10 vs HWM=100,000.
  let (jobs_hwm10_ns, jobs_hwm100k_ns) = rt.block_on(async {
    let root = Context::new();
    let active: Vec<_> = (0..10).map(|_| timer.after_in(&root, Duration::from_secs(3600), async {})).collect();
    let hwm10 = bench_median("jobs() 10 active (HWM=10)", 9, 2_000, || {
      let list = timer.jobs();
      black_box(list.len());
    });

    // Spike to 100,000 slots, then cancel the spike.
    let spike: Vec<_> = (0..100_000).map(|_| timer.after_in(&root, Duration::from_secs(3600), async {})).collect();
    for h in spike {
      h.cancel();
    }
    assert_eq!(timer.active_count(), 10);

    let hwm100k = bench_median("jobs() 10 active (HWM=100,000)", 9, 200, || {
      let list = timer.jobs();
      black_box(list.len());
    });

    let _ = bench_median("jobs_in() 10 active (HWM=100,000)", 9, 2_000, || {
      let list = timer.jobs_in(&root);
      black_box(list.len());
    });

    for h in active {
      h.cancel();
    }
    root.fiber().dispose().await.unwrap();
    (hwm10, hwm100k)
  });
  println!("  -> HWM=100k / HWM=10 ratio: {:.2}x", jobs_hwm100k_ns / jobs_hwm10_ns);

  // 2. reschedule_by_name vs TimerHandle::reschedule.
  let (resched_handle_ns, resched_name_ns) = rt.block_on(async {
    let root = Context::new();
    let h = timer.schedule_in(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_name("bench-resched"), || async {}).unwrap();

    let mut toggle = false;
    let handle_ns = bench_median("TimerHandle::reschedule", 9, 50_000, || {
      toggle = !toggle;
      let d = if toggle { Duration::from_secs(30) } else { Duration::from_secs(60) };
      black_box(h.reschedule(TimerSchedule::Every(d))).unwrap();
    });

    let name_ns = bench_median("TimerService::reschedule_by_name", 9, 50_000, || {
      toggle = !toggle;
      let d = if toggle { Duration::from_secs(30) } else { Duration::from_secs(60) };
      black_box(timer.reschedule_by_name("bench-resched", TimerSchedule::Every(d))).unwrap();
    });

    h.cancel();
    root.fiber().dispose().await.unwrap();
    (handle_ns, name_ns)
  });
  println!("  -> reschedule_by_name / handle ratio: {:.3}x", resched_name_ns / resched_handle_ns);

  // 3. cancel_by_name vs TimerHandle::cancel (includes schedule_in setup).
  let (cancel_handle_ns, cancel_name_ns) = rt.block_on(async {
    let root = Context::new();
    let handle_ns = bench_median("schedule_in + handle.cancel", 9, 20_000, || {
      let h = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("bench-cancel"), || async {}).unwrap();
      h.cancel();
    });
    let name_ns = bench_median("schedule_in + cancel_by_name", 9, 20_000, || {
      let _h = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("bench-cancel"), || async {}).unwrap();
      assert!(timer.cancel_by_name("bench-cancel"));
    });
    root.fiber().dispose().await.unwrap();
    (handle_ns, name_ns)
  });
  println!("  -> cancel_by_name / handle ratio: {:.3}x", cancel_name_ns / cancel_handle_ns);

  // 4. Core schedule + cancel batch (check active list link/unlink overhead).
  rt.block_on(async {
    let root = Context::new();
    let _ = bench_median("schedule + cancel 1,000 timers", 9, 20, || {
      let mut handles = Vec::with_capacity(1_000);
      for _ in 0..1_000 {
        handles.push(timer.after_in(&root, Duration::from_secs(3600), async {}));
      }
      for h in handles {
        h.cancel();
      }
    });
    root.fiber().dispose().await.unwrap();
  });

  // 5. 5,000-oneshot burst latency (current-thread and multi-thread).
  for (label, multi_thread) in [("5,000-oneshot burst (current-thread)", false), ("5,000-oneshot burst (multi-thread, 4w)", true)] {
    let burst_rt = if multi_thread {
      tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap()
    } else {
      tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    };
    const N: usize = 5_000;
    const SAMPLES: usize = 7;
    let mut times = Vec::with_capacity(SAMPLES);
    burst_rt.block_on(async {
      let root = Context::new();
      // Warmup
      let done = Arc::new(AtomicUsize::new(0));
      let notify = Arc::new(Notify::new());
      for _ in 0..500 {
        let done = Arc::clone(&done);
        let notify = Arc::clone(&notify);
        let _ = timer.after_in(&root, Duration::ZERO, async move {
          if done.fetch_add(1, Ordering::AcqRel) + 1 == 500 {
            notify.notify_one();
          }
        });
      }
      tokio::time::timeout(Duration::from_secs(30), notify.notified()).await.expect("timed out waiting for warmup oneshot burst");

      for _ in 0..SAMPLES {
        let done = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let start = Instant::now();
        for _ in 0..N {
          let done = Arc::clone(&done);
          let notify = Arc::clone(&notify);
          let _ = timer.after_in(&root, Duration::ZERO, async move {
            if done.fetch_add(1, Ordering::AcqRel) + 1 == N {
              notify.notify_one();
            }
          });
        }
        tokio::time::timeout(Duration::from_secs(30), notify.notified()).await.expect("timed out waiting for oneshot burst");
        times.push(start.elapsed());
      }
      root.fiber().dispose().await.unwrap();
    });
    times.sort_unstable();
    let median_ms = times[SAMPLES / 2].as_secs_f64() * 1_000.0;
    println!("{label:<42} {:>10.2} ms     (median of {SAMPLES})", median_ms);
  }
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --test perf_bench -- --ignored --nocapture"]
fn bench_contention_and_dispatch() {
  let timer = TimerService;

  // 1. 1T vs 8T concurrent schedule + cancel on multi-thread runtime.
  let mt_rt = tokio::runtime::Builder::new_multi_thread().worker_threads(8).enable_all().build().unwrap();
  let (ns_1t, ns_8t) = mt_rt.block_on(async {
    let root = Context::new();
    let _sentinel = timer.after_in(&root, Duration::from_secs(86_400), async {});
    const OPS_PER_TASK: usize = 20_000;
    const SAMPLES: usize = 5;

    let run_tasks = |tasks: usize| {
      let root = root.clone();
      async move {
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
          let barrier = Arc::new(tokio::sync::Barrier::new(tasks));
          let mut joins = Vec::with_capacity(tasks);
          let start = Instant::now();
          for _ in 0..tasks {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            joins.push(tokio::spawn(async move {
              barrier.wait().await;
              let t0 = Instant::now();
              for _ in 0..OPS_PER_TASK {
                let h = timer.after_in(&root, Duration::from_secs(60), async {});
                black_box(h.id());
                h.cancel();
              }
              t0.elapsed()
            }));
          }
          let mut max_dur = Duration::ZERO;
          for j in joins {
            let d = j.await.unwrap();
            if d > max_dur {
              max_dur = d;
            }
          }
          let _ = start;
          samples.push(max_dur.as_nanos() as f64 / OPS_PER_TASK as f64);
        }
        samples.sort_by(f64::total_cmp);
        samples[SAMPLES / 2]
      }
    };

    let t1 = run_tasks(1).await;
    let t8 = run_tasks(8).await;
    println!("{:<42} {:>10.1} ns/op  (median of {SAMPLES} x {OPS_PER_TASK})", "concurrent_schedule_cancel_1T", t1);
    println!("{:<42} {:>10.1} ns/op  (median of {SAMPLES} x {OPS_PER_TASK}/task)", "concurrent_schedule_cancel_8T", t8);
    println!("  -> 8T / 1T per-op latency ratio: {:.2}x", t8 / t1);
    root.fiber().dispose().await.unwrap();
    (t1, t8)
  });
  let _ = (ns_1t, ns_8t);

  // 2. Repeating timer burst throughput (200 Every(1ms) timers x 50 ticks = 10,000 firings).
  {
    let burst_rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    const JOBS: usize = 200;
    const TICKS_PER_JOB: usize = 50;
    const TOTAL: usize = JOBS * TICKS_PER_JOB;
    const SAMPLES: usize = 7;
    let mut times = Vec::with_capacity(SAMPLES);
    burst_rt.block_on(async {
      let root = Context::new();
      for s in 0..=SAMPLES {
        let fired = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(Notify::new());
        let mut handles = Vec::with_capacity(JOBS);
        let start = Instant::now();
        for _ in 0..JOBS {
          let f = Arc::clone(&fired);
          let d = Arc::clone(&done);
          handles.push(
            timer
              .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(1)), JobOptions::new().with_max_runs(TICKS_PER_JOB as u64), move || {
                let f = Arc::clone(&f);
                let d = Arc::clone(&d);
                async move {
                  if f.fetch_add(1, Ordering::Relaxed) + 1 == TOTAL {
                    d.notify_one();
                  }
                }
              })
              .unwrap(),
          );
        }
        for _ in 0..TICKS_PER_JOB {
          tokio::time::advance(Duration::from_millis(1)).await;
          tokio::task::yield_now().await;
        }
        tokio::time::timeout(Duration::from_secs(30), done.notified()).await.expect("timed out waiting for repeating burst");
        let elapsed = start.elapsed();
        for h in handles {
          h.cancel();
        }
        if s > 0 {
          times.push(elapsed);
        }
      }
      root.fiber().dispose().await.unwrap();
    });
    times.sort_unstable();
    let med = times[SAMPLES / 2];
    let fps = TOTAL as f64 / med.as_secs_f64();
    println!("{:<42} {:>10.2} ms     ({:.0} firings/s, median of {SAMPLES})", "repeating_burst_10k_firings", med.as_secs_f64() * 1_000.0, fps);
  }

  // 3. jobs_in & jobs_in_group with 2,000 active timers.
  {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      let handles: Vec<_> = (0..2_000).map(|_| timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(3600)), JobOptions::new().with_group("g"), || async {}).unwrap()).collect();
      let _ = bench_median("jobs_in() 2,000 active", 9, 500, || {
        let list = timer.jobs_in(&root);
        black_box(list.len());
      });
      let _ = bench_median("jobs_in_group() 2,000 active", 9, 500, || {
        let list = timer.jobs_in_group("g");
        black_box(list.len());
      });
      for h in handles {
        h.cancel();
      }
      root.fiber().dispose().await.unwrap();
    });
  }
}

#[cfg(feature = "cron-tz")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --features cron-tz --test perf_bench bench_dst_timezone_lookup -- --ignored --nocapture --test-threads=1"]
fn bench_dst_timezone_lookup() {
  let posix_ny = CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
  let posix_berlin = CronTimeZone::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
  let posix_sydney = CronTimeZone::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
  let iana_ny = CronTimeZone::parse("America/New_York").unwrap();
  let iana_berlin = CronTimeZone::parse("Europe/Berlin").unwrap();
  let iana_sydney = CronTimeZone::parse("Australia/Sydney").unwrap();
  let fixed_m5 = CronTimeZone::fixed_offset(-5 * 3600).unwrap();
  let fixed_p1 = CronTimeZone::fixed_offset(3600).unwrap();
  let fixed_p10 = CronTimeZone::fixed_offset(10 * 3600).unwrap();

  let ts24_win = 1_705_300_000i64; // 2024-01-15
  let ts24_sum = 1_720_000_000i64; // 2024-07-03
  let ts24_nov = 1_731_500_000i64; // 2024-11-13
  let ts50_win = 2_525_800_000i64; // 2050-01-15
  let ts50_sum = 2_540_500_000i64; // 2050-07-04
  let ts50_nov = 2_552_000_000i64; // 2050-11-14

  // 1. Direct DstRule::offset_at_utc across northern/southern winter/summer
  bench("dst_rule_offset_at_utc_4", 500_000, || {
    black_box(posix_ny.offset_at_utc(black_box(ts24_win)));
    black_box(posix_ny.offset_at_utc(black_box(ts24_sum)));
    black_box(posix_sydney.offset_at_utc(black_box(ts24_win)));
    black_box(posix_sydney.offset_at_utc(black_box(ts24_sum)));
  });

  // 2. CronSchedule stepping on POSIX DST rules
  let cp_ny = CronSchedule::parse_with_timezone("0 9 * * *", posix_ny.clone()).unwrap();
  let cp_be = CronSchedule::parse_with_timezone("*/15 * * * *", posix_berlin.clone()).unwrap();
  let cp_sy = CronSchedule::parse_with_timezone("0 9 * * 1-5", posix_sydney.clone()).unwrap();
  bench("cron_posix_dst_3x3", 100_000, || {
    black_box(cp_ny.next_utc_secs_after(black_box(ts24_win)));
    black_box(cp_ny.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cp_ny.next_utc_secs_after(black_box(ts24_nov)));
    black_box(cp_be.next_utc_secs_after(black_box(ts24_win)));
    black_box(cp_be.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cp_be.next_utc_secs_after(black_box(ts24_nov)));
    black_box(cp_sy.next_utc_secs_after(black_box(ts24_win)));
    black_box(cp_sy.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cp_sy.next_utc_secs_after(black_box(ts24_nov)));
  });

  // 3. CronSchedule stepping on post-2038 IANA TZif zones (POSIX footer fast path)
  let ci_ny = CronSchedule::parse_with_timezone("0 9 * * *", iana_ny.clone()).unwrap();
  let ci_be = CronSchedule::parse_with_timezone("*/15 * * * *", iana_berlin.clone()).unwrap();
  let ci_sy = CronSchedule::parse_with_timezone("0 9 * * 1-5", iana_sydney.clone()).unwrap();
  bench("cron_post2038_iana_3x3", 100_000, || {
    black_box(ci_ny.next_utc_secs_after(black_box(ts50_win)));
    black_box(ci_ny.next_utc_secs_after(black_box(ts50_sum)));
    black_box(ci_ny.next_utc_secs_after(black_box(ts50_nov)));
    black_box(ci_be.next_utc_secs_after(black_box(ts50_win)));
    black_box(ci_be.next_utc_secs_after(black_box(ts50_sum)));
    black_box(ci_be.next_utc_secs_after(black_box(ts50_nov)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts50_win)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts50_sum)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts50_nov)));
  });

  // 4. CronSchedule stepping on in-table IANA zones (2024, regression guard)
  bench("cron_intable_iana_3x3", 100_000, || {
    black_box(ci_ny.next_utc_secs_after(black_box(ts24_win)));
    black_box(ci_ny.next_utc_secs_after(black_box(ts24_sum)));
    black_box(ci_ny.next_utc_secs_after(black_box(ts24_nov)));
    black_box(ci_be.next_utc_secs_after(black_box(ts24_win)));
    black_box(ci_be.next_utc_secs_after(black_box(ts24_sum)));
    black_box(ci_be.next_utc_secs_after(black_box(ts24_nov)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts24_win)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts24_sum)));
    black_box(ci_sy.next_utc_secs_after(black_box(ts24_nov)));
  });

  // 5. CronSchedule stepping on fixed-offset zones (regression guard)
  let cf_m5 = CronSchedule::parse_with_timezone("0 9 * * *", fixed_m5.clone()).unwrap();
  let cf_p1 = CronSchedule::parse_with_timezone("*/15 * * * *", fixed_p1).unwrap();
  let cf_p10 = CronSchedule::parse_with_timezone("0 9 * * 1-5", fixed_p10).unwrap();
  bench("cron_fixed_offset_3x3", 200_000, || {
    black_box(cf_m5.next_utc_secs_after(black_box(ts24_win)));
    black_box(cf_m5.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cf_m5.next_utc_secs_after(black_box(ts24_nov)));
    black_box(cf_p1.next_utc_secs_after(black_box(ts24_win)));
    black_box(cf_p1.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cf_p1.next_utc_secs_after(black_box(ts24_nov)));
    black_box(cf_p10.next_utc_secs_after(black_box(ts24_win)));
    black_box(cf_p10.next_utc_secs_after(black_box(ts24_sum)));
    black_box(cf_p10.next_utc_secs_after(black_box(ts24_nov)));
  });

  // 6. ExclusionCalendar evaluations on POSIX DST, post-2038 IANA, and fixed-offset
  let cal_posix = ExclusionCalendar::new().with_timezone(posix_ny.clone()).unwrap().exclude_weekends().exclude_date(2024, 7, 4).unwrap().exclude_daily_window(22 * 3600, 6 * 3600).unwrap();
  let cal_iana50 = ExclusionCalendar::new().with_timezone(iana_ny).unwrap().exclude_weekends().exclude_date(2050, 7, 4).unwrap().exclude_daily_window(22 * 3600, 6 * 3600).unwrap();
  let cal_fixed = ExclusionCalendar::new().with_timezone(fixed_m5).unwrap().exclude_weekends().exclude_date(2024, 7, 4).unwrap().exclude_daily_window(22 * 3600, 6 * 3600).unwrap();

  // 2024-07-03 14:00:00 EDT = 2024-07-03 18:00:00 UTC (allowed, weekday Wed)
  let allowed_24_ms = 1_720_029_600_000i64;
  // 2024-07-05 23:00:00 EDT = 2024-07-06 03:00:00 UTC (in overnight window -> skips Fri night + Sat + Sun + Mon morning)
  let excl_24_ms = 1_720_234_800_000i64;
  // 2050-07-01 23:00:00 EDT = 2050-07-02 03:00:00 UTC (Fri night -> skips Sat + Sun + Mon Jul 4 holiday + Tue morning)
  let excl_50_ms = 2_540_343_600_000i64;
  let limit_24_ms = allowed_24_ms + 7 * 86_400_000;

  bench("cal_exclusion_end_posix_dst", 200_000, || {
    black_box(cal_posix.exclusion_end_ms(black_box(excl_24_ms)));
  });
  bench("cal_next_excl_start_posix_dst", 200_000, || {
    black_box(cal_posix.next_exclusion_start_after(black_box(allowed_24_ms), black_box(limit_24_ms)));
  });
  bench("cal_next_allowed_cron_posix_dst", 100_000, || {
    black_box(cal_posix.next_allowed_cron_ms(&cp_ny, black_box(excl_24_ms), None));
  });
  bench("cal_next_allowed_cron_post2038_iana", 100_000, || {
    black_box(cal_iana50.next_allowed_cron_ms(&ci_ny, black_box(excl_50_ms), None));
  });
  bench("cal_next_allowed_cron_fixed_offset", 200_000, || {
    black_box(cal_fixed.next_allowed_cron_ms(&cf_m5, black_box(excl_24_ms), None));
  });
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --all-features --test perf_bench bench_serial_repeat_dispatch -- --ignored --nocapture --test-threads=1"]
fn bench_serial_repeat_dispatch() {
  let timer = TimerService;

  // 1. High-frequency Every(1ms) serial dispatch: zero-arg vs context-aware (200 jobs x 50 ticks = 10,000 firings)
  for (label, with_ctx) in [("serial_every_1ms_zero_arg_10k", false), ("serial_every_1ms_ctx_10k", true)] {
    let burst_rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    const JOBS: usize = 200;
    const TICKS_PER_JOB: usize = 50;
    const TOTAL: usize = JOBS * TICKS_PER_JOB;
    const SAMPLES: usize = 7;
    let mut times = Vec::with_capacity(SAMPLES);
    burst_rt.block_on(async {
      let root = Context::new();
      for s in 0..=SAMPLES {
        let fired = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(Notify::new());
        let mut handles = Vec::with_capacity(JOBS);
        let start = Instant::now();
        for _ in 0..JOBS {
          let f = Arc::clone(&fired);
          let d = Arc::clone(&done);
          let h = if with_ctx {
            timer
              .schedule_in_with_context(&root, TimerSchedule::Every(Duration::from_millis(1)), JobOptions::new().with_max_runs(TICKS_PER_JOB as u64), move |jctx| {
                let f = Arc::clone(&f);
                let d = Arc::clone(&d);
                black_box(jctx.next_fire_time_ms());
                async move {
                  if f.fetch_add(1, Ordering::Relaxed) + 1 == TOTAL {
                    d.notify_one();
                  }
                }
              })
              .unwrap()
          } else {
            timer
              .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(1)), JobOptions::new().with_max_runs(TICKS_PER_JOB as u64), move || {
                let f = Arc::clone(&f);
                let d = Arc::clone(&d);
                async move {
                  if f.fetch_add(1, Ordering::Relaxed) + 1 == TOTAL {
                    d.notify_one();
                  }
                }
              })
              .unwrap()
          };
          handles.push(h);
        }
        for _ in 0..TICKS_PER_JOB {
          tokio::time::advance(Duration::from_millis(1)).await;
          tokio::task::yield_now().await;
        }
        tokio::time::timeout(Duration::from_secs(30), done.notified()).await.expect("timed out waiting for serial every burst");
        let elapsed = start.elapsed();
        for h in handles {
          h.cancel();
        }
        if s > 0 {
          times.push(elapsed);
        }
      }
      root.fiber().dispose().await.unwrap();
    });
    times.sort_unstable();
    let med = times[SAMPLES / 2];
    let fps = TOTAL as f64 / med.as_secs_f64();
    println!("{label:<42} {:>10.2} ms     ({:.0} firings/s, median of {SAMPLES})", med.as_secs_f64() * 1_000.0, fps);
  }

  // 2. Cron + DST timezone + ExclusionCalendar serial dispatch (zero-arg vs context-aware)
  #[cfg(feature = "cron-tz")]
  {
    let tz_ny = CronTimeZone::parse("America/New_York").unwrap();
    let cron = CronSchedule::parse_with_timezone("*/15 * * * *", tz_ny.clone()).unwrap();
    let cal = Arc::new(ExclusionCalendar::new().with_timezone(tz_ny).unwrap().exclude_weekends().exclude_daily_window(22 * 3600, 6 * 3600).unwrap());

    for (label, with_ctx) in [("serial_cron_dst_cal_zero_arg_1k", false), ("serial_cron_dst_cal_ctx_1k", true)] {
      let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
      const JOBS: usize = 50;
      const TICKS_PER_JOB: usize = 20;
      const TOTAL: usize = JOBS * TICKS_PER_JOB;
      const SAMPLES: usize = 7;
      let mut times = Vec::with_capacity(SAMPLES);
      rt.block_on(async {
        let root = Context::new();
        for s in 0..=SAMPLES {
          let fired = Arc::new(AtomicUsize::new(0));
          let done = Arc::new(Notify::new());
          let mut handles = Vec::with_capacity(JOBS);
          let start = Instant::now();
          for _ in 0..JOBS {
            let f = Arc::clone(&fired);
            let d = Arc::clone(&done);
            let opts = JobOptions::new().with_max_runs(TICKS_PER_JOB as u64).with_exclusion_calendar(Arc::clone(&cal));
            let h = if with_ctx {
              timer
                .schedule_in_with_context(&root, TimerSchedule::Cron(cron.clone()), opts, move |jctx| {
                  let f = Arc::clone(&f);
                  let d = Arc::clone(&d);
                  black_box(jctx.next_fire_time_ms());
                  async move {
                    if f.fetch_add(1, Ordering::Relaxed) + 1 == TOTAL {
                      d.notify_one();
                    }
                  }
                })
                .unwrap()
            } else {
              timer
                .schedule_in(&root, TimerSchedule::Cron(cron.clone()), opts, move || {
                  let f = Arc::clone(&f);
                  let d = Arc::clone(&d);
                  async move {
                    if f.fetch_add(1, Ordering::Relaxed) + 1 == TOTAL {
                      d.notify_one();
                    }
                  }
                })
                .unwrap()
            };
            handles.push(h);
          }
          let mut steps = 0usize;
          while fired.load(Ordering::Relaxed) < TOTAL {
            assert!(steps < 500, "too many advance steps waiting for cron+DST+cal burst");
            tokio::time::advance(Duration::from_secs(15 * 60)).await;
            tokio::task::yield_now().await;
            steps += 1;
          }
          let elapsed = start.elapsed();
          for h in handles {
            h.cancel();
          }
          if s > 0 {
            times.push(elapsed);
          }
        }
        root.fiber().dispose().await.unwrap();
      });
      times.sort_unstable();
      let med = times[SAMPLES / 2];
      let fps = TOTAL as f64 / med.as_secs_f64();
      println!("{label:<42} {:>10.2} ms     ({:.0} firings/s, median of {SAMPLES})", med.as_secs_f64() * 1_000.0, fps);
    }
  }
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --test perf_bench bench_bursty_idle_transitions -- --ignored --nocapture --test-threads=1"]
fn bench_bursty_idle_transitions() {
  let timer = TimerService;

  // 1. Single-thread zero-to-one-to-zero schedule+cancel cycles reaching true idle (no sentinel timer).
  {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      const CYCLES: usize = 2_000;
      const WARMUP: usize = 100;
      for _ in 0..WARMUP {
        let h = timer.after_in(&root, Duration::from_secs(60), async {});
        black_box(h.id());
        h.cancel();
        tokio::task::yield_now().await;
      }
      let mut latencies_ns = Vec::with_capacity(CYCLES);
      let wall_start = Instant::now();
      for _ in 0..CYCLES {
        let t0 = Instant::now();
        let h = timer.after_in(&root, Duration::from_secs(60), async {});
        black_box(h.id());
        h.cancel();
        tokio::task::yield_now().await;
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
      }
      let total = wall_start.elapsed();
      latencies_ns.sort_unstable();
      let p50 = latencies_ns[CYCLES / 2];
      let p99 = latencies_ns[(CYCLES * 99) / 100];
      let ops_s = CYCLES as f64 / total.as_secs_f64();
      println!("{:<42} {:>10.0} ops/s  (p50={p50} ns, p99={p99} ns, N={CYCLES})", "bursty_idle_1T_zero_to_one_cancel", ops_s);
      root.fiber().dispose().await.unwrap();
    });
  }

  // 2. Multi-thread (4w) concurrent zero-to-one-to-zero cycles across threads (no sentinel timer).
  {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      const TASKS: usize = 4;
      const CYCLES_PER_TASK: usize = 1_000;
      let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
      let mut joins = Vec::with_capacity(TASKS);
      let wall_start = Instant::now();
      for _ in 0..TASKS {
        let root = root.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(tokio::spawn(async move {
          barrier.wait().await;
          let mut lats = Vec::with_capacity(CYCLES_PER_TASK);
          for _ in 0..CYCLES_PER_TASK {
            let t0 = Instant::now();
            let h = timer.after_in(&root, Duration::from_secs(60), async {});
            black_box(h.id());
            h.cancel();
            tokio::task::yield_now().await;
            lats.push(t0.elapsed().as_nanos() as u64);
          }
          lats
        }));
      }
      let mut all_lats = Vec::with_capacity(TASKS * CYCLES_PER_TASK);
      for j in joins {
        all_lats.extend(j.await.unwrap());
      }
      let total = wall_start.elapsed();
      all_lats.sort_unstable();
      let n = all_lats.len();
      let p50 = all_lats[n / 2];
      let p99 = all_lats[(n * 99) / 100];
      let ops_s = n as f64 / total.as_secs_f64();
      println!("{:<42} {:>10.0} ops/s  (p50={p50} ns, p99={p99} ns, N={n})", "bursty_idle_4T_zero_to_one_cancel", ops_s);
      root.fiber().dispose().await.unwrap();
    });
  }

  // 3. Single-thread bursty zero-to-one completion cycles (fire Duration::ZERO to idle).
  {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      const CYCLES: usize = 2_000;
      let mut latencies_ns = Vec::with_capacity(CYCLES);
      let wall_start = Instant::now();
      for _ in 0..CYCLES {
        let done = Arc::new(Notify::new());
        let d = Arc::clone(&done);
        let t0 = Instant::now();
        let _h = timer.after_in(&root, Duration::ZERO, async move {
          d.notify_one();
        });
        done.notified().await;
        tokio::task::yield_now().await;
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
      }
      let total = wall_start.elapsed();
      latencies_ns.sort_unstable();
      let p50 = latencies_ns[CYCLES / 2];
      let p99 = latencies_ns[(CYCLES * 99) / 100];
      let ops_s = CYCLES as f64 / total.as_secs_f64();
      println!("{:<42} {:>10.0} ops/s  (p50={p50} ns, p99={p99} ns, N={CYCLES})", "bursty_idle_1T_zero_to_one_fire", ops_s);
      root.fiber().dispose().await.unwrap();
    });
  }

  // 4. Multi-thread (4w) bursty zero-to-one completion cycles (fire Duration::ZERO to idle).
  {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    rt.block_on(async {
      let root = Context::new();
      const TASKS: usize = 4;
      const CYCLES_PER_TASK: usize = 1_000;
      let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
      let mut joins = Vec::with_capacity(TASKS);
      let wall_start = Instant::now();
      for _ in 0..TASKS {
        let root = root.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(tokio::spawn(async move {
          barrier.wait().await;
          let mut lats = Vec::with_capacity(CYCLES_PER_TASK);
          for _ in 0..CYCLES_PER_TASK {
            let done = Arc::new(Notify::new());
            let d = Arc::clone(&done);
            let t0 = Instant::now();
            let _h = timer.after_in(&root, Duration::ZERO, async move {
              d.notify_one();
            });
            done.notified().await;
            tokio::task::yield_now().await;
            lats.push(t0.elapsed().as_nanos() as u64);
          }
          lats
        }));
      }
      let mut all_lats = Vec::with_capacity(TASKS * CYCLES_PER_TASK);
      for j in joins {
        all_lats.extend(j.await.unwrap());
      }
      let total = wall_start.elapsed();
      all_lats.sort_unstable();
      let n = all_lats.len();
      let p50 = all_lats[n / 2];
      let p99 = all_lats[(n * 99) / 100];
      let ops_s = n as f64 / total.as_secs_f64();
      println!("{:<42} {:>10.0} ops/s  (p50={p50} ns, p99={p99} ns, N={n})", "bursty_idle_4T_zero_to_one_fire", ops_s);
      root.fiber().dispose().await.unwrap();
    });
  }
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --test perf_bench bench_reclaim_and_prune_contention -- --ignored --nocapture --test-threads=1"]
fn bench_reclaim_and_prune_contention() {
  let timer = TimerService;

  // 1. Cross-runtime lookup latency while another runtime continuously prunes/drains all 32 shards.
  {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (stop_a, barrier_a) = (Arc::clone(&stop), Arc::clone(&barrier));
    let pruner = std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
      rt.block_on(async {
        let root = Context::new();
        barrier_a.wait();
        while !stop_a.load(Ordering::Acquire) {
          let h = timer.after_in(&root, Duration::from_secs(60), async {});
          h.cancel();
          let _ = timer.drain(Some(Duration::from_secs(1))).await;
        }
        root.fiber().dispose().await.unwrap();
      });
    });

    let rt_b = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt_b.block_on(async {
      let root = Context::new();
      let _anchor = timer.after_in(&root, Duration::from_secs(3600), async {});
      barrier.wait();
      let _ = bench_median("cross_runtime_lookup_during_prune", 9, 20_000, || {
        black_box(timer.active_count());
      });
      stop.store(true, Ordering::Release);
      _anchor.cancel();
      let _ = timer.drain(Some(Duration::from_secs(1))).await;
      root.fiber().dispose().await.unwrap();
    });
    pruner.join().unwrap();
  }

  // 2. Bulk ephemeral runtime idle-enqueue throughput (128 runtimes enqueuing into the min-heap reclaimer).
  {
    const RUNTIME_COUNT: usize = 128;
    let start = Instant::now();
    let runtimes: Vec<_> = (0..RUNTIME_COUNT)
      .map(|_| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let root = rt.block_on(async {
          let root = Context::new();
          let h = timer.after_in(&root, Duration::from_secs(60), async {});
          h.cancel();
          tokio::task::yield_now().await;
          root
        });
        (rt, root)
      })
      .collect();
    let elapsed = start.elapsed();
    println!("{:<42} {:>10.2} ms     ({RUNTIME_COUNT} runtimes)", "reclaim_enqueue_128_idle_runtimes", elapsed.as_secs_f64() * 1_000.0);
    for (rt, root) in runtimes {
      rt.block_on(async {
        let _ = timer.drain(Some(Duration::from_secs(1))).await;
        root.fiber().dispose().await.unwrap();
      });
    }
  }
}

#[cfg(feature = "cron-tz")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --features cron-tz --test perf_bench bench_calendar_interval_trigger_zoned -- --ignored --nocapture --test-threads=1"]
fn bench_calendar_interval_trigger_zoned() {
  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let berlin = CronTimeZone::parse("Europe/Berlin").unwrap();
  let sydney = CronTimeZone::parse("Australia/Sydney").unwrap();

  // Anchors in 2024-01-15 14:00:00 UTC (winter in NY/Berlin, summer in Sydney).
  let anchor_ms = 1_705_327_200_000i64;
  // Same-segment target: 2024-02-15 14:00:00 UTC.
  let ctx_same = TriggerContext::initial(1_708_005_600_000i64);
  // Cross-segment target: 2024-07-15 14:00:00 UTC (opposite DST season from anchor).
  let ctx_cross = TriggerContext::initial(1_721_052_000_000i64);

  let day_ny = CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(ny.clone()).unwrap();
  let day_be = CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(berlin.clone()).unwrap();
  let day_sy = CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(sydney.clone()).unwrap();

  let week_ny = CalendarIntervalTrigger::weeks(anchor_ms, 2).with_timezone(ny.clone()).unwrap();
  let week_be = CalendarIntervalTrigger::weeks(anchor_ms, 2).with_timezone(berlin.clone()).unwrap();
  let week_sy = CalendarIntervalTrigger::weeks(anchor_ms, 2).with_timezone(sydney.clone()).unwrap();

  let month_ny = CalendarIntervalTrigger::months(anchor_ms, 1).with_timezone(ny.clone()).unwrap();
  let month_be = CalendarIntervalTrigger::months(anchor_ms, 1).with_timezone(berlin.clone()).unwrap();
  let month_sy = CalendarIntervalTrigger::months(anchor_ms, 1).with_timezone(sydney.clone()).unwrap();

  let year_ny = CalendarIntervalTrigger::years(anchor_ms, 1).with_timezone(ny).unwrap();
  let year_be = CalendarIntervalTrigger::years(anchor_ms, 1).with_timezone(berlin).unwrap();
  let year_sy = CalendarIntervalTrigger::years(anchor_ms, 1).with_timezone(sydney).unwrap();

  bench("cal_trigger_day_tzif_same_seg_3", 200_000, || {
    black_box(day_ny.next_fire_ms(black_box(&ctx_same)));
    black_box(day_be.next_fire_ms(black_box(&ctx_same)));
    black_box(day_sy.next_fire_ms(black_box(&ctx_same)));
  });

  bench("cal_trigger_day_tzif_cross_seg_3", 200_000, || {
    black_box(day_ny.next_fire_ms(black_box(&ctx_cross)));
    black_box(day_be.next_fire_ms(black_box(&ctx_cross)));
    black_box(day_sy.next_fire_ms(black_box(&ctx_cross)));
  });

  bench("cal_trigger_week_tzif_cross_seg_3", 200_000, || {
    black_box(week_ny.next_fire_ms(black_box(&ctx_cross)));
    black_box(week_be.next_fire_ms(black_box(&ctx_cross)));
    black_box(week_sy.next_fire_ms(black_box(&ctx_cross)));
  });

  bench("cal_trigger_month_tzif_cross_seg_3", 200_000, || {
    black_box(month_ny.next_fire_ms(black_box(&ctx_cross)));
    black_box(month_be.next_fire_ms(black_box(&ctx_cross)));
    black_box(month_sy.next_fire_ms(black_box(&ctx_cross)));
  });

  bench("cal_trigger_year_tzif_cross_seg_3", 200_000, || {
    black_box(year_ny.next_fire_ms(black_box(&ctx_cross)));
    black_box(year_be.next_fire_ms(black_box(&ctx_cross)));
    black_box(year_sy.next_fire_ms(black_box(&ctx_cross)));
  });
}

#[cfg(feature = "cron-tz")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-timer --features cron-tz --test perf_bench bench_tzif_rwlock_and_segment_caches -- --ignored --nocapture --test-threads=1"]
fn bench_tzif_rwlock_and_segment_caches() {
  // 1. Multi-threaded CronTimeZone::parse and serde Deserialize on cached IANA zones (4 threads).
  let zones = ["America/New_York", "Europe/Berlin", "Australia/Sydney", "America/Santiago"];
  let wire_bytes: Vec<Vec<u8>> = zones.iter().map(|z| postcard::to_allocvec(&CronTimeZone::parse(z).unwrap()).unwrap()).collect();

  const THREADS: usize = 4;
  const OPS_PER_THREAD: usize = 50_000;
  const SAMPLES: usize = 5;

  let run_mt = |label: &str, f: &(dyn Fn(usize) + Sync)| {
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
      let barrier = std::sync::Barrier::new(THREADS);
      let elapsed = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
          .map(|tid| {
            let b = &barrier;
            s.spawn(move || {
              b.wait();
              let t0 = Instant::now();
              for i in 0..OPS_PER_THREAD {
                f((tid + i) & 3);
              }
              t0.elapsed()
            })
          })
          .collect();
        handles.into_iter().map(|h| h.join().unwrap()).max().unwrap()
      });
      samples.push(elapsed.as_nanos() as f64 / OPS_PER_THREAD as f64);
    }
    samples.sort_by(f64::total_cmp);
    let med_ns = samples[SAMPLES / 2];
    let total_ops_s = (THREADS as f64 * 1e9) / med_ns;
    println!("{label:<42} {:>10.1} ns/op  ({:.0} ops/s across {THREADS}T, median of {SAMPLES})", med_ns, total_ops_s);
  };

  run_mt("tzif_parse_4T_cached", &|idx| {
    black_box(CronTimeZone::parse(black_box(zones[idx])).unwrap());
  });
  run_mt("tzif_deserialize_4T_cached", &|idx| {
    black_box(postcard::from_bytes::<CronTimeZone>(black_box(&wire_bytes[idx])).unwrap());
  });

  // 2. ExclusionCalendar skip loop with 8 DST and IANA cron_rules forcing multi-iteration skips.
  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let berlin = CronTimeZone::parse("Europe/Berlin").unwrap();
  let posix_ny = CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
  let mut cal_iana = ExclusionCalendar::new();
  let mut cal_dst = ExclusionCalendar::new();
  for h in 0..8 {
    let expr = format!("* * {h} * * *");
    cal_iana = cal_iana.exclude_cron(CronSchedule::parse_with_timezone(&expr, if h % 2 == 0 { ny.clone() } else { berlin.clone() }).unwrap()).unwrap();
    cal_dst = cal_dst.exclude_cron(CronSchedule::parse_with_timezone(&expr, posix_ny.clone()).unwrap()).unwrap();
  }
  // 2024-07-03 04:00:00 UTC = 2024-07-03 00:00:00 EDT (hits all 8 hourly rules sequentially).
  let start_ms = 1_719_979_200_000i64;
  bench("cal_skip_8_iana_cron_rules", 50_000, || {
    black_box(cal_iana.next_allowed_ms(black_box(start_ms), None));
  });
  bench("cal_skip_8_dst_cron_rules", 50_000, || {
    black_box(cal_dst.next_allowed_ms(black_box(start_ms), None));
  });

  // 3. DailyTimeIntervalTrigger & CalendarIntervalTrigger across DST fall-back fold.
  // America/New_York 2024-11-03 fall-back: 02:00 EDT -> 01:00 EST at 06:00:00 UTC.
  // Fold local window 01:00..02:00 occurs at 05:00..06:00 UTC (EDT) and 06:00..07:00 UTC (EST).
  let fold_start_utc_ms = 1_730_606_400_000i64; // 2024-11-03 04:00:00 UTC (00:00 EDT)
  let daily_iana = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(0, 0, 0).unwrap(), TimeOfDay::new(3, 0, 0).unwrap(), 5)
    .unwrap()
    .with_timezone(ny.clone())
    .unwrap()
    .with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
  let daily_dst = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(0, 0, 0).unwrap(), TimeOfDay::new(3, 0, 0).unwrap(), 5)
    .unwrap()
    .with_timezone(posix_ny.clone())
    .unwrap()
    .with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));

  let step_daily = |trig: &DailyTimeIntervalTrigger| {
    let mut ctx = TriggerContext::initial(fold_start_utc_ms);
    for _ in 0..48 {
      let Some(ts) = trig.next_fire_ms(&ctx) else { break };
      black_box(ts);
      ctx.runs += 1;
      ctx.last_scheduled_ms = Some(ts);
      ctx.now_ms = ts;
    }
  };
  bench("daily_trigger_dst_fold_48_iana", 10_000, || step_daily(&daily_iana));
  bench("daily_trigger_dst_fold_48_posix", 10_000, || step_daily(&daily_dst));

  // CalendarIntervalTrigger anchored at 01:30 EDT on 2024-11-02 (05:30 UTC), stepping into 2024-11-03 fold.
  let cal_anchor_ms = 1_730_525_400_000i64; // 2024-11-02 05:30:00 UTC (01:30 EDT)
  let cal_ctx_fold = TriggerContext::initial(1_730_606_400_000i64); // 2024-11-03 04:00:00 UTC
  let cal_trig_iana = CalendarIntervalTrigger::days(cal_anchor_ms, 1).with_timezone(ny).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
  let cal_trig_dst = CalendarIntervalTrigger::days(cal_anchor_ms, 1).with_timezone(posix_ny).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
  bench("cal_trigger_dst_fold_iana", 200_000, || {
    black_box(cal_trig_iana.next_fire_ms(black_box(&cal_ctx_fold)));
  });
  bench("cal_trigger_dst_fold_posix", 200_000, || {
    black_box(cal_trig_dst.next_fire_ms(black_box(&cal_ctx_fold)));
  });
}
