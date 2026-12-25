#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_timer::{JobOptions, TimerSchedule, TimerService};
use tokio::sync::Notify;

fn bench_median(name: &str, samples: usize, iters: u32, mut f: impl FnMut()) -> f64 {
  for _ in 0..(iters / 10).max(1) {
    f();
  }
  let mut times = Vec::with_capacity(samples);
  for _ in 0..samples {
    let start = Instant::now();
    for _ in 0..iters {
      f();
    }
    times.push(start.elapsed());
  }
  times.sort_unstable();
  let median = times[samples / 2];
  let ns_per_op = median.as_secs_f64() * 1e9 / f64::from(iters);
  if ns_per_op >= 1_000.0 {
    println!("{name:<42} {:>10.2} us/op  (median of {samples} x {iters})", ns_per_op / 1_000.0);
  } else {
    println!("{name:<42} {:>10.1} ns/op  (median of {samples} x {iters})", ns_per_op);
  }
  ns_per_op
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
      notify.notified().await;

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
        notify.notified().await;
        times.push(start.elapsed());
      }
      root.fiber().dispose().await.unwrap();
    });
    times.sort_unstable();
    let median_ms = times[SAMPLES / 2].as_secs_f64() * 1_000.0;
    println!("{label:<42} {:>10.2} ms     (median of {SAMPLES})", median_ms);
  }
}
