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
use cordis_timer::{CronSchedule, TimerService};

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

  // 1: Single after_in + immediate cancel
  bench("after_schedule_cancel_pair", 50_000, || {
    let h = timer.after_in(&root, Duration::from_secs(60), async {});
    black_box(h.is_active());
    h.cancel();
  });

  // 1b: Native debounce_in churn (O(1) deadline update)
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

  // 3: Bulk 1000 timers on child fiber + fiber disposal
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

  // 4: Fire 500 one-shot timers to completion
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
        assert!(Instant::now() < deadline, "timed out firing 500 timers");
        tokio::task::yield_now().await;
      }
    });
  });

  // 5: Cron next_utc_secs_after evaluation
  let cron_sched = CronSchedule::parse("*/5 9-17 * * MON-FRI").unwrap();
  let mut cursor = 1_700_000_000i64;
  bench("cron_next_utc_secs_after", 50_000, || {
    cursor = cron_sched.next_utc_secs_after(cursor).unwrap_or(1_700_000_000);
    black_box(cursor);
  });

  rt.block_on(root.fiber().dispose()).unwrap();
}
