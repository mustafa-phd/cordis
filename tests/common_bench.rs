#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::future::Future;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// Runs `warmup` calls followed by `samples` rounds of `iters` calls and returns the median
/// latency in nanoseconds per operation.
pub(crate) fn median_op_ns(samples: usize, warmup: usize, iters: usize, mut f: impl FnMut()) -> f64 {
  for _ in 0..warmup {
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
  times[samples / 2].as_secs_f64() * 1e9 / (iters as f64)
}

/// Runs one warmup call of `f`, then `rounds` timed calls, returning the median nanoseconds per
/// `iters` operations performed inside each call to `f`.
pub(crate) fn median_ns(rounds: usize, iters: u64, mut f: impl FnMut()) -> f64 {
  f();
  let mut samples = Vec::with_capacity(rounds);
  for _ in 0..rounds {
    let t = Instant::now();
    f();
    samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
  }
  samples.sort_by(f64::total_cmp);
  samples[rounds / 2]
}

/// Runs a 7-sample median microbenchmark and prints `{name:<width} {ns:>10.1} ns/op`.
pub(crate) fn bench_width(name: &str, width: usize, iters: u32, f: impl FnMut()) -> f64 {
  const SAMPLES: usize = 7;
  let ns_per_op = median_op_ns(SAMPLES, (iters as usize / 10).max(1), iters as usize, f);
  println!("{name:<width$} {ns_per_op:>10.1} ns/op  (median of {SAMPLES} x {iters})");
  ns_per_op
}

/// Default 7-sample median microbenchmark with a 36-character name column.
pub(crate) fn bench(name: &str, iters: u32, f: impl FnMut()) -> f64 {
  bench_width(name, 36, iters, f)
}

/// Runs a `samples`-round median microbenchmark, auto-scaling printed output between `ns/op`
/// and `us/op`.
pub(crate) fn bench_median_auto(name: &str, samples: usize, iters: u32, f: impl FnMut()) -> f64 {
  let ns_per_op = median_op_ns(samples, (iters as usize / 10).max(1), iters as usize, f);
  if ns_per_op >= 1_000.0 {
    println!("{name:<42} {:>10.2} us/op  (median of {samples} x {iters})", ns_per_op / 1_000.0);
  } else {
    println!("{name:<42} {:>10.1} ns/op  (median of {samples} x {iters})", ns_per_op);
  }
  ns_per_op
}

/// Runs a 7-sample median microbenchmark with `BENCH|{name:<36}|...` pipe-delimited output.
pub(crate) fn bench_pipe_verbose(name: &str, iters: u32, f: impl FnMut()) -> f64 {
  const SAMPLES: usize = 7;
  let ns_per_op = median_op_ns(SAMPLES, (iters as usize / 10).max(5), iters as usize, f);
  println!("BENCH|{name:<36}|{ns_per_op:>10.1} ns/op  (median of {SAMPLES} x {iters})");
  ns_per_op
}

/// Runs a median microbenchmark with `BENCH|{name:<width}|{ns:>10.1}` pipe-delimited output.
pub(crate) fn bench_pipe_compact(name: &str, samples: usize, min_warmup: usize, width: usize, iters: usize, f: impl FnMut()) -> f64 {
  let ns_per_op = median_op_ns(samples, (iters / 10).max(min_warmup), iters, f);
  if width > 0 {
    println!("BENCH|{name:<width$}|{ns_per_op:>10.1}");
  } else {
    println!("BENCH|{name}|{ns_per_op:.1}");
  }
  ns_per_op
}

/// Runs an async 7-sample median microbenchmark with `BENCH|{name}|{ns:.1}` output.
pub(crate) async fn bench_async<F, Fut>(name: &str, iters: usize, mut f: F) -> f64
where
  F: FnMut() -> Fut,
  Fut: Future<Output = ()>,
{
  const SAMPLES: usize = 7;
  for _ in 0..(iters / 10).max(3) {
    f().await;
  }
  let mut times = Vec::with_capacity(SAMPLES);
  for _ in 0..SAMPLES {
    let start = Instant::now();
    for _ in 0..iters {
      f().await;
    }
    times.push(start.elapsed().as_nanos() as f64 / iters as f64);
  }
  times.sort_by(f64::total_cmp);
  let med = times[SAMPLES / 2];
  println!("BENCH|{name}|{med:.1}");
  med
}

/// Runs a single-pass accumulating sync benchmark and prints ns/op, ops/s, total ms, and acc.
pub(crate) fn bench_sync_acc<F: FnMut() -> usize>(name: &str, warmup: usize, iters: usize, mut f: F) {
  for _ in 0..warmup {
    black_box(f());
  }
  let start = Instant::now();
  let mut acc = 0usize;
  for _ in 0..iters {
    acc = acc.wrapping_add(black_box(f()));
  }
  print_acc_result(name, iters, start.elapsed(), acc);
}

/// Prints formatted throughput/latency output for an accumulating benchmark.
pub(crate) fn print_acc_result(name: &str, iters: usize, elapsed: Duration, acc: usize) {
  let ns_per_iter = elapsed.as_nanos() as f64 / iters as f64;
  let ops_per_sec = if elapsed.as_secs_f64() > 0.0 { iters as f64 / elapsed.as_secs_f64() } else { 0.0 };
  println!("BENCH {:<32} | {:>10.1} ns/op | {:>12.1} ops/s | total {:>7.2} ms | acc={}", name, ns_per_iter, ops_per_sec, elapsed.as_secs_f64() * 1000.0, acc);
}
