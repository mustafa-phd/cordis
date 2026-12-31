use std::time::Instant;

pub(crate) fn bench_samples<F: FnMut()>(label: &str, samples: usize, iters_per_sample: usize, warmup_cap: usize, unit: &str, mut f: F) {
  for _ in 0..iters_per_sample.min(warmup_cap) {
    f();
  }
  let (scale, prec) = if unit == "ns" { (1e9, 1) } else { (1e6, 2) };
  let mut per_op = Vec::with_capacity(samples);
  for _ in 0..samples {
    let start = Instant::now();
    for _ in 0..iters_per_sample {
      f();
    }
    per_op.push(start.elapsed().as_secs_f64() * scale / iters_per_sample as f64);
  }
  per_op.sort_by(f64::total_cmp);
  let median = per_op[samples / 2];
  let min = per_op[0];
  println!("{label}: median={median:.prec$} {unit}/op, min={min:.prec$} {unit}/op [samples={samples}x{iters_per_sample}]");
}
