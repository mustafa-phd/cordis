use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cordis_core::{Component, Context, EffectOutput, Service};

#[derive(Debug)]
struct BenchService {
  version: u64,
}

impl Service for BenchService {
  const NAME: &'static str = "bench-service";
  type Metadata = ();
}

fn main() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  let (root, leaf) = rt.block_on(async {
    let root = Context::new();
    for i in 0..63u32 {
      let _ = root.provide_named(format!("filler-{i}"), Arc::new(i));
    }
    let _d = root.provide(Arc::new(BenchService { version: 7 })).unwrap();

    let mut leaf = root.clone();
    for depth in 0..32 {
      let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("BenchDepth{depth}"));
      if depth == 31 {
        comp = comp.with_inject([BenchService::NAME]);
      }
      let f = leaf.use_component(comp).unwrap();
      f.await_active().await.unwrap();
      leaf = f.ctx();
    }
    assert_eq!(leaf.service::<BenchService>().unwrap().version, 7);
    (root, leaf)
  });

  const ST_ITERS: u64 = 2_000_000;
  const MT_THREADS: usize = 8;
  const MT_ITERS_PER_THREAD: u64 = 1_000_000;

  let t0 = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = root.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_root = t0.elapsed();
  let st_root_ns = st_root.as_nanos() as f64 / ST_ITERS as f64;

  let t1 = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = leaf.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_child = t1.elapsed();
  let st_child_ns = st_child.as_nanos() as f64 / ST_ITERS as f64;

  let bar = Arc::new(Barrier::new(MT_THREADS));
  let t2 = Instant::now();
  let mut handles = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let r = root.clone();
    let b = Arc::clone(&bar);
    handles.push(thread::spawn(move || {
      b.wait();
      for _ in 0..MT_ITERS_PER_THREAD {
        let svc = r.service::<BenchService>().unwrap();
        black_box(svc.version);
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  let mt_root = t2.elapsed();
  let mt_root_total = (MT_THREADS as u64 * MT_ITERS_PER_THREAD) as f64;
  let mt_root_mops = mt_root_total / mt_root.as_secs_f64() / 1e6;
  let mt_root_ns = (mt_root.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  let bar2 = Arc::new(Barrier::new(MT_THREADS));
  let t3 = Instant::now();
  let mut handles2 = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let l = leaf.clone();
    let b = Arc::clone(&bar2);
    handles2.push(thread::spawn(move || {
      b.wait();
      for _ in 0..MT_ITERS_PER_THREAD {
        let svc = l.service::<BenchService>().unwrap();
        black_box(svc.version);
      }
    }));
  }
  for h in handles2 {
    h.join().unwrap();
  }
  let mt_child = t3.elapsed();
  let mt_child_mops = mt_root_total / mt_child.as_secs_f64() / 1e6;
  let mt_child_ns = (mt_child.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  eprintln!(
    "wait-free lookup benchmark:\n  1T root:  {st_root_ns:.2} ns/call ({:.2} Mops/s)\n  1T child: {st_child_ns:.2} ns/call ({:.2} Mops/s)\n  8T root:  {mt_root_ns:.2} ns/call ({mt_root_mops:.2} Mops/s)\n  8T child: {mt_child_ns:.2} ns/call ({mt_child_mops:.2} Mops/s)",
    1e3 / st_root_ns,
    1e3 / st_child_ns,
  );
}
