use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cordis_core::{Component, Context, EffectOutput, EventKey, EventOptions, RealmId, Service, SyncMode};

struct BenchEvent;
impl EventKey for BenchEvent {
  const NAME: &'static str = "bench/hot-topic";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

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

  let (root, iso64, leaf, iso_leaf) = rt.block_on(async {
    let root = Context::new();
    for i in 0..63u32 {
      let _ = root.provide_named(format!("filler-{i}"), Arc::new(i));
    }
    let _d = root.provide(Arc::new(BenchService { version: 7 })).unwrap();

    // Depth-64 isolated context with 64 distinct isolated service names.
    let mut iso64 = root.clone();
    for i in 0..63u32 {
      iso64 = iso64.isolate_named(format!("iso-filler-{i}"), Some(RealmId::new()));
    }
    iso64 = iso64.isolate::<BenchService>(Some(RealmId::new()));
    let _d_iso64 = iso64.provide(Arc::new(BenchService { version: 64 })).unwrap();
    assert_eq!(iso64.service::<BenchService>().unwrap().version, 64);

    // Depth-32 non-root cached child fiber (default realm).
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

    // Depth-32 isolated non-root cached child fiber.
    let iso_realm = RealmId::new();
    let iso_root = root.isolate::<BenchService>(Some(iso_realm));
    let _d_iso_leaf = iso_root.provide(Arc::new(BenchService { version: 99 })).unwrap();
    let mut iso_leaf = iso_root.clone();
    for depth in 0..32 {
      let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("IsoBenchDepth{depth}"));
      if depth == 31 {
        comp = comp.with_inject([BenchService::NAME]);
      }
      let f = iso_leaf.use_component(comp).unwrap();
      f.await_active().await.unwrap();
      iso_leaf = f.ctx();
    }
    assert_eq!(iso_leaf.service::<BenchService>().unwrap().version, 99);

    (root, iso64, leaf, iso_leaf)
  });

  const ST_ITERS: u64 = 2_000_000;
  const ISO64_100K: u64 = 100_000;
  const MT_THREADS: usize = 8;
  const MT_ITERS_PER_THREAD: u64 = 1_000_000;

  let t0 = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = root.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_root = t0.elapsed();
  let st_root_ns = st_root.as_nanos() as f64 / ST_ITERS as f64;

  let t_iso64_100k = Instant::now();
  for _ in 0..ISO64_100K {
    let svc = iso64.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_iso64_100k_ms = t_iso64_100k.elapsed().as_secs_f64() * 1e3;

  let t_iso64 = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = iso64.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_iso64 = t_iso64.elapsed();
  let st_iso64_ns = st_iso64.as_nanos() as f64 / ST_ITERS as f64;

  let t1 = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = leaf.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_child = t1.elapsed();
  let st_child_ns = st_child.as_nanos() as f64 / ST_ITERS as f64;

  let t_iso_child = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = iso_leaf.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_iso_child = t_iso_child.elapsed();
  let st_iso_child_ns = st_iso_child.as_nanos() as f64 / ST_ITERS as f64;

  let t_b_root = Instant::now();
  for _ in 0..ST_ITERS {
    let v = root.with_service::<BenchService, _>(|svc| svc.version).unwrap();
    black_box(v);
  }
  let st_b_root_ns = t_b_root.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_root_mops = 1e3 / st_b_root_ns;

  let t_b_iso64 = Instant::now();
  for _ in 0..ST_ITERS {
    let v = iso64.with_service::<BenchService, _>(|svc| svc.version).unwrap();
    black_box(v);
  }
  let st_b_iso64_ns = t_b_iso64.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_iso64_mops = 1e3 / st_b_iso64_ns;

  let t_b_child = Instant::now();
  for _ in 0..ST_ITERS {
    let v = leaf.with_service::<BenchService, _>(|svc| svc.version).unwrap();
    black_box(v);
  }
  let st_b_child_ns = t_b_child.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_child_mops = 1e3 / st_b_child_ns;

  let t_b_iso_child = Instant::now();
  for _ in 0..ST_ITERS {
    let v = iso_leaf.with_service::<BenchService, _>(|svc| svc.version).unwrap();
    black_box(v);
  }
  let st_b_iso_child_ns = t_b_iso_child.elapsed().as_nanos() as f64 / ST_ITERS as f64;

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

  let bar_b_root = Arc::new(Barrier::new(MT_THREADS));
  let t_b_mt_root = Instant::now();
  let mut handles_b_root = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let r = root.clone();
    let b = Arc::clone(&bar_b_root);
    handles_b_root.push(thread::spawn(move || {
      b.wait();
      for _ in 0..MT_ITERS_PER_THREAD {
        let v = r.with_service::<BenchService, _>(|svc| svc.version).unwrap();
        black_box(v);
      }
    }));
  }
  for h in handles_b_root {
    h.join().unwrap();
  }
  let mt_b_root = t_b_mt_root.elapsed();
  let mt_b_root_mops = mt_root_total / mt_b_root.as_secs_f64() / 1e6;
  let mt_b_root_ns = (mt_b_root.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  let bar_b_iso64 = Arc::new(Barrier::new(MT_THREADS));
  let t_b_mt_iso64 = Instant::now();
  let mut handles_b_iso64 = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let iso = iso64.clone();
    let b = Arc::clone(&bar_b_iso64);
    handles_b_iso64.push(thread::spawn(move || {
      b.wait();
      for _ in 0..MT_ITERS_PER_THREAD {
        let v = iso.with_service::<BenchService, _>(|svc| svc.version).unwrap();
        black_box(v);
      }
    }));
  }
  for h in handles_b_iso64 {
    h.join().unwrap();
  }
  let mt_b_iso64 = t_b_mt_iso64.elapsed();
  let mt_b_iso64_mops = mt_root_total / mt_b_iso64.as_secs_f64() / 1e6;
  let mt_b_iso64_ns = (mt_b_iso64.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  let bar_b_child = Arc::new(Barrier::new(MT_THREADS));
  let t_b_mt_child = Instant::now();
  let mut handles_b_child = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let l = leaf.clone();
    let b = Arc::clone(&bar_b_child);
    handles_b_child.push(thread::spawn(move || {
      b.wait();
      for _ in 0..MT_ITERS_PER_THREAD {
        let v = l.with_service::<BenchService, _>(|svc| svc.version).unwrap();
        black_box(v);
      }
    }));
  }
  for h in handles_b_child {
    h.join().unwrap();
  }
  let mt_b_child = t_b_mt_child.elapsed();
  let mt_b_child_mops = mt_root_total / mt_b_child.as_secs_f64() / 1e6;
  let mt_b_child_ns = (mt_b_child.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  let _d_ev = root
    .on::<BenchEvent, _>(
      |v| {
        black_box(*v);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let t4 = Instant::now();
  for i in 0..ST_ITERS {
    root.emit::<BenchEvent>(&i).unwrap();
  }
  let st_emit = t4.elapsed();
  let st_emit_ns = st_emit.as_nanos() as f64 / ST_ITERS as f64;
  let st_emit_mops = 1e3 / st_emit_ns;

  let bar3 = Arc::new(Barrier::new(MT_THREADS));
  let t5 = Instant::now();
  let mut handles3 = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let r = root.clone();
    let b = Arc::clone(&bar3);
    handles3.push(thread::spawn(move || {
      b.wait();
      for i in 0..MT_ITERS_PER_THREAD {
        r.emit::<BenchEvent>(&i).unwrap();
      }
    }));
  }
  for h in handles3 {
    h.join().unwrap();
  }
  let mt_emit = t5.elapsed();
  let mt_emit_mops = mt_root_total / mt_emit.as_secs_f64() / 1e6;
  let mt_emit_ns = (mt_emit.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

  eprintln!(
    "wait-free lookup benchmark:\n  1T root (owned):         {st_root_ns:.2} ns/call ({:.2} Mops/s)\n  1T depth-64 iso (owned): {st_iso64_ns:.2} ns/call ({:.2} Mops/s) [100k: {st_iso64_100k_ms:.3} ms]\n  1T child (owned):        {st_child_ns:.2} ns/call ({:.2} Mops/s)\n  1T iso child (owned):    {st_iso_child_ns:.2} ns/call ({:.2} Mops/s)\n  8T root (owned):         {mt_root_ns:.2} ns/call ({mt_root_mops:.2} Mops/s)\n  8T child (owned):        {mt_child_ns:.2} ns/call ({mt_child_mops:.2} Mops/s)\n  1T root (borrowed):      {st_b_root_ns:.2} ns/call ({st_b_root_mops:.2} Mops/s)\n  1T depth-64 iso (borr):  {st_b_iso64_ns:.2} ns/call ({st_b_iso64_mops:.2} Mops/s)\n  1T child (borrowed):     {st_b_child_ns:.2} ns/call ({st_b_child_mops:.2} Mops/s)\n  1T iso child (borrowed): {st_b_iso_child_ns:.2} ns/call ({:.2} Mops/s)\n  8T root (borrowed):      {mt_b_root_ns:.2} ns/call ({mt_b_root_mops:.2} Mops/s) [{:.2}x]\n  8T depth-64 iso (borr):  {mt_b_iso64_ns:.2} ns/call ({mt_b_iso64_mops:.2} Mops/s) [{:.2}x]\n  8T child (borrowed):     {mt_b_child_ns:.2} ns/call ({mt_b_child_mops:.2} Mops/s) [{:.2}x]\n  1T emit (1-listener):    {st_emit_ns:.2} ns/call ({st_emit_mops:.2} Mops/s)\n  8T emit (1-listener):    {mt_emit_ns:.2} ns/call ({mt_emit_mops:.2} Mops/s) [{:.2}x]",
    1e3 / st_root_ns,
    1e3 / st_iso64_ns,
    1e3 / st_child_ns,
    1e3 / st_iso_child_ns,
    1e3 / st_b_iso_child_ns,
    mt_b_root_mops / st_b_root_mops,
    mt_b_iso64_mops / st_b_iso64_mops,
    mt_b_child_mops / st_b_child_mops,
    mt_emit_mops / st_emit_mops,
  );
}
