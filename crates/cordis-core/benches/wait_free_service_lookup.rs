use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cordis_core::{AsyncCascadeMode, AsyncMode, Component, Context, EffectOutput, EventKey, EventOptions, MutAsyncMode, MutSyncMode, RealmId, Service, SyncMode};

struct BenchEvent;
impl EventKey for BenchEvent {
  const NAME: &'static str = "bench/hot-topic";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchAsyncEvent;
impl EventKey for BenchAsyncEvent {
  const NAME: &'static str = "bench/async-hot";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchCascadeEvent;
impl EventKey for BenchCascadeEvent {
  const NAME: &'static str = "bench/cascade-hot";
  type Mode = AsyncCascadeMode;
  type Payload = u64;
  type Output = u64;
}

struct BenchMutSyncEvent;
impl EventKey for BenchMutSyncEvent {
  const NAME: &'static str = "bench/mut-sync";
  type Mode = MutSyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchMutAsyncEvent;
impl EventKey for BenchMutAsyncEvent {
  const NAME: &'static str = "bench/mut-async";
  type Mode = MutAsyncMode;
  type Payload = u64;
  type Output = ();
}

cordis_core::event_key!(BenchBailEvent => "bench/bail", SyncMode, u64, Option<u64>);
cordis_core::event_key!(BenchBailAsyncEvent => "bench/bail-async", AsyncMode, u64, Option<u64>);
cordis_core::event_key!(BenchCollectEvent => "bench/collect", SyncMode, u64, u64);
cordis_core::event_key!(BenchCollectAsyncEvent => "bench/collect-async", AsyncMode, u64, u64);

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

  let (root, iso64, iso64_derived, leaf, iso_leaf) = rt.block_on(async {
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
    // Depth-64 derived context resolving root-provided BenchService (non-combined TLS fast path).
    let iso64_derived = iso64.isolate_named("iso-filler-63", Some(RealmId::new()));
    assert_eq!(iso64_derived.service::<BenchService>().unwrap().version, 7);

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
      leaf = root.fiber_context(&f).unwrap();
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
      iso_leaf = root.fiber_context(&f).unwrap();
    }
    assert_eq!(iso_leaf.service::<BenchService>().unwrap().version, 99);

    (root, iso64, iso64_derived, leaf, iso_leaf)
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

  let t_iso64_der_100k = Instant::now();
  for _ in 0..ISO64_100K {
    let svc = iso64_derived.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_iso64_der_100k_ms = t_iso64_der_100k.elapsed().as_secs_f64() * 1e3;

  let t_iso64_der = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = iso64_derived.service::<BenchService>().unwrap();
    black_box(svc.version);
  }
  let st_iso64_der_ns = t_iso64_der.elapsed().as_nanos() as f64 / ST_ITERS as f64;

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
    let v = root.with_service::<BenchService, _>(|s| s.version).unwrap();
    black_box(v);
  }
  let st_b_root_ns = t_b_root.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_root_mops = 1e3 / st_b_root_ns;

  let t_b_iso64 = Instant::now();
  for _ in 0..ST_ITERS {
    let v = iso64.with_service::<BenchService, _>(|s| s.version).unwrap();
    black_box(v);
  }
  let st_b_iso64_ns = t_b_iso64.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_iso64_mops = 1e3 / st_b_iso64_ns;

  let t_b_child = Instant::now();
  for _ in 0..ST_ITERS {
    let v = leaf.with_service::<BenchService, _>(|s| s.version).unwrap();
    black_box(v);
  }
  let st_b_child_ns = t_b_child.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let st_b_child_mops = 1e3 / st_b_child_ns;

  let t_b_iso_child = Instant::now();
  for _ in 0..ST_ITERS {
    let v = iso_leaf.with_service::<BenchService, _>(|s| s.version).unwrap();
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
        let v = r.with_service::<BenchService, _>(|s| s.version).unwrap();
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
        let v = iso.with_service::<BenchService, _>(|s| s.version).unwrap();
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
        let v = l.with_service::<BenchService, _>(|s| s.version).unwrap();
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

  // 50-listener steady-state emit (10k emits)
  let root50 = Context::new();
  let mut _d50 = Vec::with_capacity(50);
  for _ in 0..50 {
    _d50.push(
      root50
        .on::<BenchEvent, _>(
          |v| {
            black_box(*v);
            Ok(())
          },
          EventOptions::default(),
        )
        .unwrap(),
    );
  }
  let t_50 = Instant::now();
  for i in 0..10_000u64 {
    root50.emit::<BenchEvent>(&i).unwrap();
  }
  let emit_50_10k_ms = t_50.elapsed().as_secs_f64() * 1e3;

  // 1,000-topic hot-topic emit with unrelated topic listener churn (4T readers + 1T churner)
  let root1k = Context::new();
  let mut _d1k = Vec::with_capacity(1001);
  _d1k.push(
    root1k
      .on::<BenchEvent, _>(
        |v| {
          black_box(*v);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap(),
  );
  struct ChurnEvent;
  impl EventKey for ChurnEvent {
    const NAME: &'static str = "bench/churn-topic";
    type Mode = SyncMode;
    type Payload = u64;
    type Output = ();
  }
  for i in 0..1000u32 {
    let f = root1k.use_component(Component::new(move |_| Ok(EffectOutput::None)).with_name(format!("t{i}"))).unwrap();
    drop(f);
  }
  let stop_churn = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let sc = Arc::clone(&stop_churn);
  let r_churn = root1k.clone();
  let churn_handle = thread::spawn(move || {
    while !sc.load(std::sync::atomic::Ordering::Relaxed) {
      let d = r_churn.on::<ChurnEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
      let _ = d.dispose_sync();
    }
  });
  let bar_c = Arc::new(Barrier::new(4));
  let t_c = Instant::now();
  let mut ch_handles = Vec::with_capacity(4);
  for _ in 0..4 {
    let r = root1k.clone();
    let b = Arc::clone(&bar_c);
    ch_handles.push(thread::spawn(move || {
      b.wait();
      for i in 0..250_000u64 {
        r.emit::<BenchEvent>(&i).unwrap();
      }
    }));
  }
  for h in ch_handles {
    h.join().unwrap();
  }
  let churn_emit_ms = t_c.elapsed().as_secs_f64() * 1e3;
  stop_churn.store(true, std::sync::atomic::Ordering::Relaxed);
  churn_handle.join().unwrap();

  // 1,024-service bulk provide + set_named + dispose
  let bulk_ms = rt.block_on(async {
    let bulk_root = Context::new();
    let t_bulk = Instant::now();
    let mut disps = Vec::with_capacity(1024);
    for i in 0..1024u32 {
      disps.push(bulk_root.provide_named(format!("bulk-svc-{i}"), Arc::new(i)).unwrap());
    }
    for i in 0..1024u32 {
      bulk_root.set_named(format!("bulk-svc-{i}"), Arc::new(i + 1)).unwrap();
    }
    for d in disps {
      d.dispose().await.unwrap();
    }
    t_bulk.elapsed().as_secs_f64() * 1e3
  });

  // 8T child borrowed lookup under unrelated service writes
  let stop_svc = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let ss = Arc::clone(&stop_svc);
  let r_svc = root.clone();
  let svc_writer = thread::spawn(move || {
    let mut i = 0u64;
    while !ss.load(std::sync::atomic::Ordering::Relaxed) {
      let _ = r_svc.set_named("filler-0", Arc::new((i as u32) & 0xff));
      i = i.wrapping_add(1);
    }
  });
  let bar_sw = Arc::new(Barrier::new(MT_THREADS));
  let t_sw = Instant::now();
  let mut sw_handles = Vec::with_capacity(MT_THREADS);
  for _ in 0..MT_THREADS {
    let l = leaf.clone();
    let b = Arc::clone(&bar_sw);
    sw_handles.push(thread::spawn(move || {
      b.wait();
      for _ in 0..250_000u64 {
        let v = l.with_service::<BenchService, _>(|s| s.version).unwrap();
        black_box(v);
      }
    }));
  }
  for h in sw_handles {
    h.join().unwrap();
  }
  let mt_sw = t_sw.elapsed();
  stop_svc.store(true, std::sync::atomic::Ordering::Relaxed);
  svc_writer.join().unwrap();
  let mt_sw_total = (MT_THREADS as u64 * 250_000) as f64;
  let mt_sw_mops = mt_sw_total / mt_sw.as_secs_f64() / 1e6;

  // emit_mut (FastMutSyncSlice) and emit_mut_async (TypedAsyncMut) benchmarks
  const MUT_SYNC_ITERS: u64 = 1_000_000;
  const MUT_ASYNC_ITERS: u64 = 100_000;
  let mut_root = Context::new();
  let _dm1 = mut_root
    .on_mut_default::<BenchMutSyncEvent, _>(|v, _| {
      *v = v.wrapping_add(1);
      Ok(())
    })
    .unwrap();
  let _dm2 = mut_root
    .on_mut_default::<BenchMutSyncEvent, _>(|v, _| {
      *v = v.wrapping_add(2);
      Ok(())
    })
    .unwrap();
  let t_mut_sync = Instant::now();
  let mut acc = 0u64;
  for _ in 0..MUT_SYNC_ITERS {
    mut_root.emit_mut::<BenchMutSyncEvent>(&mut acc).unwrap();
  }
  black_box(acc);
  let emit_mut_ns = t_mut_sync.elapsed().as_nanos() as f64 / MUT_SYNC_ITERS as f64;
  let emit_mut_mops = 1e3 / emit_mut_ns;

  let _dma1 = mut_root.on_mut_async_default::<BenchMutAsyncEvent, _, _>(|v, c| async move { Ok((v.wrapping_add(1), c)) }).unwrap();
  let _dma2 = mut_root.on_mut_async_default::<BenchMutAsyncEvent, _, _>(|v, c| async move { Ok((v.wrapping_add(2), c)) }).unwrap();
  let emit_mut_async_ns = rt.block_on(async {
    let t = Instant::now();
    let mut v = 0u64;
    for _ in 0..MUT_ASYNC_ITERS {
      let (next, _) = mut_root.emit_mut_async::<BenchMutAsyncEvent>(v).await.unwrap();
      v = next;
    }
    black_box(v);
    t.elapsed().as_nanos() as f64 / MUT_ASYNC_ITERS as f64
  });
  let emit_mut_async_mops = 1e3 / emit_mut_async_ns;

  let d_wild_tmp = mut_root.on_pattern_default("bench/*", |_| Ok(())).unwrap();
  d_wild_tmp.dispose_sync().unwrap();
  let emit_mut_async_post_wild_ns = rt.block_on(async {
    // Prime one dispatch so post-removal refresh happens once.
    let (v0, _) = mut_root.emit_mut_async::<BenchMutAsyncEvent>(0).await.unwrap();
    let t = Instant::now();
    let mut v = v0;
    for _ in 0..MUT_ASYNC_ITERS {
      let (next, _) = mut_root.emit_mut_async::<BenchMutAsyncEvent>(v).await.unwrap();
      v = next;
    }
    black_box(v);
    t.elapsed().as_nanos() as f64 / MUT_ASYNC_ITERS as f64
  });
  let emit_mut_async_post_wild_mops = 1e3 / emit_mut_async_post_wild_ns;

  // 500 fibers lifecycle (mount + await_active + dispose)
  let fibers_500_ms = rt.block_on(async {
    let fib_root = Context::new();
    let t_fib = Instant::now();
    let mut fibers = Vec::with_capacity(500);
    for i in 0..500u32 {
      fibers.push(fib_root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("fib-{i}"))).unwrap());
    }
    for f in &fibers {
      f.await_active().await.unwrap();
    }
    for f in fibers {
      f.dispose().await.unwrap();
    }
    t_fib.elapsed().as_secs_f64() * 1e3
  });

  // emit_async (2 listeners)
  let ev_root = Context::new();
  let _da1 = ev_root
    .on_async_default::<BenchAsyncEvent, _, _>(|v| async move {
      black_box(*v);
      Ok(())
    })
    .unwrap();
  let _da2 = ev_root
    .on_async_default::<BenchAsyncEvent, _, _>(|v| async move {
      black_box(*v);
      Ok(())
    })
    .unwrap();
  let emit_async_ns = rt.block_on(async {
    let payload = Arc::new(42u64);
    let t = Instant::now();
    for _ in 0..MUT_ASYNC_ITERS {
      ev_root.emit_async::<BenchAsyncEvent>(Arc::clone(&payload)).await.unwrap();
    }
    t.elapsed().as_nanos() as f64 / MUT_ASYNC_ITERS as f64
  });
  let emit_async_mops = 1e3 / emit_async_ns;

  // cascade_async (3 layers)
  for _ in 0..3 {
    let _ = ev_root
      .on_cascade_async_default::<BenchCascadeEvent, _>(|v, next| {
        Box::pin(async move {
          let r = next().await?;
          Ok(r.wrapping_add(*v))
        })
      })
      .unwrap();
  }
  let cascade_async_ns = rt.block_on(async {
    let payload = Arc::new(1u64);
    let t = Instant::now();
    let mut sum = 0u64;
    for _ in 0..MUT_ASYNC_ITERS {
      let r = ev_root.cascade_async::<BenchCascadeEvent, _>(Arc::clone(&payload), || Box::pin(std::future::ready(Ok(1u64)))).await.unwrap();
      sum = sum.wrapping_add(r);
    }
    black_box(sum);
    t.elapsed().as_nanos() as f64 / MUT_ASYNC_ITERS as f64
  });
  let cascade_async_mops = 1e3 / cascade_async_ns;

  // Wildcard refresh across 200 topics in shard map (1k churn rounds)
  let wild_root = Context::new();
  let mut _dw_topics = Vec::with_capacity(200);
  for i in 0..200u32 {
    _dw_topics.push(wild_root.on_pattern_default(format!("other-{i}/*"), |_| Ok(())).unwrap());
  }
  let _dw_hot = wild_root
    .on_default::<BenchEvent, _>(|v| {
      black_box(*v);
      Ok(())
    })
    .unwrap();
  let t_wild_ref = Instant::now();
  for i in 0..1_000u64 {
    let dw = wild_root.on_pattern_default("bench/*", |_| Ok(())).unwrap();
    wild_root.emit::<BenchEvent>(&i).unwrap();
    dw.dispose_sync().unwrap();
    wild_root.emit::<BenchEvent>(&i).unwrap();
  }
  let wild_refresh_ms = t_wild_ref.elapsed().as_secs_f64() * 1e3;

  // Listener registration + dispose (10k rounds)
  let reg_root = Context::new();
  let t_reg = Instant::now();
  for _ in 0..10_000u32 {
    let d = reg_root.on_default::<BenchEvent, _>(|_| Ok(())).unwrap();
    d.dispose_sync().unwrap();
  }
  let reg_10k_ms = t_reg.elapsed().as_secs_f64() * 1e3;

  // Context intercept resolution (64 unrelated service intercepts: miss vs hit)
  struct InterceptBenchSvc;
  impl Service for InterceptBenchSvc {
    const NAME: &'static str = "bench-intercept-svc";
    type Metadata = u64;
  }
  let _d_ib = root.provide(Arc::new(InterceptBenchSvc)).unwrap();
  let intercept_miss_ctx = root.intercept_named_batch((0..64u32).map(|i| (format!("unrelated-svc-{i}"), Arc::new(i) as Arc<dyn std::any::Any + Send + Sync>)));
  let intercept_hit_ctx = intercept_miss_ctx.intercept::<InterceptBenchSvc>(42);
  let scoped_miss = intercept_miss_ctx.service::<InterceptBenchSvc>().unwrap();
  let scoped_hit = intercept_hit_ctx.service::<InterceptBenchSvc>().unwrap();
  let t_int_miss = Instant::now();
  for _ in 0..ST_ITERS {
    black_box(scoped_miss.resolve_intercept());
  }
  let intercept_miss_ns = t_int_miss.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let t_int_hit = Instant::now();
  for _ in 0..ST_ITERS {
    black_box(scoped_hit.resolve_intercept());
  }
  let intercept_hit_ns = t_int_hit.elapsed().as_nanos() as f64 / ST_ITERS as f64;

  // Decorated eager service lookup (2 stacked decorators composed eagerly into wait-free slot)
  struct DecoratedBenchService {
    version: u64,
  }
  impl Service for DecoratedBenchService {
    const NAME: &'static str = "bench-decorated-service";
    type Metadata = ();
  }
  let _d_dec_base = root.provide(Arc::new(DecoratedBenchService { version: 7 })).unwrap();
  let _d_dec_1 = root.decorate_priority::<DecoratedBenchService, _>(-1, |s, _| Ok(Arc::new(DecoratedBenchService { version: s.version + 1 }))).unwrap();
  let _d_dec_2 = root.decorate_priority::<DecoratedBenchService, _>(1, |s, _| Ok(Arc::new(DecoratedBenchService { version: s.version * 2 }))).unwrap();
  assert_eq!(root.service::<DecoratedBenchService>().unwrap().version, 16);
  let t_dec_owned = Instant::now();
  for _ in 0..ST_ITERS {
    let svc = root.service::<DecoratedBenchService>().unwrap();
    black_box(svc.version);
  }
  let st_dec_owned_ns = t_dec_owned.elapsed().as_nanos() as f64 / ST_ITERS as f64;
  let t_dec_borr = Instant::now();
  for _ in 0..ST_ITERS {
    let v = root.with_service::<DecoratedBenchService, _>(|s| s.version).unwrap();
    black_box(v);
  }
  let st_dec_borr_ns = t_dec_borr.elapsed().as_nanos() as f64 / ST_ITERS as f64;

  // Alternating multi-scope typed resolution across 2, 4, and 8 child contexts
  let alt_children: Vec<Context> = rt.block_on(async {
    let mut out = Vec::with_capacity(8);
    for i in 0..8usize {
      let comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("AltChild{i}")).with_inject([BenchService::NAME]);
      let f = root.use_component(comp).unwrap();
      f.await_active().await.unwrap();
      let c = root.fiber_context(&f).unwrap();
      assert_eq!(c.service::<BenchService>().unwrap().version, 7);
      out.push(c);
    }
    out
  });
  const ALT_ITERS: u64 = 200_000;
  let bench_alt = |n: usize| -> f64 {
    let slice = &alt_children[..n];
    let t = Instant::now();
    for i in 0..ALT_ITERS {
      let svc = slice[(i as usize) % n].service::<BenchService>().unwrap();
      black_box(svc.version);
    }
    t.elapsed().as_nanos() as f64 / ALT_ITERS as f64
  };
  let alt2_ns = bench_alt(2);
  let alt4_ns = bench_alt(4);
  let alt8_ns = bench_alt(8);

  eprintln!(
    "wait-free lookup benchmark:\n  1T root (owned):         {st_root_ns:.2} ns/call ({:.2} Mops/s)\n  1T depth-64 iso (owned): {st_iso64_ns:.2} ns/call ({:.2} Mops/s) [100k: {st_iso64_100k_ms:.3} ms]\n  1T depth-64 der (owned): {st_iso64_der_ns:.2} ns/call ({:.2} Mops/s) [100k: {st_iso64_der_100k_ms:.3} ms]\n  1T child (owned):        {st_child_ns:.2} ns/call ({:.2} Mops/s)\n  1T iso child (owned):    {st_iso_child_ns:.2} ns/call ({:.2} Mops/s)\n  1T alt-2 child (owned):  {alt2_ns:.2} ns/call ({:.2} Mops/s)\n  1T alt-4 child (owned):  {alt4_ns:.2} ns/call ({:.2} Mops/s)\n  1T alt-8 child (owned):  {alt8_ns:.2} ns/call ({:.2} Mops/s)\n  8T root (owned):         {mt_root_ns:.2} ns/call ({mt_root_mops:.2} Mops/s)\n  8T child (owned):        {mt_child_ns:.2} ns/call ({mt_child_mops:.2} Mops/s)\n  1T root (borrowed):      {st_b_root_ns:.2} ns/call ({st_b_root_mops:.2} Mops/s)\n  1T depth-64 iso (borr):  {st_b_iso64_ns:.2} ns/call ({st_b_iso64_mops:.2} Mops/s)\n  1T child (borrowed):     {st_b_child_ns:.2} ns/call ({st_b_child_mops:.2} Mops/s)\n  1T iso child (borrowed): {st_b_iso_child_ns:.2} ns/call ({:.2} Mops/s)\n  8T root (borrowed):      {mt_b_root_ns:.2} ns/call ({mt_b_root_mops:.2} Mops/s) [{:.2}x]\n  8T depth-64 iso (borr):  {mt_b_iso64_ns:.2} ns/call ({mt_b_iso64_mops:.2} Mops/s) [{:.2}x]\n  8T child (borrowed):     {mt_b_child_ns:.2} ns/call ({mt_b_child_mops:.2} Mops/s) [{:.2}x]\n  1T decorated (owned):    {st_dec_owned_ns:.2} ns/call ({:.2} Mops/s)\n  1T decorated (borrowed): {st_dec_borr_ns:.2} ns/call ({:.2} Mops/s)\n  1T emit (1-listener):    {st_emit_ns:.2} ns/call ({st_emit_mops:.2} Mops/s) [100k: {:.3} ms]\n  8T emit (1-listener):    {mt_emit_ns:.2} ns/call ({mt_emit_mops:.2} Mops/s) [{:.2}x]\n  1T emit (50-listener):   {emit_50_10k_ms:.3} ms / 10k emits\n  1T emit_mut (2-list):    {emit_mut_ns:.2} ns/call ({emit_mut_mops:.2} Mops/s)\n  1T emit_mut_async (2-l): {emit_mut_async_ns:.2} ns/call ({emit_mut_async_mops:.2} Mops/s)\n  1T emit_mut_async (pw):  {emit_mut_async_post_wild_ns:.2} ns/call ({emit_mut_async_post_wild_mops:.2} Mops/s)\n  1T emit_async (2-list):  {emit_async_ns:.2} ns/call ({emit_async_mops:.2} Mops/s)\n  1T cascade_async (3-l):  {cascade_async_ns:.2} ns/call ({cascade_async_mops:.2} Mops/s)\n  1k wild refresh churn:   {wild_refresh_ms:.3} ms\n  10k listener reg+disp:   {reg_10k_ms:.3} ms\n  1T intercept miss (64u): {intercept_miss_ns:.2} ns/call ({:.2} Mops/s)\n  1T intercept hit  (64u): {intercept_hit_ns:.2} ns/call ({:.2} Mops/s)\n  4T emit w/ topic churn:  {churn_emit_ms:.3} ms / 1M emits\n  1024-svc bulk lifecycle: {bulk_ms:.3} ms\n  500-fibers lifecycle:    {fibers_500_ms:.3} ms\n  8T child w/ svc writes:  {mt_sw_mops:.2} Mops/s",
    1e3 / st_root_ns,
    1e3 / st_iso64_ns,
    1e3 / st_iso64_der_ns,
    1e3 / st_child_ns,
    1e3 / st_iso_child_ns,
    1e3 / alt2_ns,
    1e3 / alt4_ns,
    1e3 / alt8_ns,
    1e3 / st_b_iso_child_ns,
    mt_b_root_mops / st_b_root_mops,
    mt_b_iso64_mops / st_b_iso64_mops,
    mt_b_child_mops / st_b_child_mops,
    1e3 / st_dec_owned_ns,
    1e3 / st_dec_borr_ns,
    st_emit_ns * 100_000.0 / 1e6,
    mt_emit_mops / st_emit_mops,
    1e3 / intercept_miss_ns,
    1e3 / intercept_hit_ns,
  );

  run_bail_and_collect_benchmarks(&rt);
  run_multi_and_decorator_benchmarks();
}

fn bench_med_p99(rounds: usize, iters: u64, mut f: impl FnMut()) -> (f64, f64) {
  f();
  let mut samples = Vec::with_capacity(rounds);
  for _ in 0..rounds {
    let t = Instant::now();
    f();
    samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
  }
  samples.sort_by(f64::total_cmp);
  let p99_idx = ((rounds * 99) / 100).min(rounds - 1);
  (samples[rounds / 2], samples[p99_idx])
}

fn run_bail_and_collect_benchmarks(rt: &tokio::runtime::Runtime) {
  const R: usize = 5;
  let mut res: Vec<(String, f64, f64)> = Vec::new();

  for &n in &[1usize, 4, 16] {
    let iters_sync = match n {
      1 => 100_000u64,
      4 => 50_000,
      _ => 20_000,
    };
    let iters_async = match n {
      1 => 20_000u64,
      4 => 10_000,
      _ => 3_000,
    };

    {
      let r = Context::new();
      let mut _ds = Vec::with_capacity(n);
      for idx in 0..n {
        let is_last = idx + 1 == n;
        _ds.push(r.on_default::<BenchBailEvent, _>(move |v| Ok(is_last.then(|| v.wrapping_add(1)))).unwrap());
      }
      let (med, p99) = bench_med_p99(R, iters_sync, || {
        for i in 0..iters_sync {
          black_box(r.bail::<BenchBailEvent, _>(&i).unwrap());
        }
      });
      res.push((format!("bail_{n}"), med, p99));
    }

    {
      let (r, payload) = (Context::new(), Arc::new(42u64));
      let mut _ds = Vec::with_capacity(n);
      for idx in 0..n {
        let is_last = idx + 1 == n;
        _ds.push(r.on_async_default::<BenchBailAsyncEvent, _, _>(move |v| async move { Ok(is_last.then(|| v.wrapping_add(1))) }).unwrap());
      }
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.bail_async::<BenchBailAsyncEvent, _>(Arc::clone(&payload)).await.unwrap());
          }
        });
      });
      res.push((format!("bail_async_{n}"), med, p99));
    }

    {
      let r = Context::new();
      let _ds: Vec<_> = (0..n).map(|idx| r.on_default::<BenchCollectEvent, _>(move |v| Ok(v.wrapping_add(idx as u64))).unwrap()).collect();
      let (med, p99) = bench_med_p99(R, iters_sync, || {
        for i in 0..iters_sync {
          black_box(r.emit_collect::<BenchCollectEvent>(&i).unwrap());
        }
      });
      res.push((format!("emit_collect_{n}"), med, p99));
    }

    {
      let (r, payload) = (Context::new(), Arc::new(42u64));
      let _ds: Vec<_> = (0..n).map(|idx| r.on_async_default::<BenchCollectAsyncEvent, _, _>(move |v| async move { Ok(v.wrapping_add(idx as u64)) }).unwrap()).collect();
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.serial_collect::<BenchCollectAsyncEvent>(Arc::clone(&payload)).await.unwrap());
          }
        });
      });
      res.push((format!("serial_collect_{n}"), med, p99));
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.parallel_collect::<BenchCollectAsyncEvent>(Arc::clone(&payload), 4).await.unwrap());
          }
        });
      });
      res.push((format!("parallel_collect_{n}"), med, p99));
    }
  }

  eprintln!("\nbail & collect benchmark (ns/op):");
  for (name, med, p99) in &res {
    eprintln!("  {name:<24} med={med:10.2}  p99={p99:10.2} ns/op");
  }
}

fn run_multi_and_decorator_benchmarks() {
  struct MultiBenchSvc(u64);
  impl Service for MultiBenchSvc {
    const NAME: &'static str = "bench-multi-svc";
    type Metadata = ();
  }
  struct DecTransSvc(u64);
  impl Service for DecTransSvc {
    const NAME: &'static str = "bench-dec-trans-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let _m1 = root.provide_multi(Arc::new(MultiBenchSvc(1))).unwrap();
  let _m2 = root.provide_multi(Arc::new(MultiBenchSvc(2))).unwrap();
  let _m3 = root.provide_multi(Arc::new(MultiBenchSvc(3))).unwrap();

  const READ_ITERS: u64 = 500_000;
  let t = Instant::now();
  let mut acc = 0u64;
  for _ in 0..READ_ITERS {
    acc = acc.wrapping_add(root.with_multi_services::<MultiBenchSvc, _>(|s| s[0].0).unwrap());
  }
  black_box(acc);
  let st_multi_ns = t.elapsed().as_nanos() as f64 / READ_ITERS as f64;

  let mt_multi_ns = {
    let threads = 8usize;
    let iters = 250_000u64;
    let t = Instant::now();
    std::thread::scope(|s| {
      for _ in 0..threads {
        let r = root.clone();
        s.spawn(move || {
          let mut a = 0u64;
          for _ in 0..iters {
            a = a.wrapping_add(r.with_multi_services::<MultiBenchSvc, _>(|v| v.len() as u64).unwrap());
          }
          black_box(a);
        });
      }
    });
    t.elapsed().as_nanos() as f64 / (iters as f64)
  };
  let mt_multi_mops = (8.0 * 1e3) / mt_multi_ns;

  let _tr = root.provide_transient(|_| Ok(Arc::new(DecTransSvc(1)))).unwrap();
  let _dec = root.decorate::<DecTransSvc, _>(|prev, _| Ok(Arc::new(DecTransSvc(prev.0 + 1)))).unwrap();
  const DEC_ITERS: u64 = 200_000;
  let t = Instant::now();
  let mut dacc = 0u64;
  for _ in 0..DEC_ITERS {
    dacc = dacc.wrapping_add(root.service::<DecTransSvc>().unwrap().0);
  }
  black_box(dacc);
  let st_dec_trans_ns = t.elapsed().as_nanos() as f64 / DEC_ITERS as f64;

  const CHURN_ITERS: usize = 10_000;
  let churn_root = Context::new();
  let svc = Arc::new(MultiBenchSvc(7));
  let t = Instant::now();
  for _ in 0..CHURN_ITERS {
    let d = churn_root.provide_multi(Arc::clone(&svc)).unwrap();
    d.dispose_sync().unwrap();
  }
  let multi_churn_ms = t.elapsed().as_secs_f64() * 1e3;

  let dec_root = Context::new();
  let _base = dec_root.provide(Arc::new(DecTransSvc(1))).unwrap();
  let t = Instant::now();
  for _ in 0..CHURN_ITERS {
    let d = dec_root.decorate::<DecTransSvc, _>(|prev, _| Ok(Arc::new(DecTransSvc(prev.0 + 1)))).unwrap();
    d.dispose_sync().unwrap();
  }
  let dec_churn_ms = t.elapsed().as_secs_f64() * 1e3;

  eprintln!(
    "\nmulti-service & decorator benchmark:\n  1T multi_services (borr): {st_multi_ns:.2} ns/call ({:.2} Mops/s)\n  8T multi_services (borr): {mt_multi_ns:.2} ns/call ({mt_multi_mops:.2} Mops/s)\n  1T decorated transient:   {st_dec_trans_ns:.2} ns/call ({:.2} Mops/s)\n  10k multi reg+disp:       {multi_churn_ms:.3} ms\n  10k decorator reg+disp:   {dec_churn_ms:.3} ms",
    1e3 / st_multi_ns,
    1e3 / st_dec_trans_ns,
  );
}
