use std::{
  hint::black_box,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  time::Instant,
};

use cordis_core::{AsyncCascadeMode, AsyncMode, Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Inject, LruCache, MutAsyncMode, MutSyncMode, Plugin, RealmId, Service, SyncMode};

struct BenchSyncEv;
impl EventKey for BenchSyncEv {
  const NAME: &'static str = "r2/sync";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchBailEv;
impl EventKey for BenchBailEv {
  const NAME: &'static str = "r2/bail";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = Option<u64>;
}

struct BenchMutSyncEv;
impl EventKey for BenchMutSyncEv {
  const NAME: &'static str = "r2/mut-sync";
  type Mode = MutSyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchAsyncEv;
impl EventKey for BenchAsyncEv {
  const NAME: &'static str = "r2/async";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchMutAsyncEv;
impl EventKey for BenchMutAsyncEv {
  const NAME: &'static str = "r2/mut-async";
  type Mode = MutAsyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchCascadeEv;
impl EventKey for BenchCascadeEv {
  const NAME: &'static str = "r2/cascade";
  type Mode = AsyncCascadeMode;
  type Payload = u64;
  type Output = u64;
}

struct BenchSvc {
  v: u64,
}
impl Service for BenchSvc {
  const NAME: &'static str = "r2-svc";
  type Metadata = u64;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().copied().sum()
  }
}

struct BenchDepSvc {
  v: u64,
}
impl Service for BenchDepSvc {
  const NAME: &'static str = "r2-dep-svc";
  type Metadata = ();
}

struct BenchPlugin;
impl Plugin for BenchPlugin {
  const NAME: &'static str = "r2-plugin";
  type Config = u64;
  fn apply(&self, _ctx: Context, config: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    black_box(*config);
    Ok(EffectOutput::None)
  }
}

fn median_ns(rounds: usize, iters: u64, mut f: impl FnMut()) -> f64 {
  // Warmup
  f();
  let mut samples = Vec::with_capacity(rounds);
  for _ in 0..rounds {
    let t = Instant::now();
    f();
    samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
  }
  samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
  samples[rounds / 2]
}

#[test]
#[ignore = "comprehensive round-2 release benchmark harness"]
fn bench_r2_comprehensive() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  const ROUNDS: usize = 5;
  let mut results: Vec<(&'static str, f64)> = Vec::new();

  // 1. EventBus: sync emit (1 listener)
  {
    let root = Context::new();
    let _d = root
      .on_default::<BenchSyncEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 500_000, || {
      for i in 0..500_000u64 {
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_emit_1_listener", ns));
  }

  // 2. EventBus: sync emit (50 listeners)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(50);
    for _ in 0..50 {
      _ds.push(
        root
          .on_default::<BenchSyncEv, _>(|v| {
            black_box(*v);
            Ok(())
          })
          .unwrap(),
      );
    }
    let ns = median_ns(ROUNDS, 20_000, || {
      for i in 0..20_000u64 {
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_emit_50_listeners", ns));
  }

  // 3. EventBus: priority-ordered listeners (16 listeners, lower runs first + prepend)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(16);
    let last = Arc::new(AtomicU64::new(0));
    for p in [-20i32, -10, -5, 0, 5, 10, 20, 30] {
      let l1 = Arc::clone(&last);
      _ds.push(
        root
          .on::<BenchSyncEv, _>(
            move |v| {
              l1.store(v.wrapping_add(p as u64), Ordering::Relaxed);
              Ok(())
            },
            EventOptions::priority(p),
          )
          .unwrap(),
      );
      let l2 = Arc::clone(&last);
      _ds.push(
        root
          .on::<BenchSyncEv, _>(
            move |v| {
              l2.store(v.wrapping_add((p - 1) as u64), Ordering::Relaxed);
              Ok(())
            },
            EventOptions::priority(p).with_prepend(true),
          )
          .unwrap(),
      );
    }
    let ns = median_ns(ROUNDS, 50_000, || {
      for i in 0..50_000u64 {
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    black_box(last.load(Ordering::Relaxed));
    results.push(("ev_emit_priority_16", ns));
  }

  // 4. EventBus: emit_mut (2 listeners)
  {
    let root = Context::new();
    let _d1 = root
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(1);
        Ok(())
      })
      .unwrap();
    let _d2 = root
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(2);
        Ok(())
      })
      .unwrap();
    let mut acc = 0u64;
    let ns = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        root.emit_mut::<BenchMutSyncEv>(&mut acc).unwrap();
      }
    });
    black_box(acc);
    results.push(("ev_emit_mut_2", ns));
  }

  // 5. EventBus: bail (5 listeners, short-circuits on 3rd)
  {
    let root = Context::new();
    let _d1 = root.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap();
    let _d2 = root.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap();
    let _d3 = root.on_default::<BenchBailEv, _>(|v| Ok(Some(*v + 1))).unwrap();
    let _d4 = root.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap();
    let _d5 = root.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        let r = root.bail::<BenchBailEv, _>(&i).unwrap();
        black_box(r);
      }
    });
    results.push(("ev_bail_5_shortcircuit", ns));
  }

  // 6. EventBus: emit_async serial (4 listeners)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(4);
    for _ in 0..4 {
      _ds.push(
        root
          .on_async_default::<BenchAsyncEv, _, _>(|v| async move {
            black_box(*v);
            Ok(())
          })
          .unwrap(),
      );
    }
    let payload = Arc::new(42u64);
    let ns = median_ns(ROUNDS, 30_000, || {
      rt.block_on(async {
        for _ in 0..30_000u64 {
          root.emit_async::<BenchAsyncEv>(Arc::clone(&payload)).await.unwrap();
        }
      });
    });
    results.push(("ev_emit_async_serial_4", ns));
  }

  // 7. EventBus: emit_async_parallel (8 listeners, concurrency 4)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(8);
    for _ in 0..8 {
      _ds.push(
        root
          .on_async_default::<BenchAsyncEv, _, _>(|v| async move {
            black_box(*v);
            Ok(())
          })
          .unwrap(),
      );
    }
    let payload = Arc::new(42u64);
    let ns = median_ns(ROUNDS, 10_000, || {
      rt.block_on(async {
        for _ in 0..10_000u64 {
          root.emit_async_parallel::<BenchAsyncEv>(Arc::clone(&payload), 4).await.unwrap();
        }
      });
    });
    results.push(("ev_emit_async_parallel_8", ns));
  }

  // 8. EventBus: emit_mut_async (2 listeners)
  {
    let root = Context::new();
    let _d1 = root.on_mut_async_default::<BenchMutAsyncEv, _, _>(|v, c| async move { Ok((v.wrapping_add(1), c)) }).unwrap();
    let _d2 = root.on_mut_async_default::<BenchMutAsyncEv, _, _>(|v, c| async move { Ok((v.wrapping_add(2), c)) }).unwrap();
    let ns = median_ns(ROUNDS, 30_000, || {
      rt.block_on(async {
        let mut v = 0u64;
        for _ in 0..30_000u64 {
          let (next, _) = root.emit_mut_async::<BenchMutAsyncEv>(v).await.unwrap();
          v = next;
        }
        black_box(v);
      });
    });
    results.push(("ev_emit_mut_async_2", ns));

    // 9. EventBus: emit_mut_async post-wildcard disposal
    let dw = root.on_pattern_default("r2/*", |_| Ok(())).unwrap();
    dw.dispose_sync().unwrap();
    let ns_pw = median_ns(ROUNDS, 30_000, || {
      rt.block_on(async {
        let mut v = 0u64;
        for _ in 0..30_000u64 {
          let (next, _) = root.emit_mut_async::<BenchMutAsyncEv>(v).await.unwrap();
          v = next;
        }
        black_box(v);
      });
    });
    results.push(("ev_emit_mut_async_post_wild", ns_pw));
  }

  // 10. EventBus: cascade_async (3 layers)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(3);
    for _ in 0..3 {
      _ds.push(
        root
          .on_cascade_async_default::<BenchCascadeEv, _>(|v, next| {
            Box::pin(async move {
              let r = next().await?;
              Ok(r.wrapping_add(*v))
            })
          })
          .unwrap(),
      );
    }
    let payload = Arc::new(1u64);
    let ns = median_ns(ROUNDS, 30_000, || {
      rt.block_on(async {
        let mut sum = 0u64;
        for _ in 0..30_000u64 {
          let r = root.cascade_async::<BenchCascadeEv, _>(Arc::clone(&payload), || Box::pin(std::future::ready(Ok(1u64)))).await.unwrap();
          sum = sum.wrapping_add(r);
        }
        black_box(sum);
      });
    });
    results.push(("ev_cascade_async_3", ns));
  }

  // 11. EventBus: once register + emit + cleanup
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 5_000, || {
      for i in 0..5_000u64 {
        let _d = root
          .once_default::<BenchSyncEv, _>(|v| {
            black_box(*v);
            Ok(())
          })
          .unwrap();
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_once_reg_and_emit", ns));
  }

  // 12. EventBus: wildcard prefix + exact listener emit
  {
    let root = Context::new();
    let _d1 = root
      .on_default::<BenchSyncEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let _d2 = root
      .on_pattern_default("r2/*", |ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_wildcard_prefix_emit", ns));
  }

  // 13. EventBus: wildcard churn with 200 existing prefix patterns
  {
    let root = Context::new();
    let mut _dw = Vec::with_capacity(200);
    for i in 0..200u32 {
      _dw.push(root.on_pattern_default(format!("other-{i}/*"), |_| Ok(())).unwrap());
    }
    let _dh = root
      .on_default::<BenchSyncEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 500, || {
      for i in 0..500u64 {
        let dw = root.on_pattern_default("r2/*", |_| Ok(())).unwrap();
        root.emit::<BenchSyncEv>(&i).unwrap();
        dw.dispose_sync().unwrap();
        root.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_wildcard_churn_200", ns));
  }

  // 14. EventBus: scoped emit on child scope (scoped + global listeners)
  {
    let root = Context::new();
    let child = root.with_child_scope();
    let _d1 = child
      .on_default::<BenchSyncEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let _d2 = root
      .on::<BenchSyncEv, _>(
        |v| {
          black_box(*v);
          Ok(())
        },
        EventOptions::global(),
      )
      .unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        child.emit::<BenchSyncEv>(&i).unwrap();
      }
    });
    results.push(("ev_scoped_emit_child", ns));
  }

  // 15. EventBus: listener registration + dispose
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 10_000, || {
      for _ in 0..10_000u32 {
        let d = root.on_default::<BenchSyncEv, _>(|_| Ok(())).unwrap();
        d.dispose_sync().unwrap();
      }
    });
    results.push(("ev_reg_and_dispose", ns));
  }

  // 16. EventBus: traced emit (4 listeners)
  {
    let root = Context::new();
    let mut _ds = Vec::with_capacity(4);
    for _ in 0..4 {
      _ds.push(
        root
          .on_default::<BenchSyncEv, _>(|v| {
            black_box(*v);
            Ok(())
          })
          .unwrap(),
      );
    }
    let ns = median_ns(ROUNDS, 20_000, || {
      for i in 0..20_000u64 {
        let rep = root.emit_traced::<BenchSyncEv>(&i);
        black_box(rep.called.len());
      }
    });
    results.push(("ev_traced_emit_4", ns));
  }

  // 17-21. Service lookups (root, depth-32 child, depth-64 iso, owned, named)
  {
    let (root, iso64, leaf) = rt.block_on(async {
      let root = Context::new();
      for i in 0..63u32 {
        let _ = root.provide_named(format!("filler-{i}"), Arc::new(i));
      }
      let _d = root.provide(Arc::new(BenchSvc { v: 7 })).unwrap();

      let mut iso64 = root.clone();
      for i in 0..63u32 {
        iso64 = iso64.isolate_named(format!("iso-filler-{i}"), Some(RealmId::new()));
      }
      iso64 = iso64.isolate::<BenchSvc>(Some(RealmId::new()));
      let _d_iso = iso64.provide(Arc::new(BenchSvc { v: 64 })).unwrap();

      let mut leaf = root.clone();
      for depth in 0..32 {
        let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("Depth{depth}"));
        if depth == 31 {
          comp = comp.with_inject([BenchSvc::NAME]);
        }
        let f = leaf.use_component(comp).unwrap();
        f.await_active().await.unwrap();
        leaf = f.ctx();
      }
      (root, iso64, leaf)
    });

    let ns_root = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        black_box(root.with_service::<BenchSvc, _>(|s| s.v).unwrap());
      }
    });
    results.push(("svc_with_service_root", ns_root));

    let ns_child = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        black_box(leaf.with_service::<BenchSvc, _>(|s| s.v).unwrap());
      }
    });
    results.push(("svc_with_service_child_d32", ns_child));

    let ns_iso = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        black_box(iso64.with_service::<BenchSvc, _>(|s| s.v).unwrap());
      }
    });
    results.push(("svc_with_service_iso64", ns_iso));

    let ns_owned = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        let s = root.service::<BenchSvc>().unwrap();
        black_box(s.v);
      }
    });
    results.push(("svc_get_owned_root", ns_owned));

    let ns_named = median_ns(ROUNDS, 500_000, || {
      for _ in 0..500_000u64 {
        black_box(root.with_service_named::<u32, _>("filler-17", |v| *v).unwrap());
      }
    });
    results.push(("svc_with_service_named", ns_named));
  }

  // 22. Service bulk provide + set_named + dispose (256 services)
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 256, || {
      rt.block_on(async {
        let mut disps = Vec::with_capacity(256);
        for i in 0..256u32 {
          disps.push(root.provide_named(format!("bulk-{i}"), Arc::new(i)).unwrap());
        }
        for i in 0..256u32 {
          root.set_named(format!("bulk-{i}"), Arc::new(i + 1)).unwrap();
        }
        for d in disps {
          d.dispose().await.unwrap();
        }
      });
    });
    results.push(("svc_bulk_provide_set_dispose", ns));
  }

  // 23. Reactive dependency update (provide -> dependent active -> dispose -> pending)
  {
    let ns = median_ns(ROUNDS, 200, || {
      rt.block_on(async {
        let root = Context::new();
        let dep_fiber = root
          .inject(Inject::of::<BenchDepSvc>(), |ctx| {
            let v = ctx.with_service::<BenchDepSvc, _>(|s| s.v)?;
            black_box(v);
            Ok(EffectOutput::None)
          })
          .unwrap();
        for i in 0..200u64 {
          let d = root.provide(Arc::new(BenchDepSvc { v: i })).unwrap();
          dep_fiber.await_active().await.unwrap();
          d.dispose().await.unwrap();
          let _ = dep_fiber.settle().await;
        }
        dep_fiber.dispose().await.unwrap();
      });
    });
    results.push(("svc_reactive_dep_update", ns));
  }

  // 24. Context: extend_with + intercept + meta + resolve_intercept
  {
    let root = Context::new();
    let _d = root.provide(Arc::new(BenchSvc { v: 1 })).unwrap();
    let ns = median_ns(ROUNDS, 50_000, || {
      for i in 0..50_000u64 {
        let c = root.extend_with("k1", i).intercept::<BenchSvc>(10).intercept::<BenchSvc>(20);
        let m = c.meta::<u64>("k1").unwrap();
        let s = c.service::<BenchSvc>().unwrap();
        black_box((*m, s.resolve_intercept()));
      }
    });
    results.push(("ctx_extend_intercept_meta", ns));
  }

  // 25. Context: isolate + with_child_scope + clone
  {
    let root = Context::new();
    let r = RealmId::new();
    let ns = median_ns(ROUNDS, 50_000, || {
      for _ in 0..50_000u64 {
        let c = root.isolate::<BenchSvc>(Some(r)).with_child_scope();
        let c2 = c.clone();
        black_box(c2.realm_id(BenchSvc::NAME));
      }
    });
    results.push(("ctx_isolate_and_scope", ns));
  }

  // 26. Fiber: sync mount + await_active + dispose (200 fibers)
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 200, || {
      rt.block_on(async {
        let mut fibers = Vec::with_capacity(200);
        for i in 0..200u32 {
          fibers.push(root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("f-{i}"))).unwrap());
        }
        for f in &fibers {
          f.await_active().await.unwrap();
        }
        for f in fibers {
          f.dispose().await.unwrap();
        }
      });
    });
    results.push(("fiber_sync_mount_dispose", ns));
  }

  // 27. Fiber: plugin mount + await_active + dispose
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 200, || {
      rt.block_on(async {
        for i in 0..200u64 {
          let f = root.plugin_with(BenchPlugin, i).unwrap();
          f.await_active().await.unwrap();
          f.dispose().await.unwrap();
        }
      });
    });
    results.push(("fiber_plugin_lifecycle", ns));
  }

  // 28. Fiber: nested forks depth-16 mount + cascade dispose
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 100, || {
      rt.block_on(async {
        for _ in 0..100u32 {
          let top = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("top")).unwrap();
          let mut cur = top.ctx();
          for d in 0..15u32 {
            let f = cur.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("n-{d}"))).unwrap();
            cur = f.ctx();
          }
          top.dispose().await.unwrap();
        }
      });
    });
    results.push(("fiber_nested_forks_d16", ns));
  }

  // 29. Fiber: async component mount + async disposer cleanup
  {
    let root = Context::new();
    let ns = median_ns(ROUNDS, 200, || {
      rt.block_on(async {
        for _ in 0..200u32 {
          let f = root.use_component(Component::new_async(|_| async move { Ok(EffectOutput::async_fn(|| async { Ok(()) })) }).with_name("async-f")).unwrap();
          f.await_active().await.unwrap();
          f.dispose().await.unwrap();
        }
      });
    });
    results.push(("fiber_async_lifecycle", ns));
  }

  // 30. Fiber: effect cleanup chain (16 sync disposers per fiber)
  {
    let root = Context::new();
    let counter = Arc::new(AtomicU64::new(0));
    let ns = median_ns(ROUNDS, 200, || {
      rt.block_on(async {
        for _ in 0..200u32 {
          let c = Arc::clone(&counter);
          let f = root
            .use_component(
              Component::new(move |ctx| {
                for _ in 0..16 {
                  let c2 = Arc::clone(&c);
                  let _ = ctx.on_dispose(move || {
                    c2.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                  })?;
                }
                Ok(EffectOutput::None)
              })
              .with_name("eff-chain"),
            )
            .unwrap();
          f.dispose().await.unwrap();
        }
      });
    });
    black_box(counter.load(Ordering::Relaxed));
    results.push(("fiber_effect_cleanup_16", ns));
  }

  // 31. Reflect: Inject builder chain
  {
    let ns = median_ns(ROUNDS, 50_000, || {
      for _ in 0..50_000u32 {
        let inj = Inject::empty().require::<BenchSvc>().optional::<BenchDepSvc>().with_name("extra-a").optional_name("extra-b");
        black_box(inj.contains("extra-a"));
      }
    });
    results.push(("reflect_inject_builder", ns));
  }

  // 32. Utils: LruCache insert + get + eviction
  {
    let ns = median_ns(ROUNDS, 100_000, || {
      let mut lru = LruCache::with_capacity(64);
      for i in 0..100_000u64 {
        let k = i & 127;
        if lru.get(&k).is_none() {
          lru.insert(k, i);
        }
      }
      black_box(lru.len());
    });
    results.push(("utils_lru_cache_ops", ns));
  }

  eprintln!("\n=== R2 COMPREHENSIVE BENCHMARK MEDIANS (ns/op) ===");
  for (name, ns) in &results {
    eprintln!("  {name:<30} {ns:10.2} ns/op");
  }
}

struct BenchWildExactEv;
impl EventKey for BenchWildExactEv {
  const NAME: &'static str = "app/click";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct BenchWildOnlyEv;
impl EventKey for BenchWildOnlyEv {
  const NAME: &'static str = "app/hover";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

#[test]
#[ignore = "wildcard dispatch and O(1) disposal release benchmark harness"]
fn bench_wildcard_and_disposal() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  const ROUNDS: usize = 5;
  let mut results: Vec<(&'static str, f64, &'static str)> = Vec::new();

  // 1. Zero-wildcard exact emit
  {
    let root = Context::new();
    let _d = root
      .on_default::<BenchWildExactEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 500_000, || {
      for i in 0..500_000u64 {
        root.emit::<BenchWildExactEv>(&i).unwrap();
      }
    });
    results.push(("exact_emit_no_wildcard", ns, "ns/op"));
  }

  // 2. Exact emit with 1 unrelated wildcard
  {
    let root = Context::new();
    let _d = root
      .on_default::<BenchWildExactEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let _w = root.on_pattern_default("audit/**", |_| Ok(())).unwrap();
    let ns = median_ns(ROUNDS, 500_000, || {
      for i in 0..500_000u64 {
        root.emit::<BenchWildExactEv>(&i).unwrap();
      }
    });
    results.push(("exact_emit_unrelated_wild", ns, "ns/op"));
  }

  // 3. Exact emit with 1 matching wildcard
  {
    let root = Context::new();
    let _d = root
      .on_default::<BenchWildExactEv, _>(|v| {
        black_box(*v);
        Ok(())
      })
      .unwrap();
    let _w = root
      .on_pattern_default("app/*", |ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        root.emit::<BenchWildExactEv>(&i).unwrap();
      }
    });
    results.push(("exact_emit_matching_wild", ns, "ns/op"));
  }

  // 4. Wildcard-only 1-pattern emit
  {
    let root = Context::new();
    let _w = root
      .on_pattern_default("app/*", |ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        root.emit::<BenchWildOnlyEv>(&i).unwrap();
      }
    });
    results.push(("wild_only_1_pattern", ns, "ns/op"));
  }

  // 5. Wildcard-only 2-pattern emit
  {
    let root = Context::new();
    let _w1 = root
      .on_pattern_default("app/*", |ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    let _w2 = root
      .on_any_default(|ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    let ns = median_ns(ROUNDS, 200_000, || {
      for i in 0..200_000u64 {
        root.emit::<BenchWildOnlyEv>(&i).unwrap();
      }
    });
    results.push(("wild_only_2_patterns", ns, "ns/op"));
  }

  // 6. Plugin lifecycle latency (100 plugins registering a shared event listener, mount + dispose)
  {
    let ns = median_ns(ROUNDS, 1, || {
      rt.block_on(async {
        let root = Context::new();
        let mut fibers = Vec::with_capacity(100);
        for i in 0..100u32 {
          let f = root
            .use_component(
              Component::new(|ctx| {
                let _ = ctx.on_default::<BenchWildExactEv, _>(|v| {
                  black_box(*v);
                  Ok(())
                })?;
                Ok(EffectOutput::None)
              })
              .with_name(format!("plug-{i}")),
            )
            .unwrap();
          fibers.push(f);
        }
        for f in &fibers {
          f.await_active().await.unwrap();
        }
        for f in fibers {
          f.dispose().await.unwrap();
        }
      });
    });
    results.push(("plugin_lifecycle_100_shared", ns / 1_000_000.0, "ms"));
  }

  // 7. 500-fiber exact listener disposal (after warming snapshot)
  {
    let ns = median_ns(ROUNDS, 1, || {
      let root = Context::new();
      let mut disps = Vec::with_capacity(500);
      for _ in 0..500 {
        disps.push(root.on_default::<BenchWildExactEv, _>(|_| Ok(())).unwrap());
      }
      root.emit::<BenchWildExactEv>(&1).unwrap();
      let t = Instant::now();
      for d in disps {
        d.dispose_sync().unwrap();
      }
      black_box(t.elapsed());
    });
    results.push(("exact_500_setup_and_dispose", ns / 1_000_000.0, "ms"));
  }

  // 7b. 500-fiber exact disposal only
  {
    let mut samples = Vec::with_capacity(ROUNDS);
    for _ in 0..=ROUNDS {
      let root = Context::new();
      let mut disps = Vec::with_capacity(500);
      for _ in 0..500 {
        disps.push(root.on_default::<BenchWildExactEv, _>(|_| Ok(())).unwrap());
      }
      root.emit::<BenchWildExactEv>(&1).unwrap();
      let t = Instant::now();
      for d in disps {
        d.dispose_sync().unwrap();
      }
      samples.push(t.elapsed().as_nanos() as f64 / 1_000_000.0);
    }
    samples.remove(0);
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    results.push(("exact_500_dispose_only", samples[ROUNDS / 2], "ms"));
  }

  // 8. 500-fiber wildcard disposal only
  {
    let mut samples = Vec::with_capacity(ROUNDS);
    for _ in 0..=ROUNDS {
      let root = Context::new();
      let mut disps = Vec::with_capacity(500);
      for i in 0..500 {
        disps.push(root.on_pattern_default(format!("svc-{i}/*"), |_| Ok(())).unwrap());
      }
      root.emit::<BenchWildOnlyEv>(&1).unwrap();
      let t = Instant::now();
      for d in disps {
        d.dispose_sync().unwrap();
      }
      samples.push(t.elapsed().as_nanos() as f64 / 1_000_000.0);
    }
    samples.remove(0);
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    results.push(("wild_500_dispose_only", samples[ROUNDS / 2], "ms"));
  }

  // 9. 2,000 distinct wildcard registrations
  {
    let mut samples = Vec::with_capacity(ROUNDS);
    for _ in 0..=ROUNDS {
      let root = Context::new();
      let t = Instant::now();
      let mut disps = Vec::with_capacity(2_000);
      for i in 0..2_000 {
        disps.push(root.on_pattern_default(format!("ns-{i}/*"), |_| Ok(())).unwrap());
      }
      samples.push(t.elapsed().as_nanos() as f64 / 1_000_000.0);
      black_box(disps.len());
    }
    samples.remove(0);
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    results.push(("wild_2000_distinct_reg", samples[ROUNDS / 2], "ms"));
  }

  eprintln!("\n=== WILDCARD & DISPOSAL BENCHMARK MEDIANS ===");
  for (name, val, unit) in &results {
    eprintln!("  {name:<30} {val:10.3} {unit}");
  }
}
