use std::{
  hint::black_box,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  time::Instant,
};

use cordis_core::{AsyncCascadeMode, AsyncMode, Component, Context, CoreError, EffectOutput, EventOptions, Inject, MutAsyncMode, MutSyncMode, Plugin, RealmId, Service, SyncMode};

cordis_core::event_key!(BenchSyncEv => "r2/sync", u64);
cordis_core::event_key!(BenchBailEv => "r2/bail", SyncMode, u64, Option<u64>);
cordis_core::event_key!(BenchBailAsyncEv => "r2/bail-async", AsyncMode, u64, Option<u64>);
cordis_core::event_key!(BenchCollectEv => "r2/collect", SyncMode, u64, u64);
cordis_core::event_key!(BenchCollectAsyncEv => "r2/collect-async", AsyncMode, u64, u64);
cordis_core::event_key!(BenchMutSyncEv => "r2/mut-sync", MutSyncMode, u64);
cordis_core::event_key!(BenchAsyncEv => "r2/async", AsyncMode, u64);
cordis_core::event_key!(BenchMutAsyncEv => "r2/mut-async", MutAsyncMode, u64);
cordis_core::event_key!(BenchCascadeEv => "r2/cascade", AsyncCascadeMode, u64, u64);
cordis_core::event_key!(BenchWildExactEv => "app/click", u64);
cordis_core::event_key!(BenchWildOnlyEv => "app/hover", u64);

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
cordis_core::impl_service!(BenchDepSvc => "r2-dep-svc");
struct BenchPlugin;
impl Plugin for BenchPlugin {
  const NAME: &'static str = "r2-plugin";
  type Config = u64;
  fn apply(&self, _: Context, cfg: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    black_box(*cfg);
    Ok(EffectOutput::None)
  }
}

#[path = "../../../../tests/common_bench.rs"]
mod common_bench;
use common_bench::median_ns;

fn median_ms(rounds: usize, mut f: impl FnMut() -> f64) -> f64 {
  let mut samples: Vec<f64> = (0..=rounds).map(|_| f()).collect();
  samples.remove(0);
  samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
  samples[rounds / 2]
}

#[test]
#[ignore = "comprehensive round-2 release benchmark harness"]
fn bench_r2_comprehensive() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  const R: usize = 5;
  let mut res: Vec<(&'static str, f64)> = Vec::new();
  macro_rules! rec {
    ($name:expr, $iters:expr, $body:expr) => {
      res.push(($name, median_ns(R, $iters, $body)));
    };
  }
  let noop_sync = |v: &u64| {
    black_box(*v);
    Ok(())
  };

  {
    let r = Context::new();
    let _d = r.on_default::<BenchSyncEv, _>(noop_sync).unwrap();
    rec!("ev_emit_1_listener", 500_000, || for i in 0..500_000u64 {
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let r = Context::new();
    let _ds: Vec<_> = (0..50).map(|_| r.on_default::<BenchSyncEv, _>(noop_sync).unwrap()).collect();
    rec!("ev_emit_50_listeners", 20_000, || for i in 0..20_000u64 {
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let (r, last) = (Context::new(), Arc::new(AtomicU64::new(0)));
    let mut _ds = Vec::with_capacity(16);
    for p in [-20i32, -10, -5, 0, 5, 10, 20, 30] {
      let (l1, l2) = (Arc::clone(&last), Arc::clone(&last));
      _ds.push(
        r.on::<BenchSyncEv, _>(
          move |v| {
            l1.store(v.wrapping_add(p as u64), Ordering::Relaxed);
            Ok(())
          },
          EventOptions::priority(p),
        )
        .unwrap(),
      );
      _ds.push(
        r.on::<BenchSyncEv, _>(
          move |v| {
            l2.store(v.wrapping_add((p - 1) as u64), Ordering::Relaxed);
            Ok(())
          },
          EventOptions::priority(p).with_prepend(true),
        )
        .unwrap(),
      );
    }
    rec!("ev_emit_priority_16", 50_000, || for i in 0..50_000u64 {
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
    black_box(last.load(Ordering::Relaxed));
  }
  {
    let r = Context::new();
    let _d1 = r
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(1);
        Ok(())
      })
      .unwrap();
    let _d2 = r
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(2);
        Ok(())
      })
      .unwrap();
    let mut acc = 0u64;
    rec!("ev_emit_mut_2", 500_000, || for _ in 0..500_000u64 {
      r.emit_mut::<BenchMutSyncEv>(&mut acc).unwrap();
    });
    black_box(acc);
  }
  {
    macro_rules! reg_pad_topics {
      ($ctx:expr, $cb:expr, $($t:ident => $n:literal),+ $(,)?) => {{
        let mut _pad = Vec::new();
        $(
          cordis_core::event_key!($t => $n, u64);
          _pad.push($ctx.on_default::<$t, _>($cb).unwrap());
        )+
        _pad
      }};
    }
    let r = Context::new();
    let _d = r.on_default::<BenchSyncEv, _>(noop_sync).unwrap();
    let _m1 = r
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(1);
        Ok(())
      })
      .unwrap();
    let _m2 = r
      .on_mut_default::<BenchMutSyncEv, _>(|v, _| {
        *v = v.wrapping_add(2);
        Ok(())
      })
      .unwrap();
    let _pad = reg_pad_topics!(
      r,
      noop_sync,
      Pad00 => "pad/00", Pad01 => "pad/01", Pad02 => "pad/02", Pad03 => "pad/03", Pad04 => "pad/04", Pad05 => "pad/05", Pad06 => "pad/06", Pad07 => "pad/07",
      Pad08 => "pad/08", Pad09 => "pad/09", Pad10 => "pad/10", Pad11 => "pad/11", Pad12 => "pad/12", Pad13 => "pad/13", Pad14 => "pad/14", Pad15 => "pad/15",
      Pad16 => "pad/16", Pad17 => "pad/17", Pad18 => "pad/18", Pad19 => "pad/19", Pad20 => "pad/20", Pad21 => "pad/21", Pad22 => "pad/22", Pad23 => "pad/23",
      Pad24 => "pad/24", Pad25 => "pad/25", Pad26 => "pad/26", Pad27 => "pad/27", Pad28 => "pad/28", Pad29 => "pad/29", Pad30 => "pad/30", Pad31 => "pad/31",
      Pad32 => "pad/32", Pad33 => "pad/33", Pad34 => "pad/34", Pad35 => "pad/35", Pad36 => "pad/36", Pad37 => "pad/37", Pad38 => "pad/38", Pad39 => "pad/39",
      Pad40 => "pad/40", Pad41 => "pad/41", Pad42 => "pad/42", Pad43 => "pad/43", Pad44 => "pad/44", Pad45 => "pad/45", Pad46 => "pad/46", Pad47 => "pad/47",
      Pad48 => "pad/48", Pad49 => "pad/49", Pad50 => "pad/50", Pad51 => "pad/51", Pad52 => "pad/52", Pad53 => "pad/53", Pad54 => "pad/54", Pad55 => "pad/55",
      Pad56 => "pad/56", Pad57 => "pad/57", Pad58 => "pad/58", Pad59 => "pad/59", Pad60 => "pad/60", Pad61 => "pad/61", Pad62 => "pad/62", Pad63 => "pad/63",
      Pad64 => "pad/64", Pad65 => "pad/65", Pad66 => "pad/66", Pad67 => "pad/67", Pad68 => "pad/68", Pad69 => "pad/69", Pad70 => "pad/70", Pad71 => "pad/71"
    );
    rec!("ev_emit_shared_shard_1", 500_000, || for i in 0..500_000u64 {
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
    let mut acc = 0u64;
    rec!("ev_emit_mut_shared_shard_2", 500_000, || for _ in 0..500_000u64 {
      r.emit_mut::<BenchMutSyncEv>(&mut acc).unwrap();
    });
    black_box((acc, _pad.len()));
  }
  {
    let r = Context::new();
    let _ds = [
      r.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap(),
      r.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap(),
      r.on_default::<BenchBailEv, _>(|v| Ok(Some(*v + 1))).unwrap(),
      r.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap(),
      r.on_default::<BenchBailEv, _>(|_| Ok(None)).unwrap(),
    ];
    rec!("ev_bail_5_shortcircuit", 200_000, || for i in 0..200_000u64 {
      black_box(r.bail::<BenchBailEv, _>(&i).unwrap());
    });
  }
  {
    let (r, payload) = (Context::new(), Arc::new(42u64));
    let _ds: Vec<_> = (0..4)
      .map(|_| {
        r.on_async_default::<BenchAsyncEv, _, _>(|v| async move {
          black_box(*v);
          Ok(())
        })
        .unwrap()
      })
      .collect();
    rec!("ev_emit_async_serial_4", 30_000, || rt.block_on(async {
      for _ in 0..30_000u64 {
        r.emit_async::<BenchAsyncEv>(Arc::clone(&payload)).await.unwrap();
      }
    }));
  }
  {
    let (r, payload) = (Context::new(), Arc::new(42u64));
    let _ds: Vec<_> = (0..8)
      .map(|_| {
        r.on_async_default::<BenchAsyncEv, _, _>(|v| async move {
          black_box(*v);
          Ok(())
        })
        .unwrap()
      })
      .collect();
    rec!("ev_emit_async_parallel_8", 10_000, || rt.block_on(async {
      for _ in 0..10_000u64 {
        r.emit_async_parallel::<BenchAsyncEv>(Arc::clone(&payload), 4).await.unwrap();
      }
    }));
  }
  {
    let r = Context::new();
    let _d1 = r.on_mut_async_default::<BenchMutAsyncEv, _, _>(|v, c| async move { Ok((v.wrapping_add(1), c)) }).unwrap();
    let _d2 = r.on_mut_async_default::<BenchMutAsyncEv, _, _>(|v, c| async move { Ok((v.wrapping_add(2), c)) }).unwrap();
    let run = || {
      rt.block_on(async {
        let mut v = 0u64;
        for _ in 0..30_000u64 {
          v = r.emit_mut_async::<BenchMutAsyncEv>(v).await.unwrap().0;
        }
        black_box(v);
      })
    };
    rec!("ev_emit_mut_async_2", 30_000, run);
    r.on_pattern_default("r2/*", |_| Ok(())).unwrap().dispose_sync().unwrap();
    rec!("ev_emit_mut_async_post_wild", 30_000, run);
  }
  {
    let (r, payload) = (Context::new(), Arc::new(1u64));
    let _ds: Vec<_> = (0..3).map(|_| r.on_cascade_async_default::<BenchCascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await?.wrapping_add(*v)) })).unwrap()).collect();
    rec!("ev_cascade_async_3", 30_000, || rt.block_on(async {
      let mut sum = 0u64;
      for _ in 0..30_000u64 {
        sum = sum.wrapping_add(r.cascade_async::<BenchCascadeEv, _>(Arc::clone(&payload), || Box::pin(std::future::ready(Ok(1u64)))).await.unwrap());
      }
      black_box(sum);
    }));
  }
  {
    let r = Context::new();
    rec!("ev_once_reg_and_emit", 5_000, || for i in 0..5_000u64 {
      let _d = r.once_default::<BenchSyncEv, _>(noop_sync).unwrap();
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let r = Context::new();
    let _d1 = r.on_default::<BenchSyncEv, _>(noop_sync).unwrap();
    let _d2 = r
      .on_pattern_default("r2/*", |ev| {
        black_box(ev.name);
        Ok(())
      })
      .unwrap();
    rec!("ev_wildcard_prefix_emit", 200_000, || for i in 0..200_000u64 {
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let r = Context::new();
    let _dw: Vec<_> = (0..200u32).map(|i| r.on_pattern_default(format!("other-{i}/*"), |_| Ok(())).unwrap()).collect();
    let _dh = r.on_default::<BenchSyncEv, _>(noop_sync).unwrap();
    rec!("ev_wildcard_churn_200", 500, || for i in 0..500u64 {
      let dw = r.on_pattern_default("r2/*", |_| Ok(())).unwrap();
      r.emit::<BenchSyncEv>(&i).unwrap();
      dw.dispose_sync().unwrap();
      r.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let r = Context::new();
    let child = r.with_child_scope();
    let _d1 = child.on_default::<BenchSyncEv, _>(noop_sync).unwrap();
    let _d2 = r.on::<BenchSyncEv, _>(noop_sync, EventOptions::global()).unwrap();
    rec!("ev_scoped_emit_child", 200_000, || for i in 0..200_000u64 {
      child.emit::<BenchSyncEv>(&i).unwrap();
    });
  }
  {
    let r = Context::new();
    rec!("ev_reg_and_dispose", 10_000, || for _ in 0..10_000u32 {
      r.on_default::<BenchSyncEv, _>(|_| Ok(())).unwrap().dispose_sync().unwrap();
    });
  }
  {
    let r = Context::new();
    let _ds: Vec<_> = (0..4).map(|_| r.on_default::<BenchSyncEv, _>(noop_sync).unwrap()).collect();
    rec!("ev_traced_emit_4", 20_000, || for i in 0..20_000u64 {
      black_box(r.emit_traced::<BenchSyncEv>(&i).called.len());
    });
  }
  {
    let (root, iso64, leaf) = rt.block_on(async {
      let root = Context::new();
      for i in 0..63u32 {
        let _ = root.provide_named(format!("filler-{i}"), Arc::new(i));
      }
      let _d = root.provide(Arc::new(BenchSvc { v: 7 })).unwrap();
      let iso64 = (0..63u32).fold(root.clone(), |c, i| c.isolate_named(format!("iso-filler-{i}"), Some(RealmId::new()))).isolate::<BenchSvc>(Some(RealmId::new()));
      let _d_iso = iso64.provide(Arc::new(BenchSvc { v: 64 })).unwrap();
      let mut leaf = root.clone();
      for depth in 0..32 {
        let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("Depth{depth}"));
        if depth == 31 {
          comp = comp.with_inject([BenchSvc::NAME]);
        }
        let f = leaf.use_component(comp).unwrap();
        f.await_active().await.unwrap();
        leaf = root.fiber_context(&f).unwrap();
      }
      (root, iso64, leaf)
    });
    rec!("svc_with_service_root", 500_000, || for _ in 0..500_000u64 {
      black_box(root.with_service::<BenchSvc, _>(|s| s.v).unwrap());
    });
    rec!("svc_with_service_child_d32", 500_000, || for _ in 0..500_000u64 {
      black_box(leaf.with_service::<BenchSvc, _>(|s| s.v).unwrap());
    });
    rec!("svc_with_service_iso64", 500_000, || for _ in 0..500_000u64 {
      black_box(iso64.with_service::<BenchSvc, _>(|s| s.v).unwrap());
    });
    rec!("svc_get_owned_root", 500_000, || for _ in 0..500_000u64 {
      black_box(root.service::<BenchSvc>().unwrap().v);
    });
    rec!("svc_with_service_named", 500_000, || for _ in 0..500_000u64 {
      black_box(root.with_service_named::<u32, _>("filler-17", |v| *v).unwrap());
    });
  }
  {
    let r = Context::new();
    rec!("svc_bulk_provide_set_dispose", 256, || rt.block_on(async {
      let ds: Vec<_> = (0..256u32).map(|i| r.provide_named(format!("bulk-{i}"), Arc::new(i)).unwrap()).collect();
      for i in 0..256u32 {
        r.set_named(format!("bulk-{i}"), Arc::new(i + 1)).unwrap();
      }
      for d in ds {
        d.dispose().await.unwrap();
      }
    }));
  }
  {
    rec!("svc_reactive_dep_update", 200, || rt.block_on(async {
      let r = Context::new();
      let f = r
        .inject(Inject::of::<BenchDepSvc>(), |ctx| {
          black_box(ctx.with_service::<BenchDepSvc, _>(|s| s.v)?);
          Ok(EffectOutput::None)
        })
        .unwrap();
      for i in 0..200u64 {
        let d = r.provide(Arc::new(BenchDepSvc { v: i })).unwrap();
        f.await_active().await.unwrap();
        d.dispose().await.unwrap();
        let _ = f.settle().await;
      }
      f.dispose().await.unwrap();
    }));
  }
  {
    let r = Context::new();
    let _d = r.provide(Arc::new(BenchSvc { v: 1 })).unwrap();
    rec!("ctx_extend_intercept_meta", 50_000, || for i in 0..50_000u64 {
      let c = r.extend_with("k1", i).intercept::<BenchSvc>(10).intercept::<BenchSvc>(20);
      black_box((*c.meta::<u64>("k1").unwrap(), c.service::<BenchSvc>().unwrap().resolve_intercept()));
    });
  }
  {
    let (r, realm) = (Context::new(), RealmId::new());
    rec!("ctx_isolate_and_scope", 50_000, || for _ in 0..50_000u64 {
      let c = r.isolate::<BenchSvc>(Some(realm)).with_child_scope();
      black_box(c.clone().realm_id(BenchSvc::NAME));
    });
  }
  {
    let r = Context::new();
    rec!("fiber_sync_mount_dispose", 200, || rt.block_on(async {
      let fs: Vec<_> = (0..200u32).map(|i| r.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("f-{i}"))).unwrap()).collect();
      for f in &fs {
        f.await_active().await.unwrap();
      }
      for f in fs {
        f.dispose().await.unwrap();
      }
    }));
  }
  {
    let r = Context::new();
    rec!("fiber_plugin_lifecycle", 200, || rt.block_on(async {
      for i in 0..200u64 {
        let f = r.plugin_with(BenchPlugin, i).unwrap();
        f.await_active().await.unwrap();
        f.dispose().await.unwrap();
      }
    }));
  }
  {
    let r = Context::new();
    rec!("fiber_nested_forks_d16", 100, || rt.block_on(async {
      for _ in 0..100u32 {
        let top = r.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("top")).unwrap();
        let mut cur = r.fiber_context(&top).unwrap();
        for d in 0..15u32 {
          let next = cur.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("n-{d}"))).unwrap();
          cur = r.fiber_context(&next).unwrap();
        }
        top.dispose().await.unwrap();
      }
    }));
  }
  {
    let r = Context::new();
    rec!("fiber_async_lifecycle", 200, || rt.block_on(async {
      for _ in 0..200u32 {
        let f = r.use_component(Component::new_async(|_| async move { Ok(EffectOutput::async_fn(|| async { Ok(()) })) }).with_name("async-f")).unwrap();
        f.await_active().await.unwrap();
        f.dispose().await.unwrap();
      }
    }));
  }
  {
    let (r, counter) = (Context::new(), Arc::new(AtomicU64::new(0)));
    rec!("fiber_effect_cleanup_16", 200, || rt.block_on(async {
      for _ in 0..200u32 {
        let c = Arc::clone(&counter);
        let f = r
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
    }));
    black_box(counter.load(Ordering::Relaxed));
  }
  rec!("reflect_inject_builder", 50_000, || for _ in 0..50_000u32 {
    black_box(Inject::empty().require::<BenchSvc>().optional::<BenchDepSvc>().with_name("extra-a").optional_name("extra-b").contains("extra-a"));
  });

  eprintln!("\n=== R2 COMPREHENSIVE BENCHMARK MEDIANS (ns/op) ===");
  for (name, ns) in &res {
    eprintln!("  {name:<30} {ns:10.2} ns/op");
  }
}

#[test]
#[ignore = "wildcard dispatch and O(1) disposal release benchmark harness"]
fn bench_wildcard_and_disposal() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  const R: usize = 5;
  let mut res: Vec<(&'static str, f64, &'static str)> = Vec::new();
  let noop_sync = |v: &u64| {
    black_box(*v);
    Ok(())
  };
  let noop_wild = |ev: &cordis_core::WildcardEvent<'_>| {
    black_box(ev.name);
    Ok(())
  };

  {
    let r = Context::new();
    let _d = r.on_default::<BenchWildExactEv, _>(noop_sync).unwrap();
    res.push((
      "exact_emit_no_wildcard",
      median_ns(R, 500_000, || {
        for i in 0..500_000u64 {
          r.emit::<BenchWildExactEv>(&i).unwrap();
        }
      }),
      "ns/op",
    ));
  }
  {
    let r = Context::new();
    let _d = r.on_default::<BenchWildExactEv, _>(noop_sync).unwrap();
    let _w = r.on_pattern_default("audit/**", |_| Ok(())).unwrap();
    res.push((
      "exact_emit_unrelated_wild",
      median_ns(R, 500_000, || {
        for i in 0..500_000u64 {
          r.emit::<BenchWildExactEv>(&i).unwrap();
        }
      }),
      "ns/op",
    ));
  }
  {
    let r = Context::new();
    let _d = r.on_default::<BenchWildExactEv, _>(noop_sync).unwrap();
    let _w = r.on_pattern_default("app/*", noop_wild).unwrap();
    res.push((
      "exact_emit_matching_wild",
      median_ns(R, 200_000, || {
        for i in 0..200_000u64 {
          r.emit::<BenchWildExactEv>(&i).unwrap();
        }
      }),
      "ns/op",
    ));
  }
  {
    let r = Context::new();
    let _w = r.on_pattern_default("app/*", noop_wild).unwrap();
    res.push((
      "wild_only_1_pattern",
      median_ns(R, 200_000, || {
        for i in 0..200_000u64 {
          r.emit::<BenchWildOnlyEv>(&i).unwrap();
        }
      }),
      "ns/op",
    ));
  }
  {
    let r = Context::new();
    let _w1 = r.on_pattern_default("app/*", noop_wild).unwrap();
    let _w2 = r.on_any_default(noop_wild).unwrap();
    res.push((
      "wild_only_2_patterns",
      median_ns(R, 200_000, || {
        for i in 0..200_000u64 {
          r.emit::<BenchWildOnlyEv>(&i).unwrap();
        }
      }),
      "ns/op",
    ));
  }

  res.push((
    "plugin_lifecycle_100_shared",
    median_ns(R, 1, || {
      rt.block_on(async {
        let r = Context::new();
        let fs: Vec<_> = (0..100u32)
          .map(|i| {
            r.use_component(
              Component::new(move |ctx| {
                let _ = ctx.on_default::<BenchWildExactEv, _>(noop_sync)?;
                Ok(EffectOutput::None)
              })
              .with_name(format!("plug-{i}")),
            )
            .unwrap()
          })
          .collect();
        for f in &fs {
          f.await_active().await.unwrap();
        }
        for f in fs {
          f.dispose().await.unwrap();
        }
      })
    }) / 1_000_000.0,
    "ms",
  ));

  res.push((
    "exact_500_setup_and_dispose",
    median_ns(R, 1, || {
      let r = Context::new();
      let ds: Vec<_> = (0..500).map(|_| r.on_default::<BenchWildExactEv, _>(|_| Ok(())).unwrap()).collect();
      r.emit::<BenchWildExactEv>(&1).unwrap();
      let t = Instant::now();
      for d in ds {
        d.dispose_sync().unwrap();
      }
      black_box(t.elapsed());
    }) / 1_000_000.0,
    "ms",
  ));

  res.push((
    "exact_500_dispose_only",
    median_ms(R, || {
      let r = Context::new();
      let ds: Vec<_> = (0..500).map(|_| r.on_default::<BenchWildExactEv, _>(|_| Ok(())).unwrap()).collect();
      r.emit::<BenchWildExactEv>(&1).unwrap();
      let t = Instant::now();
      for d in ds {
        d.dispose_sync().unwrap();
      }
      t.elapsed().as_nanos() as f64 / 1_000_000.0
    }),
    "ms",
  ));

  res.push((
    "wild_500_dispose_only",
    median_ms(R, || {
      let r = Context::new();
      let ds: Vec<_> = (0..500).map(|i| r.on_pattern_default(format!("svc-{i}/*"), |_| Ok(())).unwrap()).collect();
      r.emit::<BenchWildOnlyEv>(&1).unwrap();
      let t = Instant::now();
      for d in ds {
        d.dispose_sync().unwrap();
      }
      t.elapsed().as_nanos() as f64 / 1_000_000.0
    }),
    "ms",
  ));

  res.push((
    "wild_2000_distinct_reg",
    median_ms(R, || {
      let r = Context::new();
      let t = Instant::now();
      let ds: Vec<_> = (0..2_000).map(|i| r.on_pattern_default(format!("ns-{i}/*"), |_| Ok(())).unwrap()).collect();
      let ms = t.elapsed().as_nanos() as f64 / 1_000_000.0;
      black_box(ds.len());
      ms
    }),
    "ms",
  ));

  eprintln!("\n=== WILDCARD & DISPOSAL BENCHMARK MEDIANS ===");
  for (name, val, unit) in &res {
    eprintln!("  {name:<30} {val:10.3} {unit}");
  }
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

#[test]
#[ignore = "bail and collect dispatch release benchmark harness"]
fn bench_bail_and_collect() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  const R: usize = 9;
  let mut res: Vec<(String, f64, f64)> = Vec::new();

  for &n in &[1usize, 4, 16] {
    let iters_sync = match n {
      1 => 200_000u64,
      4 => 100_000,
      _ => 30_000,
    };
    let iters_async = match n {
      1 => 40_000u64,
      4 => 20_000,
      _ => 5_000,
    };

    {
      let r = Context::new();
      let mut _ds = Vec::with_capacity(n);
      for idx in 0..n {
        let is_last = idx + 1 == n;
        _ds.push(r.on_default::<BenchBailEv, _>(move |v| Ok(is_last.then(|| v.wrapping_add(1)))).unwrap());
      }
      let (med, p99) = bench_med_p99(R, iters_sync, || {
        for i in 0..iters_sync {
          black_box(r.bail::<BenchBailEv, _>(&i).unwrap());
        }
      });
      res.push((format!("bail_{n}"), med, p99));
    }

    {
      let (r, payload) = (Context::new(), Arc::new(42u64));
      let mut _ds = Vec::with_capacity(n);
      for idx in 0..n {
        let is_last = idx + 1 == n;
        _ds.push(r.on_async_default::<BenchBailAsyncEv, _, _>(move |v| async move { Ok(is_last.then(|| v.wrapping_add(1))) }).unwrap());
      }
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.bail_async::<BenchBailAsyncEv, _>(Arc::clone(&payload)).await.unwrap());
          }
        });
      });
      res.push((format!("bail_async_{n}"), med, p99));
    }

    {
      let r = Context::new();
      let _ds: Vec<_> = (0..n).map(|idx| r.on_default::<BenchCollectEv, _>(move |v| Ok(v.wrapping_add(idx as u64))).unwrap()).collect();
      let (med, p99) = bench_med_p99(R, iters_sync, || {
        for i in 0..iters_sync {
          black_box(r.emit_collect::<BenchCollectEv>(&i).unwrap());
        }
      });
      res.push((format!("emit_collect_{n}"), med, p99));
    }

    {
      let (r, payload) = (Context::new(), Arc::new(42u64));
      let _ds: Vec<_> = (0..n).map(|idx| r.on_async_default::<BenchCollectAsyncEv, _, _>(move |v| async move { Ok(v.wrapping_add(idx as u64)) }).unwrap()).collect();
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.serial_collect::<BenchCollectAsyncEv>(Arc::clone(&payload)).await.unwrap());
          }
        });
      });
      res.push((format!("serial_collect_{n}"), med, p99));
      let (med, p99) = bench_med_p99(R, iters_async, || {
        rt.block_on(async {
          for _ in 0..iters_async {
            black_box(r.parallel_collect::<BenchCollectAsyncEv>(Arc::clone(&payload), 4).await.unwrap());
          }
        });
      });
      res.push((format!("parallel_collect_{n}"), med, p99));
    }
  }

  eprintln!("\n=== BAIL & COLLECT BENCHMARK (ns/op) ===");
  for (name, med, p99) in &res {
    eprintln!("  {name:<24} med={med:10.2}  p99={p99:10.2} ns/op");
  }
}
