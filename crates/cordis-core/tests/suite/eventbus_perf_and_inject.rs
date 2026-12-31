use std::{
  sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  thread,
};

use cordis_core::{AsyncCascadeMode, AsyncMode, CachePadded, Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Inject, MutAsyncMode, Service, SyncMode, event_key};

use crate::common::{DropCounter, YieldOnce};

event_key!(TlsReentA => "perf-test/tls-reent-a", u64);
event_key!(TlsReentB => "perf-test/tls-reent-b", u64);
event_key!(AsyncUnitEv => "perf-test/async-unit", AsyncMode, u64);
event_key!(AsyncTypedEv => "perf-test/async-typed", AsyncMode, u64, u64);
event_key!(AsyncBailEv => "perf-test/async-bail", AsyncMode, u64, Option<u64>);
event_key!(AsyncMutEv => "perf-test/async-mut", MutAsyncMode, u64);
event_key!(AsyncCascadeEv => "perf-test/async-cascade", AsyncCascadeMode, u64, u64);
event_key!(WildSyncA => "wildtest/a", u64);
event_key!(WildSyncB => "wildtest/b", u64);
event_key!(WildAsyncA => "wildtest/async-a", AsyncMode, u64);
event_key!(MonoZstEv => "perf-test/mono-zst", u64);
event_key!(MonoCapEv => "perf-test/mono-cap", u64);

struct SvcAlpha;
impl Service for SvcAlpha {
  const NAME: &'static str = "inject_merge.alpha";
  type Metadata = &'static str;
}

struct SvcBeta;
impl Service for SvcBeta {
  const NAME: &'static str = "inject_merge.beta";
  type Metadata = &'static str;
}

struct SvcGamma;
impl Service for SvcGamma {
  const NAME: &'static str = "inject_merge.gamma";
  type Metadata = &'static str;
}

#[test]
fn cache_padded_target_alignment() {
  #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64"))]
  assert_eq!(std::mem::align_of::<CachePadded<u8>>(), 128);
  #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64")))]
  assert_eq!(std::mem::align_of::<CachePadded<u8>>(), 64);
}

#[test]
fn tls_cache_reentrant_emit_wildcard_invalidation_and_drop_release() {
  let ctx = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let c_inner = ctx.clone();
  let h_inner = Arc::clone(&hits);
  let _da = ctx
    .on_default::<TlsReentA, _>(move |v| {
      h_inner.fetch_add(1, Ordering::SeqCst);
      if *v > 0 {
        c_inner.emit::<TlsReentA>(&(*v - 1)).map_err(|e| CoreError::custom(e.to_string()))?;
        c_inner.emit::<TlsReentB>(v).map_err(|e| CoreError::custom(e.to_string()))?;
      }
      Ok(())
    })
    .unwrap();
  let h_b = Arc::clone(&hits);
  let _db = ctx
    .on_default::<TlsReentB, _>(move |_| {
      h_b.fetch_add(10, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  ctx.emit::<TlsReentA>(&3).unwrap();
  // 4 calls to A (3, 2, 1, 0) + 3 calls to B (3, 2, 1) = 4 + 30 = 34.
  assert_eq!(hits.load(Ordering::SeqCst), 34);

  // Wildcard invalidation cleanup.
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let wh = Arc::clone(&wild_hits);
  let dw = ctx
    .on_pattern_default("perf-test/*", move |_| {
      wh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  ctx.emit::<TlsReentB>(&1).unwrap();
  assert_eq!(wild_hits.load(Ordering::SeqCst), 1);
  dw.dispose_sync().unwrap();
  ctx.emit::<TlsReentB>(&1).unwrap();
  assert_eq!(wild_hits.load(Ordering::SeqCst), 1);

  // Drop release: verify TLS cache does not leak a dropped bus's listener captures once overwritten.
  let dropped = Arc::new(AtomicUsize::new(0));
  {
    let temp = Context::new();
    let dc = DropCounter(Arc::clone(&dropped));
    let _d = temp
      .on_default::<TlsReentA, _>(move |_| {
        let _keep = &dc;
        Ok(())
      })
      .unwrap();
    temp.emit::<TlsReentA>(&0).unwrap();
  }
  // Emit on `ctx` on the same thread to overwrite the TLS slot and drop any stale Arc<HookSnap>.
  ctx.emit::<TlsReentA>(&0).unwrap();
  assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn tls_cache_concurrent_disposal_during_sync_emit() {
  let ctx = Context::new();
  let _anchor = ctx.on_default::<TlsReentA, _>(|_| Ok(())).unwrap();
  let barrier = Arc::new(Barrier::new(3));
  let stop = Arc::new(AtomicBool::new(false));

  let mut emitters = Vec::new();
  for _ in 0..2 {
    let c = ctx.clone();
    let b = Arc::clone(&barrier);
    let s = Arc::clone(&stop);
    emitters.push(thread::spawn(move || {
      b.wait();
      for i in 0..5_000u64 {
        c.emit::<TlsReentA>(&i).unwrap();
        if s.load(Ordering::Relaxed) {
          break;
        }
      }
    }));
  }

  let c_churn = ctx.clone();
  let b_churn = Arc::clone(&barrier);
  let churner = thread::spawn(move || {
    b_churn.wait();
    for _ in 0..200 {
      let d = c_churn.on_default::<TlsReentA, _>(|_| Ok(())).unwrap();
      d.dispose_sync().unwrap();
    }
  });

  churner.join().unwrap();
  stop.store(true, Ordering::Relaxed);
  for h in emitters {
    h.join().unwrap();
  }
}

#[tokio::test]
async fn async_dispatch_single_box_ready_pending_and_panics() {
  let ctx = Context::new();
  let polls = Arc::new(AtomicUsize::new(0));
  let p1 = Arc::clone(&polls);
  let p2 = Arc::clone(&polls);

  // 1 listener: Ready + Pending
  let d1 = ctx
    .on_async_default::<AsyncUnitEv, _, _>(move |v| {
      let p = Arc::clone(&p1);
      let val = *v;
      async move { if val == 0 { Ok(()) } else { YieldOnce::new(p, |_| Ok(())).await } }
    })
    .unwrap();
  ctx.emit_async::<AsyncUnitEv>(Arc::new(0)).await.unwrap();
  ctx.emit_async::<AsyncUnitEv>(Arc::new(1)).await.unwrap();
  ctx.emit_async_parallel::<AsyncUnitEv>(Arc::new(0), 2).await.unwrap();
  ctx.emit_async_parallel::<AsyncUnitEv>(Arc::new(1), 2).await.unwrap();
  assert_eq!(polls.load(Ordering::SeqCst), 4);

  // 2 listeners (FastSlice::Two in emit_async & emit_async_parallel) with async panic after Pending
  let d2 = ctx
    .on_async_default::<AsyncUnitEv, _, _>(move |v| {
      let p = Arc::clone(&p2);
      let val = *v;
      async move { if val == 99 { YieldOnce::new(p, |_| -> Result<(), CoreError> { panic!("async-boom-after-pending") }).await } else { Ok(()) } }
    })
    .unwrap();

  let err_seq = ctx.emit_async::<AsyncUnitEv>(Arc::new(99)).await.unwrap_err();
  assert!(err_seq.to_string().contains("async-boom-after-pending"), "unexpected: {err_seq}");
  let err_par = ctx.emit_async_parallel::<AsyncUnitEv>(Arc::new(99), 2).await.unwrap_err();
  assert!(err_par.to_string().contains("async-boom-after-pending"), "unexpected: {err_par}");
  let err_par1 = ctx.emit_async_parallel::<AsyncUnitEv>(Arc::new(99), 1).await.unwrap_err();
  assert!(err_par1.to_string().contains("async-boom-after-pending"), "unexpected: {err_par1}");

  d1.dispose().await.unwrap();
  d2.dispose().await.unwrap();
}

#[tokio::test]
async fn async_collect_unit_and_typed_lazy_concurrency_and_bail() {
  // Unit parallel_collect respects concurrency limit (lazy start)
  let ctx = Context::new();
  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let mut disps = Vec::new();
  for _ in 0..6 {
    let cur = Arc::clone(&in_flight);
    let max = Arc::clone(&max_in_flight);
    let polls = Arc::new(AtomicUsize::new(0));
    disps.push(
      ctx
        .on_async_default::<AsyncUnitEv, _, _>(move |_| {
          let cur = Arc::clone(&cur);
          let max = Arc::clone(&max);
          let polls = Arc::clone(&polls);
          async move {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            max.fetch_max(now, Ordering::SeqCst);
            let res = YieldOnce::new(polls, |_| Ok(())).await;
            cur.fetch_sub(1, Ordering::SeqCst);
            res
          }
        })
        .unwrap(),
    );
  }
  let unit_out = ctx.parallel_collect::<AsyncUnitEv>(Arc::new(1), 2).await.unwrap();
  assert_eq!(unit_out.len(), 6);
  assert!(max_in_flight.load(Ordering::SeqCst) <= 2, "concurrency exceeded limit: {}", max_in_flight.load(Ordering::SeqCst));
  for d in disps {
    d.dispose().await.unwrap();
  }

  // Typed serial_collect & parallel_collect with mix of Ready and Pending
  let mut tdisps = Vec::new();
  for idx in 0..4u64 {
    let polls = Arc::new(AtomicUsize::new(0));
    tdisps.push(
      ctx
        .on_async_default::<AsyncTypedEv, _, _>(move |v| {
          let p = Arc::clone(&polls);
          let base = *v;
          async move { if idx % 2 == 0 { Ok(base + idx) } else { YieldOnce::new(p, move |_| Ok(base + idx)).await } }
        })
        .unwrap(),
    );
  }
  assert_eq!(ctx.serial_collect::<AsyncTypedEv>(Arc::new(10)).await.unwrap(), vec![10, 11, 12, 13]);
  assert_eq!(ctx.parallel_collect::<AsyncTypedEv>(Arc::new(20), 2).await.unwrap(), vec![20, 21, 22, 23]);
  for d in tdisps {
    d.dispose().await.unwrap();
  }

  // bail_async with Pending short-circuit and panic after Pending
  let polls = Arc::new(AtomicUsize::new(0));
  let _b1 = ctx
    .on_async_default::<AsyncBailEv, _, _>(move |v| {
      let p = Arc::clone(&polls);
      let val = *v;
      async move {
        if val == 7 {
          YieldOnce::new(p, |_| Ok(Some(77))).await
        } else if val == 8 {
          YieldOnce::new(p, |_| -> Result<Option<u64>, CoreError> { panic!("bail-async-panic") }).await
        } else {
          Ok(None)
        }
      }
    })
    .unwrap();
  let _b2 = ctx.on_async_default::<AsyncBailEv, _, _>(|v| async move { Ok(Some(*v + 1)) }).unwrap();
  assert_eq!(ctx.bail_async::<AsyncBailEv, _>(Arc::new(7)).await.unwrap(), Some(77));
  assert_eq!(ctx.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.unwrap(), Some(2));
  let berr = ctx.bail_async::<AsyncBailEv, _>(Arc::new(8)).await.unwrap_err();
  assert!(berr.to_string().contains("bail-async-panic"), "unexpected: {berr}");

  // emit_mut_async with Pending + panic
  let mp = Arc::new(AtomicUsize::new(0));
  let _m1 = ctx
    .on_mut_async_default::<AsyncMutEv, _, _>(move |v, ctrl| {
      let p = Arc::clone(&mp);
      async move { if v == 100 { YieldOnce::new(p, |_| -> Result<(u64, _), CoreError> { panic!("mut-async-panic") }).await } else { YieldOnce::new(p, move |_| Ok((v + 5, ctrl))).await } }
    })
    .unwrap();
  let _m2 = ctx.on_mut_async_default::<AsyncMutEv, _, _>(|v, ctrl| async move { Ok((v * 2, ctrl)) }).unwrap();
  assert_eq!(ctx.emit_mut_async::<AsyncMutEv>(3).await.unwrap(), (16, false));
  let merr = ctx.emit_mut_async::<AsyncMutEv>(100).await.unwrap_err();
  assert!(merr.to_string().contains("mut-async-panic"), "unexpected: {merr}");
}

#[tokio::test]
async fn cascade_async_multilayer_duplicate_next_and_panics() {
  let ctx = Context::new();
  let mut disps = Vec::new();
  for i in 0..4u64 {
    disps.push(
      ctx
        .on_cascade_async_default::<AsyncCascadeEv, _>(move |v, next| {
          Box::pin(async move {
            if *v == 999 && i == 1 {
              let _ = next().await?;
              return next().await;
            }
            if *v == 888 && i == 2 {
              panic!("cascade-layer-panic");
            }
            let r = next().await?;
            Ok(r + *v + i)
          })
        })
        .unwrap(),
    );
  }
  // Normal 4-layer cascade: inner(10) + (1+3) + (1+2) + (1+1) + (1+0) = 20
  let ok = ctx.cascade_async::<AsyncCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(10)))).await.unwrap();
  assert_eq!(ok, 20);

  // Duplicate next() detection
  let dup = ctx.cascade_async::<AsyncCascadeEv, _>(Arc::new(999), || Box::pin(std::future::ready(Ok(10)))).await.unwrap_err();
  assert!(dup.to_string().contains("next() called multiple times"), "unexpected: {dup}");

  // Layer panic recovery
  let lpanic = ctx.cascade_async::<AsyncCascadeEv, _>(Arc::new(888), || Box::pin(std::future::ready(Ok(10)))).await.unwrap_err();
  assert!(lpanic.to_string().contains("cascade-layer-panic"), "unexpected: {lpanic}");

  // Sync panic in inner closure
  let ipanic = ctx.cascade_async::<AsyncCascadeEv, _>(Arc::new(1), || panic!("cascade-inner-sync-panic")).await.unwrap_err();
  assert!(ipanic.to_string().contains("cascade-inner-sync-panic"), "unexpected: {ipanic}");

  for d in disps {
    d.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn wildcard_lockfree_reentrant_miss_nested_reg_fifo_and_snap_sync_preservation() {
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));

  // Re-entrant wildcard cache miss + nested wildcard registration inside callback (would deadlock under RwLock)
  let c1 = ctx.clone();
  let s1 = Arc::clone(&seen);
  let nested_disp = Arc::new(Mutex::new(None));
  let nd = Arc::clone(&nested_disp);
  let _dw = ctx
    .on_pattern_default("wildtest/*", move |ev| {
      s1.lock().unwrap().push(ev.name.to_owned());
      if ev.name == "wildtest/a" {
        let mut guard = nd.lock().unwrap();
        if guard.is_none() {
          let s2 = Arc::clone(&s1);
          *guard = Some(
            c1.on_pattern_default("**", move |e| {
              s2.lock().unwrap().push(format!("nested:{}", e.name));
              Ok(())
            })
            .unwrap(),
          );
        }
        drop(guard);
        c1.emit::<WildSyncB>(&2).map_err(|e| CoreError::custom(e.to_string()))?;
      }
      Ok(())
    })
    .unwrap();

  ctx.emit::<WildSyncA>(&1).unwrap();
  {
    let log = seen.lock().unwrap();
    assert!(log.contains(&"wildtest/a".to_owned()));
    assert!(log.contains(&"wildtest/b".to_owned()));
    assert!(log.contains(&"nested:wildtest/b".to_owned()));
  }
  if let Some(d) = nested_disp.lock().unwrap().take() {
    d.dispose_sync().unwrap();
  }

  // WildSnapCache sync fast state preserved across async wildcard refreshes
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&exact_hits);
  let _de = ctx
    .on_default::<WildSyncB, _>(move |_| {
      eh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _dwa = ctx.on_pattern_async_default("wildtest/*", |_| async { Ok(()) }).unwrap();
  // Trigger async refresh then sync emit on the same topic
  ctx.emit_async::<WildAsyncA>(Arc::new(1)).await.unwrap();
  ctx.emit::<WildSyncB>(&42).unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 1);

  // Multi-thread concurrent hit/miss contention + FIFO eviction (>64 distinct topics)
  macro_rules! emit_fifo_topics {
    ($ctx:expr, $($idx:literal),+ $(,)?) => {
      $(
        {
          struct FifoEv;
          impl EventKey for FifoEv {
            const NAME: &'static str = concat!("fifo/topic-", stringify!($idx));
            type Payload = u64;
            type Mode = SyncMode;
            type Output = ();
          }
          $ctx.emit::<FifoEv>(&$idx).unwrap();
        }
      )+
    };
  }
  let mt_ctx = Context::new();
  let mt_hits = Arc::new(AtomicUsize::new(0));
  let mh = Arc::clone(&mt_hits);
  let _mw = mt_ctx
    .on_pattern_default("fifo/*", move |_| {
      mh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4usize {
    let c = mt_ctx.clone();
    let b = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      b.wait();
      for _ in 0..3 {
        emit_fifo_topics!(
          c, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
          49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69
        );
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(mt_hits.load(Ordering::SeqCst), 4 * 3 * 70);
}

#[test]
fn mono_sync_batch_zst_and_capturing_panic_recovery_and_mid_emit_disposal() {
  let ctx = Context::new();
  // ZST closures (0-byte)
  let _z1 = ctx.on_default::<MonoZstEv, _>(|v| if *v == 1 { panic!("zst-panic") } else { Ok(()) }).unwrap();
  let _z2 = ctx.on_default::<MonoZstEv, _>(|_| Ok(())).unwrap();
  ctx.emit::<MonoZstEv>(&0).unwrap();
  let zerr = ctx.emit::<MonoZstEv>(&1).unwrap_err();
  assert!(zerr.to_string().contains("zst-panic"), "unexpected: {zerr}");

  // Capturing closures with mid-emit disposal of listener 2
  let called2 = Arc::new(AtomicUsize::new(0));
  let disp2_slot = Arc::new(Mutex::new(None));
  let slot_ref = Arc::clone(&disp2_slot);
  let _c1 = ctx
    .on_default::<MonoCapEv, _>(move |v| {
      if *v == 1
        && let Some(d) = slot_ref.lock().unwrap().take()
      {
        let d: cordis_core::Disposable = d;
        d.dispose_sync()?;
      }
      if *v == 2 {
        panic!("cap-panic");
      }
      Ok(())
    })
    .unwrap();
  let c2_hits = Arc::clone(&called2);
  let d2 = ctx
    .on_default::<MonoCapEv, _>(move |_| {
      c2_hits.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  *disp2_slot.lock().unwrap() = Some(d2);

  ctx.emit::<MonoCapEv>(&0).unwrap();
  assert_eq!(called2.load(Ordering::SeqCst), 1);
  // Listener 1 disposes listener 2 mid-emit: listener 2 must NOT run.
  ctx.emit::<MonoCapEv>(&1).unwrap();
  assert_eq!(called2.load(Ordering::SeqCst), 1);
  // Panic recovery on capturing closure.
  let cerr = ctx.emit::<MonoCapEv>(&2).unwrap_err();
  assert!(cerr.to_string().contains("cap-panic"), "unexpected: {cerr}");
}

#[tokio::test]
async fn inject_is_empty_and_merge_semantics_with_fiber_activation() {
  assert!(Inject::empty().is_empty());
  assert!(!Inject::empty().require::<SvcAlpha>().is_empty());

  // Disjoint + overlapping merge rules:
  // - self_req || other_req
  // - self_meta.or_else(|| other_meta.clone())
  let left = Inject::empty().optional_meta::<SvcAlpha>("from-left").require::<SvcBeta>();
  let right = Inject::empty().require_meta::<SvcAlpha>("from-right").optional_meta::<SvcBeta>("beta-from-right").optional::<SvcGamma>();

  let merged = left.merge(&right);
  assert!(!merged.is_empty());
  assert_eq!(merged.names().len(), 3);

  // Empty left / empty right identity
  let id_left = Inject::empty().merge(&right);
  assert_eq!(id_left.names().len(), right.names().len());
  let id_right = Inject::empty().require::<SvcAlpha>().merge(&Inject::empty());
  assert_eq!(id_right.names().len(), 1);

  // Real fiber activation: SvcGamma is optional and absent; SvcAlpha became required via merge;
  // SvcBeta has metadata filled from `right` while SvcAlpha keeps metadata from `left`.
  let root = Context::new();
  let _da = root.provide(Arc::new(SvcAlpha)).unwrap();
  let observed = Arc::new(Mutex::new(None::<(&'static str, &'static str)>));
  let obs = Arc::clone(&observed);
  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let ma = ctx.service::<SvcAlpha>().unwrap().resolve_intercept();
        let mb = ctx.service::<SvcBeta>().unwrap().resolve_intercept();
        *obs.lock().unwrap() = Some((ma, mb));
        Ok(EffectOutput::None)
      })
      .with_name("MergedInjectComp")
      .with_inject(merged),
    )
    .unwrap();

  // SvcBeta not yet provided -> fiber should remain pending until SvcBeta is provided
  tokio::task::yield_now().await;
  assert!(observed.lock().unwrap().is_none());

  let _db = root.provide(Arc::new(SvcBeta)).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*observed.lock().unwrap(), Some(("from-left", "beta-from-right")));
  fiber.dispose().await.unwrap();
}

#[test]
fn event_options_builder_smoke() {
  let ctx = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let opts = EventOptions::default().with_prepend(true).with_priority(-5).with_max_calls(1);
  let _d = ctx
    .on::<TlsReentA, _>(
      move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opts,
    )
    .unwrap();
  ctx.emit::<TlsReentA>(&1).unwrap();
  ctx.emit::<TlsReentA>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}
