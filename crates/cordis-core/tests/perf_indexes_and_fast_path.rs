use cordis_core::{
    AccessErrorKind, Component, Context, CoreErrorKind, EffectOutput, FiberErrorCode, FiberState,
    Service,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Test services for Fix 2 (isolated root fast path)
// ---------------------------------------------------------------------------

struct AlphaService {
    id: u32,
}

impl Service for AlphaService {
    const NAME: &'static str = "perf_alpha";
    type Metadata = ();
}

struct BetaService {
    id: u32,
}

impl Service for BetaService {
    const NAME: &'static str = "perf_beta";
    type Metadata = ();
}

struct GuardedService {
    id: u32,
}

impl Service for GuardedService {
    const NAME: &'static str = "perf_guarded";
    type Metadata = ();

    fn check(&self, dependent_ctx: &Context) -> bool {
        dependent_ctx
            .meta::<bool>("allow")
            .is_some_and(|flag| *flag)
    }
}

struct MismatchService;

impl Service for MismatchService {
    const NAME: &'static str = "perf_mismatch";
    type Metadata = ();
}

// ---------------------------------------------------------------------------
// Fix 1: Incremental provider index & O(1) empty-edge cycle detection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn deep_linear_chain_mount_cycle_detection_replace_and_live_provide() {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

    // 1. Deep linear dependency chain (200 active components):
    //    C0 provides "chain_0", C_k injects "chain_{k-1}" and provides "chain_k".
    let chain_len = 200usize;
    let mut active_fibers = Vec::with_capacity(chain_len);
    for i in 0..chain_len {
        let prov = format!("chain_{i}");
        let mut comp = Component::new({
            let prov = prov.clone();
            move |ctx| {
                ctx.provide_named(prov.clone(), Arc::new(i))?;
                Ok(EffectOutput::None)
            }
        })
        .with_name(format!("Chain{i}"))
        .with_provide([prov]);
        if i > 0 {
            comp = comp.with_inject(vec![format!("chain_{}", i - 1)]);
        }
        active_fibers.push(root.use_component(comp).unwrap());
    }
    root.flush().await;
    for (i, f) in active_fibers.iter().enumerate() {
        assert_eq!(f.state(), FiberState::Active, "Chain{i} should be Active");
    }

    // 2. Deep pending chain (80 nodes) where closing the loop triggers exact cycle path:
    //    P0 injects "loop_end", provides "p_0"
    //    P_k injects "p_{k-1}", provides "p_k"
    let depth = 80usize;
    let mut pending_comps = Vec::with_capacity(depth);
    let mut pending_fibers = Vec::with_capacity(depth);
    for i in 0..depth {
        let dep = if i == 0 {
            "loop_end".to_owned()
        } else {
            format!("p_{}", i - 1)
        };
        let prov = format!("p_{i}");
        let comp = Component::new(|_| Ok(EffectOutput::None))
            .with_name(format!("P{i}"))
            .with_inject(vec![dep])
            .with_provide([prov]);
        let fiber = root.use_component(comp.clone()).unwrap();
        pending_comps.push(comp);
        pending_fibers.push(fiber);
    }

    // Mounting P_close (injects "p_79", provides "loop_end") must fail with exact cycle path.
    let closer = Component::new(|_| Ok(EffectOutput::None))
        .with_name("PClose")
        .with_inject(vec![format!("p_{}", depth - 1)])
        .with_provide(["loop_end"]);
    let err = root
        .use_component(closer)
        .expect_err("expected deep cycle rejection");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            let mut expected = vec!["PClose".to_owned()];
            for i in (0..depth).rev() {
                expected.push(format!("P{i}"));
            }
            expected.push("PClose".to_owned());
            assert_eq!(fe.cycle, Some(expected));
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }

    // 3. try_replace_batch cycle rejection: replacing P_{depth-1} to also provide "loop_end"
    //    closes P_{depth-1} -> P_{depth-2} -> ... -> P0 -> P_{depth-1}.
    let bad_last = Component::new(|_| Ok(EffectOutput::None))
        .with_name("P79Bad")
        .with_inject(vec![format!("p_{}", depth - 2)])
        .with_provide(["loop_end"]);
    let rep_err = root
        .components()
        .try_replace_batch([(pending_comps[depth - 1].clone(), bad_last)])
        .expect_err("expected try_replace_batch cycle rejection");
    match rep_err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            let cycle = fe.cycle.as_ref().expect("cycle path");
            assert_eq!(cycle.first().map(String::as_str), Some("P79Bad"));
            assert_eq!(cycle.last().map(String::as_str), Some("P79Bad"));
            assert_eq!(cycle.len(), depth + 1);
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }

    // 4. Live dynamic provide closing a cycle on an active fiber:
    //    LiveA injects "chain_199" (active) and dynamically tries to provide "chain_0".
    //    LiveA -> Chain199 -> ... -> Chain0 -> ... wait: Chain0 has no injects,
    //    so create Waiter injecting "dyn_x" and declaring provide "dyn_y",
    //    and ActiveDyn injecting "dyn_y" (after root provides? No, Waiter injects "dyn_x",
    //    ActiveDyn injects "chain_0" & "dyn_y" -> no, test 2-node live cycle:
    //    Waiter declares provide "wait_svc" and injects "live_svc";
    //    LiveB injects "chain_0" (satisfied) and tries to provide "live_svc" while also
    //    injecting "wait_svc"? Wait: LiveB wouldn't run if "wait_svc" isn't provided.
    //    Instead, LiveRunner injects "live_a" (provided by LiveProvider), and LiveProvider
    //    injects "live_b" (provided dynamically by LiveRunner) -> test via LiveProvider
    //    dynamically providing "live_a" while LiveRunner is already providing "live_b"!)
    let live_b = Component::new(|ctx| {
        ctx.provide_named("live_b", Arc::new(1u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("LiveB");
    let fb = root.use_component(live_b).unwrap();
    fb.await_active().await.unwrap();

    // LiveA injects "live_b" (active!) and dynamically tries to provide "live_b" -> self-cycle,
    // AND test 2-node live cycle via a waiter declaring provide "live_c" & injecting "live_d",
    // while another fiber declares provide "live_d" & dynamically provides "live_c" — no,
    // simply: LiveC injects "live_b" and declares provide "live_c" (pending until live_b,
    // actually active immediately!). LiveC runs and provides "live_c". Then LiveD injects
    // "live_c", runs, and tries to dynamically provide "live_b" -> Wait: LiveB has no injects.
    // To form a 2-node live cycle:
    //   Node1 injects "live_b" (root/active) + "live_d" (Wait: then Node1 is pending).
    //   Node1 injects "live_b" (active) and provides "live_c" dynamically.
    //   Waiter2 declares provide "live_b2" and injects "live_d2".
    //   Active2 injects "live_b" (active), declares provide "live_d2", and dynamically tries
    //   to provide "live_b2"? No, Active2 injects "live_b" so Active2->LiveB has no outgoing edge.
    //   With self-cycle + multi-hop via declared waiter:
    //   WaiterW injects "live_target" and declares provide "wait_out".
    //   ActiveP injects "wait_out"? Then ActiveP is pending.
    //   So a live `provide` closes a cycle whenever the providing fiber's required inject
    //   reaches a fiber that requires the newly provided service:
    //   - Setup: Base provides "base_s" (no inject).
    //   - FiberM injects "base_s", dynamically provides "mid_s".
    //   - Now replace Base? No, Base provides "base_s" and FiberM injects "base_s".
    //   - If FiberM tries to dynamically provide "base_s", FiberM -> FiberM (self-cycle via live provide)!
    let live_self = Component::new(|ctx| {
        ctx.provide_named("live_b", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("LiveSelf")
    .with_inject(["live_b"]);
    let f_live_self = root.use_component(live_self).unwrap();
    let live_err = f_live_self.await_active().await.unwrap_err();
    match live_err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec!["LiveSelf".to_owned(), "LiveSelf".to_owned()])
            );
        }
        other => panic!("expected CircularDependency from live provide, got {other:?}"),
    }

    // 5. Dispose all fibers and verify complete provider & subscriber index cleanup.
    f_live_self.dispose().await.unwrap();
    fb.dispose().await.unwrap();
    for f in pending_fibers.into_iter().rev() {
        f.dispose().await.unwrap();
    }
    for f in active_fibers.into_iter().rev() {
        f.dispose().await.unwrap();
    }
    root.flush().await;
    assert_eq!(root.components().provider_bucket_count(), 0);
    assert_eq!(root.components().subscriber_bucket_count(), 0);
}

#[tokio::test]
async fn independent_mounts_and_lifo_teardown_after_mid_removals() {
    let root = Context::new();

    // Mount 500 independent components (empty inject & empty provide -> O(1) cycle short-circuit).
    let mut fibers = Vec::with_capacity(500);
    for i in 0..500 {
        let comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("Indep{i}"));
        fibers.push(root.use_component(comp).unwrap());
    }
    root.flush().await;
    assert!(fibers.iter().all(|f| f.state() == FiberState::Active));
    assert_eq!(root.components().provider_bucket_count(), 0);
    assert_eq!(root.components().subscriber_bucket_count(), 0);

    // Verify LIFO effect teardown order after removing mid-collection disposables.
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let order_c = Arc::clone(&order);
    let comp = Component::new(move |ctx| {
        let mut disps = Vec::new();
        for i in 0..6 {
            let log = Arc::clone(&order_c);
            let d = ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        log.lock().unwrap().push(i);
                        Ok(())
                    }))
                },
                None,
            )?;
            disps.push(d);
        }
        // Remove middle disposables (1 and 4) individually before fiber teardown.
        disps[1].dispose_sync().unwrap();
        disps[4].dispose_sync().unwrap();
        Ok(EffectOutput::None)
    })
    .with_name("LifoCheck");
    let f = root.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec![1, 4]);

    order.lock().unwrap().clear();
    f.dispose().await.unwrap();
    // Remaining effects (0, 2, 3, 5) must tear down in strict LIFO order: 5, 3, 2, 0.
    assert_eq!(*order.lock().unwrap(), vec![5, 3, 2, 0]);
}

// ---------------------------------------------------------------------------
// Fix 2: Per-service O(1) root fast path on isolated contexts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn isolated_root_service_get_and_optional_fast_paths() {
    let root = Context::new();
    let _d_alpha = root.provide(Arc::new(AlphaService { id: 1 })).unwrap();
    let _d_beta_root = root.provide(Arc::new(BetaService { id: 10 })).unwrap();

    // Isolate BetaService only; AlphaService remains unisolated on `iso`.
    let iso = root.isolate::<BetaService>(None);

    // 1. Unisolated service on isolated root context hits root fast path.
    assert_eq!(iso.service::<AlphaService>().unwrap().id, 1);
    assert_eq!(iso.get_service::<AlphaService>().unwrap().id, 1);
    assert_eq!(
        iso.optional_service::<AlphaService>().unwrap().unwrap().id,
        1
    );

    // 2. Self-isolated service before provision returns NotProvided / None / Ok(None).
    assert_eq!(
        iso.service::<BetaService>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(iso.get_service::<BetaService>().is_none());
    assert!(iso.optional_service::<BetaService>().unwrap().is_none());

    // 3. Self-isolated service after provision hits isolated fast path.
    let _d_beta_iso = iso.provide(Arc::new(BetaService { id: 20 })).unwrap();
    assert_eq!(iso.service::<BetaService>().unwrap().id, 20);
    assert_eq!(iso.get_service::<BetaService>().unwrap().id, 20);
    assert_eq!(
        iso.optional_service::<BetaService>().unwrap().unwrap().id,
        20
    );
    // Root still resolves its own BetaService.
    assert_eq!(root.service::<BetaService>().unwrap().id, 10);

    // 4. check() predicate rejection on both unisolated and self-isolated services.
    let _d_guarded_root = root.provide(Arc::new(GuardedService { id: 100 })).unwrap();
    let iso_g = root.isolate::<BetaService>(None);
    assert_eq!(
        iso_g.service::<GuardedService>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(iso_g.get_service::<GuardedService>().is_none());
    assert!(
        iso_g
            .optional_service::<GuardedService>()
            .unwrap()
            .is_none()
    );

    let iso_g_allowed = iso_g.extend_with("allow", true);
    assert_eq!(iso_g_allowed.service::<GuardedService>().unwrap().id, 100);
    assert_eq!(
        iso_g_allowed.get_service::<GuardedService>().unwrap().id,
        100
    );
    assert_eq!(
        iso_g_allowed
            .optional_service::<GuardedService>()
            .unwrap()
            .unwrap()
            .id,
        100
    );

    let iso_self_g = root.isolate::<GuardedService>(None);
    let _d_guarded_iso = iso_self_g
        .provide(Arc::new(GuardedService { id: 200 }))
        .unwrap();
    assert_eq!(
        iso_self_g.service::<GuardedService>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(iso_self_g.get_service::<GuardedService>().is_none());
    assert!(
        iso_self_g
            .optional_service::<GuardedService>()
            .unwrap()
            .is_none()
    );
    let iso_self_g_allowed = iso_self_g.extend_with("allow", true);
    assert_eq!(
        iso_self_g_allowed.service::<GuardedService>().unwrap().id,
        200
    );
    assert_eq!(
        iso_self_g_allowed
            .optional_service::<GuardedService>()
            .unwrap()
            .unwrap()
            .id,
        200
    );

    // 5. TypeMismatch on both unisolated service and self-isolated service.
    let _d_mm_root = root
        .provide_named(MismatchService::NAME, Arc::new(42u32))
        .unwrap();
    assert_eq!(
        iso.service::<MismatchService>().unwrap_err().kind,
        AccessErrorKind::TypeMismatch
    );
    assert_eq!(
        iso.optional_service::<MismatchService>().unwrap_err().kind,
        AccessErrorKind::TypeMismatch
    );
    assert!(iso.get_service::<MismatchService>().is_none());

    let iso_mm = root.isolate::<MismatchService>(None);
    let _d_mm_iso = iso_mm
        .provide_named(MismatchService::NAME, Arc::new(99u32))
        .unwrap();
    assert_eq!(
        iso_mm.service::<MismatchService>().unwrap_err().kind,
        AccessErrorKind::TypeMismatch
    );
    assert_eq!(
        iso_mm
            .optional_service::<MismatchService>()
            .unwrap_err()
            .kind,
        AccessErrorKind::TypeMismatch
    );
    assert!(iso_mm.get_service::<MismatchService>().is_none());

    // 6. Concurrent reads on isolated root contexts.
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let iso = iso.clone();
            std::thread::spawn(move || {
                for _ in 0..500 {
                    assert_eq!(iso.service::<AlphaService>().unwrap().id, 1);
                    assert_eq!(iso.service::<BetaService>().unwrap().id, 20);
                    assert_eq!(iso.get_service::<AlphaService>().unwrap().id, 1);
                    assert_eq!(
                        iso.optional_service::<BetaService>().unwrap().unwrap().id,
                        20
                    );
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

// ---------------------------------------------------------------------------
// Fix 3: Service-name inverted subscriber index & zero-clone on_service_changed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn deferred_provision_realm_filtering_replace_and_cleanup() {
    let root = Context::new();
    let f1_runs = Arc::new(AtomicUsize::new(0));
    let f2_runs = Arc::new(AtomicUsize::new(0));

    // Mount F1 before "deferred_svc" exists; default realm must remain uninitialized.
    let r1 = Arc::clone(&f1_runs);
    let comp1 = Component::new(move |_| {
        r1.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("DeferredF1")
    .with_inject(["deferred_svc"]);
    let f1 = root.use_component(comp1.clone()).unwrap();
    root.flush().await;

    assert!(
        root.realm_of("deferred_svc").is_none(),
        "mounting a fiber must not eagerly initialize default_realms"
    );
    assert_eq!(f1.state(), FiberState::Pending);
    assert_eq!(root.components().subscriber_bucket_count(), 1);

    // Mount F2 in an isolated realm for "deferred_svc".
    let iso = root.isolate_named("deferred_svc", None);
    let r2 = Arc::clone(&f2_runs);
    let comp2 = Component::new(move |_| {
        r2.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("DeferredF2")
    .with_inject(["deferred_svc"]);
    let f2 = iso.use_component(comp2).unwrap();
    root.flush().await;
    assert_eq!(f2.state(), FiberState::Pending);

    // Provide "deferred_svc" on root -> wakes ONLY F1, not F2.
    let _d_root = root.provide_named("deferred_svc", Arc::new(1u32)).unwrap();
    root.flush().await;
    assert_eq!(f1.state(), FiberState::Active);
    assert_eq!(f1_runs.load(Ordering::SeqCst), 1);
    assert_eq!(f2.state(), FiberState::Pending);
    assert_eq!(f2_runs.load(Ordering::SeqCst), 0);

    // Provide "deferred_svc" in isolated realm -> wakes ONLY F2, not F1.
    let _d_iso = iso.provide_named("deferred_svc", Arc::new(2u32)).unwrap();
    root.flush().await;
    assert_eq!(f2.state(), FiberState::Active);
    assert_eq!(f2_runs.load(Ordering::SeqCst), 1);
    assert_eq!(f1_runs.load(Ordering::SeqCst), 1);

    // Replace F1 to inject "new_dep" instead of "deferred_svc".
    let f1_new_runs = Arc::new(AtomicUsize::new(0));
    let rn = Arc::clone(&f1_new_runs);
    let comp1_v2 = Component::new(move |_| {
        rn.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("DeferredF1V2")
    .with_inject(["new_dep"]);
    root.components()
        .try_replace_batch([(comp1, comp1_v2)])
        .unwrap();
    root.flush().await;
    assert_eq!(f1.state(), FiberState::Pending);
    assert_eq!(root.components().subscriber_bucket_count(), 2);

    // Notifying "deferred_svc" must not activate F1.
    root.services().notify(&["deferred_svc"]);
    root.flush().await;
    assert_eq!(f1.state(), FiberState::Pending);
    assert_eq!(f1_new_runs.load(Ordering::SeqCst), 0);

    // Providing "new_dep" wakes F1 immediately.
    let _d_new = root.provide_named("new_dep", Arc::new(3u32)).unwrap();
    root.flush().await;
    assert_eq!(f1.state(), FiberState::Active);
    assert_eq!(f1_new_runs.load(Ordering::SeqCst), 1);

    // Disposing both fibers prunes all subscriber buckets completely.
    f1.dispose().await.unwrap();
    f2.dispose().await.unwrap();
    root.flush().await;
    assert_eq!(root.components().subscriber_bucket_count(), 0);
}

#[tokio::test]
async fn unrelated_notify_and_set_named_with_1000_mounted_fibers() {
    let root = Context::new();
    let wake_count = Arc::new(AtomicUsize::new(0));

    let mut fibers = Vec::with_capacity(1000);
    for i in 0..1000 {
        let wc = Arc::clone(&wake_count);
        let comp = Component::new(move |_| {
            wc.fetch_add(1, Ordering::Relaxed);
            Ok(EffectOutput::None)
        })
        .with_name(format!("Sub{i}"))
        .with_inject(["s0", "s1", "s2", "s3"]);
        fibers.push(root.use_component(comp).unwrap());
    }
    root.flush().await;
    assert_eq!(root.components().subscriber_bucket_count(), 4);

    let _d_unrel = root.provide_named("unrelated", Arc::new(0u64)).unwrap();
    for i in 1..=1000u64 {
        root.services().notify(&["unrelated"]);
        root.set_named("unrelated", Arc::new(i)).unwrap();
    }
    root.flush().await;
    assert_eq!(wake_count.load(Ordering::Relaxed), 0);

    for f in fibers {
        f.dispose().await.unwrap();
    }
    root.flush().await;
    assert_eq!(root.components().subscriber_bucket_count(), 0);
}
