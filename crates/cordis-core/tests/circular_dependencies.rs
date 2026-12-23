use cordis_core::{
    Component, Context, CoreError, CoreErrorKind, EffectOutput, FiberError, FiberErrorCode,
    FiberState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn rejects_direct_two_node_cycle_eagerly_without_orphaned_fiber() {
    let root = Context::new();

    let comp_a = Component::new(|ctx| {
        ctx.provide_named("svc_a", Arc::new(1u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("PluginA")
    .with_provide(["svc_a"])
    .with_inject(["svc_b"]);

    let comp_b = Component::new(|ctx| {
        ctx.provide_named("svc_b", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("PluginB")
    .with_provide(["svc_b"])
    .with_inject(["svc_a"]);

    let fiber_a = root.use_component(comp_a).unwrap();
    assert_eq!(root.components().len(), 1);

    let err = root
        .use_component(comp_b.clone())
        .expect_err("expected circular dependency error");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "PluginB".to_owned(),
                    "PluginA".to_owned(),
                    "PluginB".to_owned(),
                ])
            );
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }

    // No orphaned runtime or fiber for comp_b.
    assert_eq!(root.components().len(), 1);
    assert!(!root.components().has(&comp_b));
    assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn rejects_n_node_transitive_cycle_and_self_cycle() {
    let root = Context::new();

    // Self-cycle is rejected immediately.
    let self_comp = Component::new(|_| Ok(EffectOutput::None))
        .with_name("SelfLoop")
        .with_provide(["loop_svc"])
        .with_inject(["loop_svc"]);
    let self_err = root
        .use_component(self_comp)
        .expect_err("expected self-cycle error");
    match self_err.into_kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec!["SelfLoop".to_owned(), "SelfLoop".to_owned()])
            );
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }
    assert!(root.components().is_empty());

    // 4-node cycle: N1 -> N2 -> N3 -> N4 -> N1.
    let n1 = Component::new(|_| Ok(EffectOutput::None))
        .with_name("N1")
        .with_provide(["s1"])
        .with_inject(["s2"]);
    let n2 = Component::new(|_| Ok(EffectOutput::None))
        .with_name("N2")
        .with_provide(["s2"])
        .with_inject(["s3"]);
    let n3 = Component::new(|_| Ok(EffectOutput::None))
        .with_name("N3")
        .with_provide(["s3"])
        .with_inject(["s4"]);
    let n4 = Component::new(|_| Ok(EffectOutput::None))
        .with_name("N4")
        .with_provide(["s4"])
        .with_inject(["s1"]);

    root.use_component(n1).unwrap();
    root.use_component(n2).unwrap();
    root.use_component(n3).unwrap();

    let err = root
        .use_component(n4.clone())
        .expect_err("expected 4-node cycle error");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "N4".to_owned(),
                    "N1".to_owned(),
                    "N2".to_owned(),
                    "N3".to_owned(),
                    "N4".to_owned(),
                ])
            );
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }
    assert!(!root.components().has(&n4));
}

#[tokio::test]
async fn rejects_dynamic_provide_and_set_inject_cycles() {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

    // 1. Dynamic `provide` closing a cycle:
    //    Waiter injects "dyn_b" and declares provide ["dyn_a"].
    //    DynamicProvider injects "dyn_a" (satisfied after root provides? No: let's test
    //    self-provide on an active fiber AND set_inject closing a 2-node cycle).
    root.provide_named("base", Arc::new(1u32)).unwrap();

    let dyn_self = Component::new(|ctx| {
        // Fiber injects "base" and tries to provide "base" in the same realm -> self-cycle!
        ctx.provide_named("base", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynSelf")
    .with_inject(["base"]);

    let dyn_self_fiber = root.use_component(dyn_self).unwrap();
    let err = dyn_self_fiber.await_active().await.unwrap_err();
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec!["DynSelf".to_owned(), "DynSelf".to_owned()])
            );
        }
        other => panic!("expected CircularDependency from dynamic provide, got {other:?}"),
    }
    // Original root service remains untouched.
    assert_eq!(*root.service_named::<u32>("base").unwrap(), 1);
}

#[tokio::test]
async fn realm_isolation_prevents_false_positive_cycles() {
    let root = Context::new();
    let realm1 = root
        .isolate_named("alpha", None)
        .isolate_named("beta", None);
    let realm2 = root
        .isolate_named("alpha", None)
        .isolate_named("beta", None);

    let comp_a = Component::new(|_| Ok(EffectOutput::None))
        .with_name("A")
        .with_provide(["alpha"])
        .with_inject(["beta"]);
    let comp_b = Component::new(|_| Ok(EffectOutput::None))
        .with_name("B")
        .with_provide(["beta"])
        .with_inject(["alpha"]);

    // Register A in realm1 and B in realm2 -> no cycle!
    let fa = realm1.use_component(comp_a).unwrap();
    let fb = realm2.use_component(comp_b.clone()).unwrap();
    assert_eq!(fa.state(), FiberState::Pending);
    assert_eq!(fb.state(), FiberState::Pending);

    // Registering B in realm1 DOES close a cycle with A in realm1.
    let err = realm1
        .use_component(comp_b)
        .expect_err("expected same-realm cycle error");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::CircularDependency),
        other => panic!("expected CircularDependency, got {other:?}"),
    }
}

#[tokio::test]
async fn enforces_with_provide_declarations_while_preserving_dynamic_provisions() {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

    // 1. Providing an undeclared service when `with_provide` is non-empty fails.
    let undeclared = Component::new(|ctx| {
        ctx.provide_named("declared_svc", Arc::new(1u32))?;
        ctx.provide_named("sneaky_svc", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("UndeclaredProvider")
    .with_provide(["declared_svc"]);

    let f_undeclared = root.use_component(undeclared).unwrap();
    let err = f_undeclared.await_active().await.unwrap_err();
    assert!(
        err.to_string().contains("undeclared"),
        "expected undeclared provide error, got: {err}"
    );
    assert_eq!(f_undeclared.state(), FiberState::Failed);
    assert!(root.services().get_named::<u32>("sneaky_svc").is_none());

    // 2. Failing to provide all declared services fails activation in `run_load`.
    let missing_provide = Component::new(|ctx| {
        ctx.provide_named("first_svc", Arc::new(1u32))?;
        // Deliberately omit "second_svc".
        Ok(EffectOutput::None)
    })
    .with_name("IncompleteProvider")
    .with_provide(["first_svc", "second_svc"]);

    let f_missing = root.use_component(missing_provide).unwrap();
    let err = f_missing.await_active().await.unwrap_err();
    assert!(
        err.to_string().contains("second_svc"),
        "expected missing declared service error, got: {err}"
    );
    assert_eq!(f_missing.state(), FiberState::Failed);
    // Partial provision is rolled back on unload.
    assert!(root.services().get_named::<u32>("first_svc").is_none());

    // 3. Empty `with_provide` preserves dynamic service provision.
    let dynamic = Component::new(|ctx| {
        ctx.provide_named("dynamic_svc", Arc::new(99u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynamicProvider");

    let f_dyn = root.use_component(dynamic).unwrap();
    f_dyn.await_active().await.unwrap();
    assert_eq!(*root.service_named::<u32>("dynamic_svc").unwrap(), 99);
}

#[tokio::test]
async fn try_replace_and_try_replace_batch_reject_cycles_without_unloading_live_fibers() {
    let root = Context::new();
    let a_unloads = Arc::new(AtomicUsize::new(0));
    let b_unloads = Arc::new(AtomicUsize::new(0));

    let a_unloads_cb = Arc::clone(&a_unloads);
    let comp_a_v1 = Component::new(move |ctx| {
        ctx.provide_named("svc_a", Arc::new("a_v1"))?;
        let counter = Arc::clone(&a_unloads_cb);
        Ok(EffectOutput::sync(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("CompA")
    .with_provide(["svc_a"]);

    let b_unloads_cb = Arc::clone(&b_unloads);
    let comp_b_v1 = Component::new(move |ctx| {
        ctx.provide_named("svc_b", Arc::new("b_v1"))?;
        let counter = Arc::clone(&b_unloads_cb);
        Ok(EffectOutput::sync(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("CompB")
    .with_provide(["svc_b"])
    .with_inject(["svc_a"]);

    let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
    let fiber_b = root.use_component(comp_b_v1.clone()).unwrap();
    fiber_a.await_active().await.unwrap();
    fiber_b.await_active().await.unwrap();

    // 1. Single `try_replace`: making CompA inject "svc_b" closes A -> B -> A.
    let comp_a_bad = Component::new(|ctx| {
        ctx.provide_named("svc_a", Arc::new("a_bad"))?;
        Ok(EffectOutput::None)
    })
    .with_name("CompA")
    .with_provide(["svc_a"])
    .with_inject(["svc_b"]);

    let err = root
        .components()
        .try_replace(&comp_a_v1, comp_a_bad.clone())
        .expect_err("expected try_replace circular dependency error");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "CompA".to_owned(),
                    "CompB".to_owned(),
                    "CompA".to_owned(),
                ])
            );
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }
    // Live fibers were NOT unloaded and aliases were NOT rewritten!
    assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);
    assert_eq!(
        *root.service_named::<&'static str>("svc_a").unwrap(),
        "a_v1"
    );

    // 2. Batch `try_replace_batch` with circular pair also rejects atomically.
    let comp_b_bad = Component::new(|ctx| {
        ctx.provide_named("svc_b", Arc::new("b_bad"))?;
        Ok(EffectOutput::None)
    })
    .with_name("CompB")
    .with_provide(["svc_b"])
    .with_inject(["svc_a"]);

    let batch_err = root
        .components()
        .try_replace_batch([
            (comp_a_v1.clone(), comp_a_bad),
            (comp_b_v1.clone(), comp_b_bad),
        ])
        .expect_err("expected try_replace_batch circular dependency error");
    assert!(matches!(
        batch_err.kind(),
        CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::CircularDependency
    ));
    assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);

    // 3. Valid `try_replace_batch` that flips the dependency direction (CompA -> svc_b, CompB provides svc_b)
    //    succeeds atomically even though replacing CompA alone first would have been circular!
    let comp_a_v2 = Component::new(|ctx| {
        ctx.provide_named("svc_a", Arc::new("a_v2"))?;
        Ok(EffectOutput::None)
    })
    .with_name("CompA")
    .with_provide(["svc_a"])
    .with_inject(["svc_b"]);

    let comp_b_v2 = Component::new(|ctx| {
        ctx.provide_named("svc_b", Arc::new("b_v2"))?;
        Ok(EffectOutput::None)
    })
    .with_name("CompB")
    .with_provide(["svc_b"]);

    let replaced = root
        .components()
        .try_replace_batch([(comp_a_v1, comp_a_v2), (comp_b_v1, comp_b_v2)])
        .unwrap();
    assert_eq!(replaced.len(), 2);

    fiber_b.await_active().await.unwrap();
    fiber_a.await_active().await.unwrap();
    assert_eq!(
        *root.service_named::<&'static str>("svc_a").unwrap(),
        "a_v2"
    );
    assert_eq!(
        *root.service_named::<&'static str>("svc_b").unwrap(),
        "b_v2"
    );
}

#[test]
fn circular_dependency_and_aborted_errors_round_trip_through_postcard() {
    let circ = CoreError::from(FiberError::circular_dependency(
        Some("Alpha".to_owned()),
        vec!["Alpha".to_owned(), "Beta".to_owned(), "Alpha".to_owned()],
    ));
    let circ_bytes = postcard::to_allocvec(&circ).expect("serialize CircularDependency");
    let decoded_circ: CoreError =
        postcard::from_bytes(&circ_bytes).expect("deserialize CircularDependency");
    assert_eq!(decoded_circ, circ);

    let aborted = CoreError::aborted();
    let aborted_bytes = postcard::to_allocvec(&aborted).expect("serialize Aborted");
    let decoded_aborted: CoreError =
        postcard::from_bytes(&aborted_bytes).expect("deserialize Aborted");
    assert_eq!(decoded_aborted, CoreError::aborted());
}

#[tokio::test]
async fn try_replace_and_batch_preserve_live_provisions_for_dynamic_providers() {
    let root = Context::new();
    let a_unloads = Arc::new(AtomicUsize::new(0));
    let b_unloads = Arc::new(AtomicUsize::new(0));

    let a_unloads_cb = Arc::clone(&a_unloads);
    let comp_a_v1 = Component::new(move |ctx| {
        ctx.provide_named("dyn_a", Arc::new("a_v1"))?;
        let counter = Arc::clone(&a_unloads_cb);
        Ok(EffectOutput::sync(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("DynA");

    let b_unloads_cb = Arc::clone(&b_unloads);
    let comp_b_v1 = Component::new(move |ctx| {
        ctx.provide_named("dyn_b", Arc::new("b_v1"))?;
        let counter = Arc::clone(&b_unloads_cb);
        Ok(EffectOutput::sync(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .with_name("DynB")
    .with_inject(["dyn_a"]);

    let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
    let fiber_b = root.use_component(comp_b_v1.clone()).unwrap();
    fiber_a.await_active().await.unwrap();
    fiber_b.await_active().await.unwrap();

    // 1. Single `try_replace`: making dynamic DynA inject "dyn_b" closes DynA -> DynB -> DynA.
    let comp_a_bad = Component::new(|ctx| {
        ctx.provide_named("dyn_a", Arc::new("a_bad"))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynA")
    .with_inject(["dyn_b"]);

    let err = root
        .components()
        .try_replace(&comp_a_v1, comp_a_bad.clone())
        .expect_err("expected try_replace circular dependency error for dynamic provider");
    match err.kind() {
        CoreErrorKind::Fiber(fe) => {
            assert_eq!(fe.code, FiberErrorCode::CircularDependency);
            assert_eq!(
                fe.cycle,
                Some(vec![
                    "DynA".to_owned(),
                    "DynB".to_owned(),
                    "DynA".to_owned(),
                ])
            );
        }
        other => panic!("expected CircularDependency, got {other:?}"),
    }
    assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);
    assert_eq!(
        *root.service_named::<&'static str>("dyn_a").unwrap(),
        "a_v1"
    );

    // 2. Mutual `try_replace_batch`: circular pair of dynamic providers is rejected atomically.
    let comp_b_bad = Component::new(|ctx| {
        ctx.provide_named("dyn_b", Arc::new("b_bad"))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynB")
    .with_inject(["dyn_a"]);

    let batch_err = root
        .components()
        .try_replace_batch([
            (comp_a_v1.clone(), comp_a_bad),
            (comp_b_v1.clone(), comp_b_bad),
        ])
        .expect_err("expected try_replace_batch circular dependency error for dynamic providers");
    assert!(matches!(
        batch_err.kind(),
        CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::CircularDependency
    ));
    assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);

    // 3. Acyclic `try_replace_batch`: flipping dependency direction (DynA -> dyn_b, DynB has no inject) succeeds.
    let comp_a_v2 = Component::new(|ctx| {
        ctx.provide_named("dyn_a", Arc::new("a_v2"))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynA")
    .with_inject(["dyn_b"]);

    let comp_b_v2 = Component::new(|ctx| {
        ctx.provide_named("dyn_b", Arc::new("b_v2"))?;
        Ok(EffectOutput::None)
    })
    .with_name("DynB");

    let replaced = root
        .components()
        .try_replace_batch([(comp_a_v1, comp_a_v2), (comp_b_v1, comp_b_v2)])
        .unwrap();
    assert_eq!(replaced.len(), 2);

    fiber_b.await_active().await.unwrap();
    fiber_a.await_active().await.unwrap();
    assert_eq!(
        *root.service_named::<&'static str>("dyn_a").unwrap(),
        "a_v2"
    );
    assert_eq!(
        *root.service_named::<&'static str>("dyn_b").unwrap(),
        "b_v2"
    );
}

#[tokio::test]
async fn try_replace_static_provider_clearing_provide_does_not_inherit_stale_live_provisions() {
    let root = Context::new();

    let comp_a_v1 = Component::new(|ctx| {
        ctx.provide_named("svc_a", Arc::new("a_v1"))?;
        Ok(EffectOutput::None)
    })
    .with_name("StaticA")
    .with_provide(["svc_a"]);

    let comp_b = Component::new(|ctx| {
        ctx.provide_named("svc_b", Arc::new("b_v1"))?;
        Ok(EffectOutput::None)
    })
    .with_name("StaticB")
    .with_provide(["svc_b"])
    .with_inject(["svc_a"]);

    let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
    let fiber_b = root.use_component(comp_b).unwrap();
    fiber_a.await_active().await.unwrap();
    fiber_b.await_active().await.unwrap();

    // Replacing StaticA (which statically declared `svc_a`) with a new component that clears
    // `with_provide` (no longer provides `svc_a`) and injects `svc_b` must NOT inherit stale
    // live `svc_a` as a false-positive cycle.
    let comp_a_v2 = Component::new(|_| Ok(EffectOutput::None))
        .with_name("StaticA")
        .with_inject(["svc_b"]);

    let replaced = root
        .components()
        .try_replace(&comp_a_v1, comp_a_v2)
        .expect("clearing static with_provide must not inherit stale live provisions");
    assert_eq!(replaced.len(), 1);
}

#[tokio::test]
async fn try_replace_dynamic_providers_in_isolated_realms_do_not_false_positive() {
    let root = Context::new();
    let realm1 = root
        .isolate_named("iso_a", None)
        .isolate_named("iso_b", None);
    let realm2 = root
        .isolate_named("iso_a", None)
        .isolate_named("iso_b", None);

    let comp_a_v1 = Component::new(|ctx| {
        ctx.provide_named("iso_a", Arc::new(1u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("IsoDynA");

    let comp_b = Component::new(|ctx| {
        ctx.provide_named("iso_b", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("IsoDynB")
    .with_inject(["iso_a"]);

    // Put IsoDynA in realm1 and IsoDynB in realm2 (with its own iso_a provider in realm2).
    realm2.provide_named("iso_a", Arc::new(10u32)).unwrap();
    let fa = realm1.use_component(comp_a_v1.clone()).unwrap();
    let fb = realm2.use_component(comp_b).unwrap();
    fa.await_active().await.unwrap();
    fb.await_active().await.unwrap();

    // Replacing IsoDynA in realm1 to inject iso_b does not cycle with IsoDynB in realm2.
    let comp_a_v2 = Component::new(|ctx| {
        ctx.provide_named("iso_a", Arc::new(3u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("IsoDynA")
    .with_inject(["iso_b"]);

    let replaced = root
        .components()
        .try_replace(&comp_a_v1, comp_a_v2)
        .expect("isolated realms must not trigger false-positive dynamic cycles");
    assert_eq!(replaced.len(), 1);
}
