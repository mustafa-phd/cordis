use cordis_core::{
    CascadeMode, Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions,
    Inject, Service, SyncMode,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

struct OrderEvent;
impl EventKey for OrderEvent {
    const NAME: &'static str = "regression/order";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
}

struct BailOrderEvent;
impl EventKey for BailOrderEvent {
    const NAME: &'static str = "regression/bail_order";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = Option<usize>;
}

struct CascadeOrderEvent;
impl EventKey for CascadeOrderEvent {
    const NAME: &'static str = "regression/cascade_order";
    type Mode = CascadeMode;
    type Payload = ();
    type Output = Vec<String>;
}

struct SharedSvc {
    version: usize,
}

impl Service for SharedSvc {
    const NAME: &'static str = "shared_svc";
    type Metadata = ();
}

#[test]
fn strict_prepend_and_append_order_across_interleaved_updates() {
    let root = Context::new();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));

    let register = |label: &str, prepend: bool| {
        let log = Arc::clone(&log);
        let label = label.to_owned();
        root.on::<OrderEvent, _>(
            move |_| {
                log.lock().unwrap().push(label.clone());
                Ok(())
            },
            EventOptions {
                prepend,
                global: false,
            },
        )
        .unwrap()
    };

    let mut disposables: Vec<(&str, Disposable)> = vec![
        ("a1", register("a1", false)),
        ("p1", register("p1", true)),
        ("a2", register("a2", false)),
        ("p2", register("p2", true)),
        ("a3", register("a3", false)),
        ("p3", register("p3", true)),
    ];

    root.emit::<OrderEvent>(&1).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["p3", "p2", "p1", "a1", "a2", "a3"]
    );

    // Dispose a middle prepend ("p2") and a middle append ("a2"), then add more.
    log.lock().unwrap().clear();
    disposables.retain(|(name, d)| {
        if *name == "p2" || *name == "a2" {
            d.dispose_sync().unwrap();
            false
        } else {
            true
        }
    });
    disposables.push(("p4", register("p4", true)));
    disposables.push(("a4", register("a4", false)));

    root.emit::<OrderEvent>(&2).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["p4", "p3", "p1", "a1", "a3", "a4"]
    );

    // Verify bail respects prepend order and short-circuits on the first Some.
    let bail_hits = Arc::new(Mutex::new(Vec::new()));
    let bh1 = Arc::clone(&bail_hits);
    let _b1 = root
        .events()
        .on::<BailOrderEvent, _>(
            move |_| {
                bh1.lock().unwrap().push("append");
                Ok(Some(1))
            },
            EventOptions::default(),
        )
        .unwrap();
    let bh2 = Arc::clone(&bail_hits);
    let _b2 = root
        .events()
        .on::<BailOrderEvent, _>(
            move |_| {
                bh2.lock().unwrap().push("prepend");
                Ok(Some(2))
            },
            EventOptions::prepend(),
        )
        .unwrap();
    assert_eq!(
        root.events().bail::<BailOrderEvent, _>(&0).unwrap(),
        Some(2)
    );
    assert_eq!(*bail_hits.lock().unwrap(), vec!["prepend"]);

    // Verify cascade respects prepend order.
    let _c1 = root
        .events()
        .on_cascade::<CascadeOrderEvent, _>(
            |_, next| {
                let mut v = next()?;
                v.push("append".to_owned());
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();
    let _c2 = root
        .events()
        .on_cascade::<CascadeOrderEvent, _>(
            |_, next| {
                let mut v = next()?;
                v.push("prepend".to_owned());
                Ok(v)
            },
            EventOptions::prepend(),
        )
        .unwrap();
    let cascade_out = root
        .events()
        .cascade::<CascadeOrderEvent, _>(&(), || Ok(vec!["inner".to_owned()]))
        .unwrap();
    assert_eq!(cascade_out, vec!["inner", "append", "prepend"]);

    // Removing all OrderEvent listeners cleans up the bucket completely.
    for (_, d) in disposables {
        d.dispose_sync().unwrap();
    }
    assert_eq!(root.events().listener_count(OrderEvent::NAME), 0);
    assert!(!root.events().has_hooks(OrderEvent::NAME));
    assert!(!root.events().has_bucket(OrderEvent::NAME));
}

#[test]
fn reentrant_unregister_and_register_during_emit() {
    let root = Context::new();
    let called = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let self_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let next_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let late_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

    let root_for_a = root.clone();
    let called_a = Arc::clone(&called);
    let self_a = Arc::clone(&self_handle);
    let next_a = Arc::clone(&next_handle);
    let late_a = Arc::clone(&late_handle);

    let d_a = root
        .on::<OrderEvent, _>(
            move |_| {
                called_a.lock().unwrap().push("a");
                // Re-entrantly unregister self and listener "b" during emit.
                if let Some(d) = self_a.lock().unwrap().take() {
                    d.dispose_sync()?;
                }
                if let Some(d) = next_a.lock().unwrap().take() {
                    d.dispose_sync()?;
                }
                // Re-entrantly register listener "c" during emit.
                let called_c = Arc::clone(&called_a);
                let d_c = root_for_a.on::<OrderEvent, _>(
                    move |_| {
                        called_c.lock().unwrap().push("c");
                        Ok(())
                    },
                    EventOptions::default(),
                )?;
                *late_a.lock().unwrap() = Some(d_c);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    *self_handle.lock().unwrap() = Some(d_a);

    let called_b = Arc::clone(&called);
    let d_b = root
        .on::<OrderEvent, _>(
            move |_| {
                called_b.lock().unwrap().push("b");
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    *next_handle.lock().unwrap() = Some(d_b);

    let called_d = Arc::clone(&called);
    let _d_d = root
        .on::<OrderEvent, _>(
            move |_| {
                called_d.lock().unwrap().push("d");
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // First emit: "a" runs, removes itself and "b", registers "c"; "b" is skipped, "d" runs, "c" is not in the initial snapshot.
    root.emit::<OrderEvent>(&1).unwrap();
    assert_eq!(*called.lock().unwrap(), vec!["a", "d"]);

    // Second emit: snapshot was invalidated and rebuilt; only "d" and "c" run.
    called.lock().unwrap().clear();
    root.emit::<OrderEvent>(&2).unwrap();
    assert_eq!(*called.lock().unwrap(), vec!["d", "c"]);

    let late = late_handle.lock().unwrap().take();
    if let Some(d) = late {
        d.dispose_sync().unwrap();
    }
}

#[tokio::test]
async fn duplicate_dependent_fiber_suppression_and_multi_service_notify() {
    let root = Context::new();
    let svc_a = root.provide_named("svc_a", Arc::new(1usize)).unwrap();
    let svc_b = root.provide_named("svc_b", Arc::new(2usize)).unwrap();

    let exec_count = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&exec_count);
    let comp = Component::new(move |ctx| {
        let a = ctx.service_named::<usize>("svc_a")?;
        let b = ctx.service_named::<usize>("svc_b")?;
        assert_eq!(*a + *b, 3);
        ec.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("multi_dep")
    .with_inject(Inject::from(["svc_a", "svc_b"]));

    // Mount multiple fibers of the same component sharing both services.
    let mut fibers = Vec::new();
    for _ in 0..8 {
        fibers.push(root.use_component(comp.clone()).unwrap());
    }
    root.flush().await;
    assert_eq!(exec_count.load(Ordering::SeqCst), 8);

    // Runtime tracks each fiber once without duplicates.
    let runtime = root.components().get(&comp).unwrap();
    assert_eq!(runtime.fibers().len(), 8);

    // Notifying both services at once deduplicates fibers via HashSet without re-executing active fibers.
    root.services().notify(&["svc_a", "svc_b"]);
    root.flush().await;
    assert_eq!(exec_count.load(Ordering::SeqCst), 8);

    // Disposing both services releases all dependent fibers cleanly.
    svc_a.dispose().await.unwrap();
    svc_b.dispose().await.unwrap();
    root.flush().await;

    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
    assert!(root.components().get(&comp).is_none());
}

#[test]
fn concurrent_read_emit_and_service_resolution_safety() {
    let root = Context::new();
    let _svc_disp = root.provide(Arc::new(SharedSvc { version: 1 })).unwrap();

    let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("reader_comp");
    let _fiber = root.use_component(comp.clone()).unwrap();

    let total_hits = Arc::new(AtomicUsize::new(0));
    let mut base_disposables = Vec::new();
    for _ in 0..8 {
        let hits = Arc::clone(&total_hits);
        base_disposables.push(
            root.on::<OrderEvent, _>(
                move |_| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap(),
        );
    }

    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();

    // 4 concurrent reader/emitter threads
    for t in 0..4usize {
        let ctx = root.clone();
        let comp = comp.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..500 {
                let svc = ctx.service::<SharedSvc>().unwrap();
                assert!(svc.version >= 1);
                assert!(ctx.services().has_property(SharedSvc::NAME));
                assert!(ctx.components().has(&comp));
                assert!(!ctx.components().is_empty());
                ctx.emit::<OrderEvent>(&(t * 1000 + i)).unwrap();
            }
        }));
    }

    // 1 writer thread concurrently updating service value and registering/unregistering listeners
    {
        let ctx = root.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..100 {
                ctx.set_service(Arc::new(SharedSvc { version: i + 2 }))
                    .unwrap();
                let d = ctx
                    .on::<OrderEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::prepend())
                    .unwrap();
                d.dispose_sync().unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // At least 4 threads * 500 emits * 8 persistent listeners = 16,000 invocations.
    assert!(total_hits.load(Ordering::Relaxed) >= 4 * 500 * 8);

    for d in base_disposables {
        d.dispose_sync().unwrap();
    }
}

#[tokio::test]
async fn admission_snapshot_invalidates_across_provide_dispose_isolate_replace_and_update() {
    use cordis_core::{AccessErrorKind, FiberOptions};

    #[derive(Clone)]
    struct Alpha {
        tag: &'static str,
    }
    impl Service for Alpha {
        const NAME: &'static str = "alpha";
        type Metadata = ();
    }

    #[derive(Clone)]
    struct Beta {
        tag: &'static str,
    }
    impl Service for Beta {
        const NAME: &'static str = "beta";
        type Metadata = ();
    }

    let root = Context::new();
    let alpha_provider = root
        .use_component(Component::new(|c| {
            let _ = c.provide(Arc::new(Alpha { tag: "a1" }))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    let beta_provider = root
        .use_component(Component::new(|c| {
            let _ = c.provide(Arc::new(Beta { tag: "b1" }))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    alpha_provider.await_active().await.unwrap();
    beta_provider.await_active().await.unwrap();

    // Parent injects `alpha`, child inherits admission via snapshot without declaring `inject`.
    let child_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let child_ctx_slot_cb = Arc::clone(&child_ctx_slot);

    let comp_v1 = Component::with_config::<usize, _>(move |ctx, _cfg| {
        let slot = Arc::clone(&child_ctx_slot_cb);
        let child = ctx.use_component(Component::new(move |c| {
            *slot.lock().unwrap() = Some(c);
            Ok(EffectOutput::None)
        }))?;
        // In-place update handler to verify snapshot stays valid across update transitions.
        let _u = ctx
            .fiber()
            .on_update(|_next, _restart| Box::pin(async { Ok(()) }))?;
        let _ = child;
        Ok(EffectOutput::None)
    })
    .with_name("parent_holder")
    .with_inject(["alpha"]);

    let parent_fiber = root
        .use_component_with(comp_v1.clone(), Arc::new(1usize), FiberOptions::default())
        .unwrap();
    parent_fiber.await_active().await.unwrap();
    root.flush().await;

    let child_ctx = child_ctx_slot.lock().unwrap().clone().unwrap();
    assert_eq!(child_ctx.service::<Alpha>().unwrap().tag, "a1");
    assert_eq!(
        child_ctx.service::<Beta>().unwrap_err().kind,
        AccessErrorKind::NotInjected
    );

    // 1. `update` lifecycle transition preserves admission snapshot.
    parent_fiber.update(Arc::new(2usize)).await.unwrap();
    parent_fiber.await_active().await.unwrap();
    assert_eq!(child_ctx.service::<Alpha>().unwrap().tag, "a1");

    // 2. `isolate` on derived context blocks inherited admission and returns NotInjected.
    let isolated_child = child_ctx.isolate::<Alpha>(None);
    assert_eq!(
        isolated_child.service::<Alpha>().unwrap_err().kind,
        AccessErrorKind::NotInjected
    );

    // 3. `provide` in isolated realm is immediately visible on `isolated_child` but not `child_ctx`.
    let iso_disp = isolated_child
        .provide(Arc::new(Alpha { tag: "iso" }))
        .unwrap();
    assert_eq!(isolated_child.service::<Alpha>().unwrap().tag, "iso");
    assert_eq!(child_ctx.service::<Alpha>().unwrap().tag, "a1");
    iso_disp.dispose().await.unwrap();
    assert_eq!(
        isolated_child.service::<Alpha>().unwrap_err().kind,
        AccessErrorKind::NotInjected
    );

    // 4. `replace` component runtime changing `inject` from `alpha` to `beta` refreshes subtree.
    let child_ctx_slot_v2: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let child_ctx_slot_v2_cb = Arc::clone(&child_ctx_slot_v2);
    let comp_v2 = Component::with_config::<usize, _>(move |ctx, _cfg| {
        let slot = Arc::clone(&child_ctx_slot_v2_cb);
        let _child = ctx.use_component(Component::new(move |c| {
            *slot.lock().unwrap() = Some(c);
            Ok(EffectOutput::None)
        }))?;
        Ok(EffectOutput::None)
    })
    .with_name("parent_holder")
    .with_inject(["beta"]);

    let replaced = root.components().replace(&comp_v1, comp_v2);
    assert_eq!(replaced.len(), 1);
    parent_fiber.await_active().await.unwrap();
    root.flush().await;

    let child_ctx_v2 = child_ctx_slot_v2.lock().unwrap().clone().unwrap();
    assert_eq!(child_ctx_v2.service::<Beta>().unwrap().tag, "b1");
    assert_eq!(
        child_ctx_v2.service::<Alpha>().unwrap_err().kind,
        AccessErrorKind::NotInjected
    );

    // 5. `dispose` of `beta` transitions parent to inactive -> `InactiveContext` error on lookup.
    beta_provider.dispose().await.unwrap();
    root.flush().await;
    assert_eq!(
        parent_fiber.ctx().service::<Beta>().unwrap_err().kind,
        AccessErrorKind::InactiveContext
    );

    // Re-providing `beta` restores active admission snapshot.
    let beta_provider_2 = root
        .use_component(Component::new(|c| {
            let _ = c.provide(Arc::new(Beta { tag: "b2" }))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    beta_provider_2.await_active().await.unwrap();
    parent_fiber.await_active().await.unwrap();
    root.flush().await;
    assert_eq!(parent_fiber.ctx().service::<Beta>().unwrap().tag, "b2");

    // 6. Type mismatch error preserved through flat typed lookup.
    let wrong_disp = root.provide_named("wrong_type", Arc::new(42u32)).unwrap();
    let mismatch_fiber = root
        .inject(["wrong_type"], |ctx| {
            let err = ctx.service_named::<String>("wrong_type").unwrap_err();
            assert_eq!(err.kind, AccessErrorKind::TypeMismatch);
            Ok(EffectOutput::None)
        })
        .unwrap();
    mismatch_fiber.await_active().await.unwrap();

    wrong_disp.dispose().await.unwrap();
    beta_provider_2.dispose().await.unwrap();
    alpha_provider.dispose().await.unwrap();
    parent_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn deep_fiber_tree_context_tables_and_multithreaded_reads() {
    let root = Context::new();
    let _svc = root.provide(Arc::new(SharedSvc { version: 77 })).unwrap();

    // Build a 64-level deep fiber chain and 128-level deep meta/isolate/intercept tables.
    let mut current_ctx = root.clone();
    for i in 0..128usize {
        current_ctx = current_ctx
            .extend_with(format!("k{i}"), i)
            .isolate_named(format!("other_svc_{i}"), None);
    }
    assert_eq!(*current_ctx.meta::<usize>("k0").unwrap(), 0);
    assert_eq!(*current_ctx.meta::<usize>("k127").unwrap(), 127);

    let top_fiber = current_ctx
        .inject([SharedSvc::NAME], |_| Ok(EffectOutput::None))
        .unwrap();
    top_fiber.await_active().await.unwrap();

    let mut leaf_ctx = top_fiber.ctx();
    for _ in 0..64 {
        let next = leaf_ctx
            .use_component(Component::new(|_| Ok(EffectOutput::None)))
            .unwrap();
        next.await_active().await.unwrap();
        leaf_ctx = next.ctx();
    }

    // 8 threads concurrently reading `ctx.service::<SharedSvc>()` on the depth-64 leaf fiber.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let ctx = leaf_ctx.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..2_000 {
                let svc = ctx.service::<SharedSvc>().unwrap();
                assert_eq!(svc.version, 77);
                assert_eq!(*ctx.meta::<usize>("k0").unwrap(), 0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn context_spawn_drives_background_tasks_while_fiber_dispose_stays_lazy() {
    use cordis_core::Spawner;
    use futures_util::future::BoxFuture;
    use std::sync::atomic::AtomicBool;

    // 1. Cooperative mode: `Context::spawn` runs when `ctx.tick()` / `ctx.flush()` is polled.
    let root = Context::new();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_cb = Arc::clone(&ran);
    root.spawn(Box::pin(async move {
        ran_cb.store(true, Ordering::SeqCst);
    }));
    assert!(!ran.load(Ordering::SeqCst));
    root.tick().await;
    assert!(ran.load(Ordering::SeqCst));

    // 2. `Fiber::dispose` remains lazy until polled.
    let disposed = Arc::new(AtomicBool::new(false));
    let disposed_cb = Arc::clone(&disposed);
    let fiber = root
        .use_component(Component::new(move |_| {
            let d = Arc::clone(&disposed_cb);
            Ok(EffectOutput::sync(move || {
                d.store(true, Ordering::SeqCst);
                Ok(())
            }))
        }))
        .unwrap();
    fiber.await_active().await.unwrap();

    let dispose_fut = fiber.dispose();
    root.flush().await;
    assert!(
        !disposed.load(Ordering::SeqCst),
        "Fiber::dispose must stay lazy until polled"
    );
    dispose_fut.await.unwrap();
    assert!(disposed.load(Ordering::SeqCst));

    // 3. External Spawner mode: `Context::spawn` hands off immediately.
    struct TokioSpawner(tokio::runtime::Handle);
    impl Spawner for TokioSpawner {
        fn spawn(&self, fut: BoxFuture<'static, ()>) {
            self.0.spawn(fut);
        }
    }

    let ext_root = Context::with_spawner(Arc::new(TokioSpawner(tokio::runtime::Handle::current())));
    let (tx, rx) = tokio::sync::oneshot::channel::<usize>();
    ext_root.spawn(Box::pin(async move {
        let _ = tx.send(99);
    }));
    assert_eq!(rx.await.unwrap(), 99);
}

#[tokio::test]
async fn lazy_admission_scales_with_hundreds_of_child_fibers_and_preserves_isolation() {
    use cordis_core::AccessErrorKind;

    let root = Context::new();

    // Create 250 child fibers across non-isolated and isolated branches.
    let mut non_isolated_contexts = Vec::with_capacity(200);
    for i in 0..200 {
        let child_ctx = root.extend();
        let comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("child-{i}"));
        let fiber = child_ctx.use_component(comp).unwrap();
        non_isolated_contexts.push(fiber.ctx().clone());
    }

    // Create an isolated branch with its own provider and another isolated branch without one.
    let iso_with_provider = root.isolate_named(SharedSvc::NAME, None);
    let mut iso_with_provider_children = Vec::with_capacity(25);
    for i in 0..25 {
        let comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("iso-a-{i}"));
        let fiber = iso_with_provider.use_component(comp).unwrap();
        iso_with_provider_children.push(fiber.ctx().clone());
    }

    let iso_empty = root.isolate_named(SharedSvc::NAME, None);
    let mut iso_empty_children = Vec::with_capacity(25);
    for i in 0..25 {
        let comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("iso-b-{i}"));
        let fiber = iso_empty.use_component(comp).unwrap();
        iso_empty_children.push(fiber.ctx().clone());
    }

    root.flush().await;

    // Before registration: none of the contexts see SharedSvc.
    assert!(!root.services().has_property(SharedSvc::NAME));
    assert_eq!(
        root.service::<SharedSvc>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(non_isolated_contexts[0].service::<SharedSvc>().is_err());
    assert!(
        iso_with_provider_children[0]
            .service::<SharedSvc>()
            .is_err()
    );

    // Register on root and on iso_with_provider.
    let root_disp = root.provide(Arc::new(SharedSvc { version: 1 })).unwrap();
    let _iso_disp = iso_with_provider
        .provide(Arc::new(SharedSvc { version: 99 }))
        .unwrap();

    // Verify all non-isolated children see version 1 via typed, named, and has_property lookups.
    for ctx in &non_isolated_contexts {
        assert!(ctx.services().has_property(SharedSvc::NAME));
        assert_eq!(ctx.service::<SharedSvc>().unwrap().version, 1);
        assert_eq!(
            ctx.service_named::<SharedSvc>(SharedSvc::NAME)
                .unwrap()
                .version,
            1
        );
    }

    // Isolated branch with provider sees version 99.
    for ctx in &iso_with_provider_children {
        assert_eq!(ctx.service::<SharedSvc>().unwrap().version, 99);
        assert_eq!(
            ctx.service_named::<SharedSvc>(SharedSvc::NAME)
                .unwrap()
                .version,
            99
        );
    }

    // Isolated branch without provider still cannot resolve SharedSvc.
    for ctx in &iso_empty_children {
        assert_eq!(
            ctx.service::<SharedSvc>().unwrap_err().kind,
            AccessErrorKind::NotInjected
        );
        assert_eq!(
            ctx.service_named::<SharedSvc>(SharedSvc::NAME)
                .unwrap_err()
                .kind,
            AccessErrorKind::NotInjected
        );
    }

    // Dispose root service -> non-isolated children immediately fail resolution,
    // while isolated branch retains version 99.
    root_disp.dispose().await.unwrap();
    assert_eq!(
        root.service::<SharedSvc>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    for ctx in &non_isolated_contexts {
        assert!(ctx.service::<SharedSvc>().is_err());
        assert!(ctx.service_named::<SharedSvc>(SharedSvc::NAME).is_err());
    }
    assert_eq!(
        iso_with_provider_children[0]
            .service::<SharedSvc>()
            .unwrap()
            .version,
        99
    );

    // Re-register on root with version 2 -> all non-isolated children observe version 2.
    let _root_disp2 = root.provide(Arc::new(SharedSvc { version: 2 })).unwrap();
    for ctx in &non_isolated_contexts {
        assert_eq!(ctx.service::<SharedSvc>().unwrap().version, 2);
    }
}
