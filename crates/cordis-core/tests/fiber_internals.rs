#![cfg(not(target_arch = "wasm32"))]

use cordis_core::RealmId;
use cordis_core::component::Component;
use cordis_core::context::Context;
use cordis_core::error::{AccessErrorKind, CoreError, FiberErrorCode};
use cordis_core::fiber::*;
use cordis_core::lock::lock;
use cordis_core::reflect::ServiceImpl;
use cordis_core::service::Service;
use std::any::TypeId;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

#[tokio::test]
async fn child_fiber_handle_rejects_dispose_sync_and_recovers_with_dispose_await() {
    let root = Context::new();
    let cleaned = Arc::new(AtomicBool::new(false));
    let cleaned_cb = Arc::clone(&cleaned);

    let child = root
        .use_component(
            Component::new(move |_ctx| {
                let c = Arc::clone(&cleaned_cb);
                Ok(EffectOutput::sync(move || {
                    c.store(true, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .with_name("child-plugin"),
        )
        .unwrap();
    child.await_active().await.unwrap();

    let parent_disposer = child
        .parent_disposer()
        .expect("child fiber must have a parent_disposer");

    let err = parent_disposer
        .dispose_sync()
        .expect_err("child fiber parent_disposer must reject dispose_sync");
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
        other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
    }

    // Child fiber remains active and undisposed after rejected dispose_sync.
    assert_eq!(child.state(), FiberState::Active);
    assert!(!cleaned.load(Ordering::SeqCst));
    assert!(!parent_disposer.is_disposed());

    // Subsequent async dispose runs full teardown.
    parent_disposer.dispose().await.unwrap();
    assert_eq!(child.state(), FiberState::Disposed);
    assert!(cleaned.load(Ordering::SeqCst));
}

struct CountingWake(std::sync::atomic::AtomicUsize);
impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn custom_futures_deduplicate_repeated_waker_polls() {
    let waker = Waker::from(Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(
        0,
    ))));
    let mut cx = TaskContext::from_waker(&waker);

    // 1. AbortedFuture
    let signal = AbortSignal::new_for_test();
    let mut aborted_fut = signal.aborted();
    for _ in 0..100 {
        assert!(Pin::new(&mut aborted_fut).poll(&mut cx).is_pending());
    }
    assert_eq!(signal.waker_count(), 1);

    // 2. SettleFuture & 3. WaitInertia (fiber with inertia)
    let root = Context::new();
    let child = root
        .use_component(Component::new_async(|_ctx| {
            Box::pin(futures_util::future::pending::<
                Result<EffectOutput, CoreError>,
            >())
        }))
        .unwrap();
    // Drive initial YieldNow so the fiber is actively Loading with inertia.
    let mut settle_fut = child.settle();
    for _ in 0..100 {
        assert!(Pin::new(&mut settle_fut).poll(&mut cx).is_pending());
    }
    assert_eq!(child.inertia_waiter_count(), 1);

    let mut wait_inertia = child.wait_inertia();
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_inertia).poll(&mut cx).is_pending());
    }
    assert_eq!(child.inertia_waiter_count(), 1);

    // 4. WaitTasks (fiber with an active task)
    let _task = child
        .task(futures_util::future::pending::<()>())
        .expect("loading fiber accepts task");
    let mut wait_tasks = child.wait_tasks();
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_tasks).poll(&mut cx).is_pending());
    }
    assert_eq!(child.task_waiter_count(), 1);

    // 5. WaitRelease (provider fiber with a dependent fiber)
    let provider_root = Context::new();
    provider_root
        .provide_named("dep_svc", Arc::new(1u32))
        .unwrap();
    let consumer = provider_root
        .inject(["dep_svc"], |_ctx| Ok(EffectOutput::None))
        .unwrap();
    // Poll consumer's settle until active so it attaches as a dependent on `dep_svc`.
    let mut consumer_settle = consumer.settle();
    let mut settled = false;
    for _ in 0..10 {
        if Pin::new(&mut consumer_settle).poll(&mut cx).is_ready() {
            settled = true;
            break;
        }
    }
    assert!(settled);
    assert!(provider_root.fiber().has_provision_dependents());
    let mut wait_release = provider_root.fiber().wait_release();
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_release).poll(&mut cx).is_pending());
    }
    assert_eq!(provider_root.fiber().release_waiter_count(), 1);
}

#[tokio::test]
async fn fiber_disposables_btree_preserves_lifo_after_out_of_order_removals() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    let mut handles = Vec::new();
    for i in 1..=6 {
        let ord = Arc::clone(&order);
        let d = root
            .effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        lock(&ord).push(i);
                        Ok(())
                    }))
                },
                Some("item"),
            )
            .unwrap();
        handles.push(d);
    }

    // Remove entries out of order: dispose #3 early, leak #5, dispose #1 early.
    handles[2].dispose_sync().unwrap();
    root.fiber().leak(&handles[4]);
    handles[0].dispose_sync().unwrap();

    // Early disposals recorded 3 then 1; remaining keys in BTreeMap are 2, 4, 6.
    assert_eq!(*lock(&order), vec![3, 1]);
    assert_eq!(root.fiber().disposable_count(), 3);

    // Unloading root must dispose remaining entries in strict LIFO order: 6, 4, 2.
    root.fiber().dispose().await.unwrap();
    assert_eq!(*lock(&order), vec![3, 1, 6, 4, 2]);
}

#[tokio::test]
async fn task_guard_drop_and_fiber_ops_recover_from_poisoned_data_lock() {
    let root = Context::new();
    let fiber = root.fiber().clone();

    // Start a fiber task that yields Pending once so TaskGuard is constructed and live.
    let mut task_fut = fiber
        .task(async {
            std::future::pending::<()>().await;
        })
        .unwrap();
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(matches!(task_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(fiber.active_task_count(), 1);

    // Deliberately poison fiber.inner.data RwLock.
    let poison_fiber = fiber.clone();
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        poison_fiber.with_data_write_lock(|| {
            panic!("simulated plugin panic while holding fiber data lock");
        });
    }));
    assert!(poison_res.is_err());
    assert!(fiber.is_data_poisoned());

    // Drop the live TaskGuard during panic unwinding: must not double-panic abort.
    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _live_task = task_fut;
        panic!("unwind while dropping TaskGuard on poisoned fiber lock");
    }));
    assert!(unwind_res.is_err());

    // TaskGuard::drop recovered the poisoned lock and decremented active_tasks.
    assert_eq!(fiber.active_task_count(), 0);

    // Subsequent fiber operations continue to work normally.
    assert_eq!(fiber.state(), FiberState::Active);
    let ran = Arc::new(AtomicBool::new(false));
    let ran_clone = Arc::clone(&ran);
    let next_task = fiber
        .task(async move {
            ran_clone.store(true, Ordering::SeqCst);
            42_u32
        })
        .unwrap();
    assert_eq!(next_task.await, 42);
    assert!(ran.load(Ordering::SeqCst));

    let disposed = Arc::new(AtomicBool::new(false));
    let disposed_clone = Arc::clone(&disposed);
    root.effect(
        move || {
            Ok(EffectOutput::sync(move || {
                disposed_clone.store(true, Ordering::SeqCst);
                Ok(())
            }))
        },
        Some("post-poison-effect"),
    )
    .unwrap();

    fiber.dispose().await.unwrap();
    assert!(disposed.load(Ordering::SeqCst));
}

#[test]
fn abort_slab_reuses_slots_for_10000_scoped_listeners() {
    let controller = AbortController::new();
    let signal = controller.signal();
    let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    for i in 0..10_000usize {
        let fired_clone = Arc::clone(&fired);
        if i % 2 == 0 {
            let sub = signal.on_abort_scoped(move || {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            });
            assert_eq!(signal.listener_count(), 1);
            drop(sub);
        } else {
            let sub = signal.on_abort_with_reason_scoped(move |_reason| {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            });
            assert_eq!(signal.listener_count(), 1);
            drop(sub);
        }
        assert_eq!(signal.listener_count(), 0);
    }

    // Sequential register/drop must reuse slot 0 in O(1) without growing the backing vec.
    assert_eq!(signal.listener_slot_count(), 1);

    // Batch register, interleaved drop, re-register, then drop all: backing vec stays bounded.
    let mut subs: Vec<Option<AbortSubscription>> = (0..64)
        .map(|_| {
            let fired_clone = Arc::clone(&fired);
            Some(signal.on_abort_scoped(move || {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            }))
        })
        .collect();
    assert_eq!(signal.listener_count(), 64);
    assert_eq!(signal.listener_slot_count(), 64);

    for idx in (0..64).step_by(2) {
        subs[idx].take();
    }
    assert_eq!(signal.listener_count(), 32);

    let mut replacement = Vec::new();
    for _ in 0..32 {
        let fired_clone = Arc::clone(&fired);
        replacement.push(signal.on_abort_with_reason_scoped(move |_| {
            fired_clone.fetch_add(1, Ordering::SeqCst);
        }));
    }
    assert_eq!(signal.listener_count(), 64);
    assert_eq!(signal.listener_slot_count(), 64);

    drop(subs);
    drop(replacement);
    assert_eq!(signal.listener_count(), 0);

    controller.abort_with_reason("done");
    assert_eq!(fired.load(Ordering::SeqCst), 0);
}

#[test]
fn abort_slab_stale_generation_guard_never_removes_reused_slot() {
    let controller = AbortController::new();
    let signal = controller.signal();

    let sub_a = signal.on_abort_scoped(|| {});
    let (slot_a, gen_a) = sub_a.slot_and_generation();
    drop(sub_a);
    assert_eq!(signal.listener_count(), 0);

    let received = Arc::new(Mutex::new(None::<String>));
    let received_clone = Arc::clone(&received);
    let sub_b = signal.on_abort_with_reason_scoped(move |reason| {
        *lock(&received_clone) = Some(reason.to_owned());
    });
    let (slot_b, gen_b) = sub_b.slot_and_generation();
    assert_eq!(slot_b, slot_a);
    assert_ne!(gen_b, gen_a);
    assert_eq!(signal.listener_count(), 1);

    // Dropping a stale guard with the old generation must NOT remove sub_b.
    let stale = signal.stale_subscription(slot_a, gen_a);
    drop(stale);
    assert_eq!(signal.listener_count(), 1);

    controller.abort_with_reason("expected-reason");
    assert_eq!(lock(&received).as_deref(), Some("expected-reason"));
    assert_eq!(signal.listener_count(), 0);
    drop(sub_b);
}

#[test]
fn abort_subscription_drop_inside_callback_is_lock_safe() {
    let controller = AbortController::new();
    let signal = controller.signal();

    let other_slot: Arc<Mutex<Option<AbortSubscription>>> = Arc::new(Mutex::new(None));
    let other_for_cb = Arc::clone(&other_slot);
    let ran = Arc::new(Mutex::new(None::<String>));
    let ran_clone = Arc::clone(&ran);

    let sub1 = signal.on_abort_with_reason_scoped(move |reason| {
        // Dropping another subscription on the same AbortSignal inside the callback must not deadlock.
        let _ = lock(&other_for_cb).take();
        *lock(&ran_clone) = Some(reason.to_owned());
    });
    let sub2 = signal.on_abort_scoped(|| {});
    *lock(&other_slot) = Some(sub2);
    assert_eq!(signal.listener_count(), 2);

    controller.abort_with_reason("reentrant-cancel");
    assert_eq!(lock(&ran).as_deref(), Some("reentrant-cancel"));
    assert_eq!(signal.listener_count(), 0);
    drop(sub1);
}

#[test]
fn abort_on_abort_with_reason_has_no_reference_cycle() {
    let controller = AbortController::new();
    let signal = controller.signal();
    let weak = signal.weak_inner();

    signal.on_abort_with_reason(|_reason| {});
    signal.on_abort_with_reason_scoped(|_reason| {}).detach();
    assert_eq!(signal.listener_count(), 2);
    assert!(weak.upgrade().is_some());

    drop(signal);
    drop(controller);

    // No strong Arc<AbortInner> cycle exists inside listeners, so AbortInner frees immediately.
    assert_eq!(weak.strong_count(), 0);
    assert!(weak.upgrade().is_none());
}

#[test]
fn abort_subscription_detach_and_already_aborted_behavior() {
    let controller = AbortController::new();
    let signal = controller.signal();

    let got = Arc::new(Mutex::new(None::<String>));
    let got_clone = Arc::clone(&got);
    signal
        .on_abort_with_reason_scoped(move |reason| {
            *lock(&got_clone) = Some(reason.to_owned());
        })
        .detach();
    assert_eq!(signal.listener_count(), 1);

    controller.abort_with_reason("shutdown");
    assert_eq!(lock(&got).as_deref(), Some("shutdown"));
    assert_eq!(signal.listener_count(), 0);

    let immediate = Arc::new(Mutex::new(None::<String>));
    let immediate_clone = Arc::clone(&immediate);
    let sub = signal.on_abort_with_reason_scoped(move |reason| {
        *lock(&immediate_clone) = Some(reason.to_owned());
    });
    assert_eq!(lock(&immediate).as_deref(), Some("shutdown"));
    assert_eq!(signal.listener_count(), 0);
    drop(sub);
}

#[test]
fn atomic_fiber_state_round_trips_all_seven_variants() {
    let variants = [
        FiberState::Pending,
        FiberState::Loading,
        FiberState::Active,
        FiberState::Failed,
        FiberState::Disposed,
        FiberState::Unloading,
        FiberState::Updating,
    ];
    let cell = AtomicFiberState::new(FiberState::Pending);
    for state in variants {
        cell.store(state);
        assert_eq!(cell.load(), state);
        assert_eq!(FiberState::from_u8(state.to_u8()), state);
    }
}

#[tokio::test]
async fn mount_and_dispose_cycle_uses_at_most_two_dep_graph_writes_and_one_admission_rebuild() {
    let root = Context::new();
    root.provide_named("dep_a", Arc::new(1u32)).unwrap();

    // Reset counter after root setup and initial provision.
    root.components().reset_dep_graph_write_count();

    // 1. Satisfied inject path: new_child + load + active + dispose.
    let comp = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("single-pass-child")
        .with_inject(["dep_a"]);
    let fiber = root.use_component(comp).unwrap();

    // Registering the child acquires dep_graph write lock exactly once (no duplicate update_fiber_injects)
    // and coalesces initial inject + commit into a single local_admission rebuild.
    assert_eq!(root.components().dep_graph_write_count(), 1);
    assert_eq!(fiber.local_admission_rebuilds(), 1);

    // Transitioning Loading -> Active does not acquire dep_graph write lock, yet snapshot sees Active.
    fiber.await_active().await.unwrap();
    assert_eq!(root.components().dep_graph_write_count(), 1);
    let snap_active = root.dependency_graph();
    let active_node = snap_active
        .nodes
        .iter()
        .find(|n| n.fiber_id == fiber.id())
        .expect("active fiber should be in snapshot");
    assert_eq!(active_node.state, FiberState::Active);

    // Disposing acquires dep_graph write lock once more (dispose_fiber); Unloading -> Disposed
    // transitions do not acquire dep_graph write lock, yet snapshot sees Disposed.
    fiber.dispose().await.unwrap();
    assert_eq!(root.components().dep_graph_write_count(), 2);
    let snap_disposed = root.dependency_graph();
    let disposed_node = snap_disposed
        .nodes
        .iter()
        .find(|n| n.fiber_id == fiber.id())
        .expect("disposed fiber should be in snapshot");
    assert_eq!(disposed_node.state, FiberState::Disposed);

    // 2. Pending inject path: new_child still acquires dep_graph write lock once and rebuilds
    // local_admission exactly once.
    root.components().reset_dep_graph_write_count();
    let pending_comp = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("pending-child")
        .with_inject(["missing_dep"]);
    let pending_fiber = root.use_component(pending_comp).unwrap();
    assert_eq!(root.components().dep_graph_write_count(), 1);
    assert_eq!(pending_fiber.local_admission_rebuilds(), 1);
    let snap_pending = root.dependency_graph();
    let pending_node = snap_pending
        .nodes
        .iter()
        .find(|n| n.fiber_id == pending_fiber.id())
        .expect("pending fiber should be in snapshot");
    assert_eq!(pending_node.state, FiberState::Pending);

    pending_fiber.dispose().await.unwrap();
    assert_eq!(root.components().dep_graph_write_count(), 2);
}

#[tokio::test]
async fn fiber_lifecycle_listener_does_not_observe_uncommitted_injected_dependency() {
    struct InjectedSvc(u32);
    impl Service for InjectedSvc {
        const NAME: &'static str = "injected_svc";
        type Metadata = ();
    }

    let root = Context::new();
    root.provide_named("dep_a", Arc::new(42u32)).unwrap();
    root.provide(Arc::new(InjectedSvc(7))).unwrap();

    let observed = Arc::new(Mutex::new(Vec::<(
        FiberState,
        Result<u32, AccessErrorKind>,
        Result<u32, AccessErrorKind>,
    )>::new()));
    let observed_clone = Arc::clone(&observed);
    let _sub = root
        .components()
        .on_fiber(move |fiber| {
            let ctx = fiber.ctx();
            let named = ctx
                .service_named::<u32>("dep_a")
                .map(|v| *v)
                .map_err(|e| e.kind);
            let typed = ctx
                .service::<InjectedSvc>()
                .map(|v| v.0)
                .map_err(|e| e.kind);
            lock(&observed_clone).push((fiber.state(), named, typed));
            Ok(())
        })
        .unwrap();

    // Even when all injected dependencies are already provided on the parent, the synchronous
    // FiberLifecycleEvent runs before advance_inactive/try_commit and must not leak them.
    let satisfied_comp = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("satisfied-inject-child")
        .with_inject(["dep_a", InjectedSvc::NAME]);
    let satisfied_fiber = root.use_component(satisfied_comp).unwrap();

    assert_eq!(
        *lock(&observed),
        vec![(
            FiberState::Pending,
            Err(AccessErrorKind::InactiveContext),
            Err(AccessErrorKind::InactiveContext),
        )]
    );

    satisfied_fiber.await_active().await.unwrap();
    assert_eq!(
        satisfied_fiber
            .ctx()
            .service_named::<u32>("dep_a")
            .map(|v| *v),
        Ok(42)
    );
    assert_eq!(
        satisfied_fiber.ctx().service::<InjectedSvc>().map(|v| v.0),
        Ok(7)
    );

    // When another dependency is missing, the child stays pending and never leaks dep_a.
    lock(&observed).clear();
    let pending_comp = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("pending-inject-child")
        .with_inject(["dep_a", "missing_dep"]);
    let pending_fiber = root.use_component(pending_comp).unwrap();

    assert_eq!(
        *lock(&observed),
        vec![(
            FiberState::Pending,
            Err(AccessErrorKind::InactiveContext),
            Ok(7),
        )]
    );
    assert_eq!(
        pending_fiber
            .ctx()
            .service_named::<u32>("dep_a")
            .map(|v| *v)
            .map_err(|e| e.kind),
        Err(AccessErrorKind::InactiveContext)
    );

    pending_fiber.dispose().await.unwrap();
    satisfied_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn fiber_lifecycle_listener_does_not_observe_isolated_parent_service() {
    struct IsolatedSvc;
    impl Service for IsolatedSvc {
        const NAME: &'static str = "isolated_svc";
        type Metadata = ();
    }

    let root = Context::new();
    root.provide_named("iso_named", Arc::new(99u32)).unwrap();
    root.provide(Arc::new(IsolatedSvc)).unwrap();

    let observed = Arc::new(Mutex::new(Vec::<(
        FiberState,
        Result<u32, AccessErrorKind>,
        Result<(), AccessErrorKind>,
        bool,
        bool,
    )>::new()));
    let observed_clone = Arc::clone(&observed);
    let _sub = root
        .components()
        .on_fiber(move |fiber| {
            let ctx = fiber.ctx();
            let named = ctx
                .service_named::<u32>("iso_named")
                .map(|v| *v)
                .map_err(|e| e.kind);
            let typed = ctx.service::<IsolatedSvc>().map(|_| ()).map_err(|e| e.kind);
            let get_named = ctx.get_named::<u32>("iso_named").is_some();
            let get_typed = ctx.get_service::<IsolatedSvc>().is_some();
            lock(&observed_clone).push((fiber.state(), named, typed, get_named, get_typed));
            Ok(())
        })
        .unwrap();

    let isolated = root
        .isolate_named("iso_named", None)
        .isolate::<IsolatedSvc>(None);
    let comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("isolated-child");
    let fiber = isolated.use_component(comp).unwrap();

    assert_eq!(
        *lock(&observed),
        vec![(
            FiberState::Pending,
            Err(AccessErrorKind::NotInjected),
            Err(AccessErrorKind::NotInjected),
            false,
            false,
        )]
    );

    fiber.await_active().await.unwrap();
    assert_eq!(
        fiber
            .ctx()
            .service_named::<u32>("iso_named")
            .map(|v| *v)
            .map_err(|e| e.kind),
        Err(AccessErrorKind::NotInjected)
    );
    assert_eq!(
        fiber
            .ctx()
            .service::<IsolatedSvc>()
            .map(|_| ())
            .map_err(|e| e.kind),
        Err(AccessErrorKind::NotInjected)
    );
    assert!(fiber.ctx().get_named::<u32>("iso_named").is_none());
    assert!(fiber.ctx().get_service::<IsolatedSvc>().is_none());

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn unrelated_sibling_injection_causes_zero_cross_subtree_invalidation() {
    struct DbSvc(u32);
    impl Service for DbSvc {
        const NAME: &'static str = "db_typed";
        type Metadata = ();
    }

    let root = Context::new();
    root.provide_named("db", Arc::new(100u32)).unwrap();
    root.provide(Arc::new(DbSvc(200))).unwrap();

    // Build a deep chain of depth 16 and attach multiple leaves.
    let mut cursor_ctx = root.clone();
    let mut chain = Vec::new();
    for i in 0..16 {
        let f = cursor_ctx
            .use_component(
                Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("chain-{i}")),
            )
            .unwrap();
        f.await_active().await.unwrap();
        cursor_ctx = f.ctx();
        chain.push(f);
    }

    let mut leaves = Vec::new();
    for i in 0..8 {
        let leaf = cursor_ctx
            .use_component(
                Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("leaf-{i}")),
            )
            .unwrap();
        leaf.await_active().await.unwrap();
        leaves.push(leaf);
    }

    // Warm up named and typed admission caches on all leaves.
    for leaf in &leaves {
        let ctx = leaf.ctx();
        assert_eq!(*ctx.service_named::<u32>("db").unwrap(), 100);
        assert_eq!(ctx.service::<DbSvc>().unwrap().0, 200);
    }

    let named_epochs_before: Vec<u64> =
        leaves.iter().map(|leaf| leaf.service_epoch("db")).collect();
    let typed_epochs_before: Vec<u64> = leaves
        .iter()
        .map(|leaf| leaf.service_epoch(DbSvc::NAME))
        .collect();
    let reads_before: Vec<usize> = leaves
        .iter()
        .map(|leaf| leaf.local_admission_reads())
        .collect();

    // Create an unrelated sibling fiber off root that injects both services.
    let sibling = root
        .use_component(
            Component::new(|_ctx| Ok(EffectOutput::None))
                .with_name("unrelated-sibling")
                .with_inject(["db", DbSvc::NAME]),
        )
        .unwrap();
    sibling.await_active().await.unwrap();
    assert_eq!(sibling.local_admission_rebuilds(), 1);

    // Unrelated sibling mutation must not bump epochs or cause cache misses on deep leaves.
    for (idx, leaf) in leaves.iter().enumerate() {
        assert_eq!(leaf.service_epoch("db"), named_epochs_before[idx]);
        assert_eq!(leaf.service_epoch(DbSvc::NAME), typed_epochs_before[idx]);
        let ctx = leaf.ctx();
        assert_eq!(*ctx.service_named::<u32>("db").unwrap(), 100);
        assert_eq!(ctx.service::<DbSvc>().unwrap().0, 200);
        assert_eq!(leaf.local_admission_reads(), reads_before[idx]);
    }

    // Mutating an ancestor of the deep leaves (providing a new isolated value on chain[0])
    // invalidates the subtree and is observed immediately without affecting the sibling.
    let sibling_epoch_before = sibling.service_epoch("db");
    let isolated_ctx = chain[0].ctx().isolate_named("db", None);
    let child_under_iso = isolated_ctx
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("iso-sub-child"))
        .unwrap();
    child_under_iso.await_active().await.unwrap();
    assert!(child_under_iso.ctx().get_named::<u32>("db").is_none());
    isolated_ctx.provide_named("db", Arc::new(300u32)).unwrap();
    assert_eq!(
        *child_under_iso.ctx().service_named::<u32>("db").unwrap(),
        300
    );
    assert_eq!(sibling.service_epoch("db"), sibling_epoch_before);

    sibling.dispose().await.unwrap();
    chain[0].dispose().await.unwrap();
}

#[tokio::test]
async fn cold_fanout_populates_intermediate_ancestor_caches_in_o_depth_plus_leaves() {
    let root = Context::new();
    root.provide_named("db", Arc::new(42u32)).unwrap();

    let depth = 16usize;
    let fanout = 32usize;

    let mut cursor_ctx = root.clone();
    let mut ancestors = Vec::with_capacity(depth);
    for i in 0..depth {
        let f = cursor_ctx
            .use_component(
                Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("ancestor-{i}")),
            )
            .unwrap();
        f.await_active().await.unwrap();
        cursor_ctx = f.ctx();
        ancestors.push(f);
    }

    let mut leaves = Vec::with_capacity(fanout);
    for i in 0..fanout {
        let leaf = cursor_ctx
            .use_component(
                Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("leaf-{i}")),
            )
            .unwrap();
        leaf.await_active().await.unwrap();
        leaves.push(leaf);
    }

    // Before any leaf resolves "db", intermediate ancestors have empty named caches.
    for anc in &ancestors {
        assert!(!anc.has_cached_named_admission("db"));
        assert_eq!(anc.local_admission_reads(), 0);
    }

    // First leaf walks up the full depth and populates every intermediate ancestor's cache.
    assert_eq!(*leaves[0].ctx().service_named::<u32>("db").unwrap(), 42);
    for anc in &ancestors {
        assert!(anc.has_cached_named_admission("db"));
        assert_eq!(anc.local_admission_reads(), 1);
    }

    // Remaining M - 1 leaves hit the immediate parent's memoized cache without reading
    // `local_admission` on any ancestor again: total ancestor local reads stay O(D).
    for leaf in &leaves[1..] {
        assert_eq!(*leaf.ctx().service_named::<u32>("db").unwrap(), 42);
        assert_eq!(leaf.local_admission_reads(), 1);
    }
    for anc in &ancestors {
        assert_eq!(anc.local_admission_reads(), 1);
    }

    ancestors[0].dispose().await.unwrap();
}

#[tokio::test]
async fn deep_anonymous_fiber_chain_caches_inherited_name_in_o1_with_root_fallback() {
    let depth = 512usize;

    // 1. Deep anonymous chain under root falls back to "root" with zero cache misses.
    let root_anon = Context::new();
    assert_eq!(root_anon.fiber().name(), "root");
    assert_eq!(root_anon.runtime_name_epoch(), 1);

    let mut cursor = root_anon.clone();
    let mut anon_fibers = Vec::with_capacity(depth);
    for _ in 0..depth {
        let child = cursor
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
            .unwrap();
        cursor = child.ctx();
        anon_fibers.push(child);
    }
    let anon_leaf = anon_fibers.last().unwrap();
    assert_eq!(anon_leaf.name(), "root");
    assert_eq!(format!("{:?}", anon_leaf.ctx()), "Context <root>");
    assert_eq!(anon_leaf.name_cache_misses(), 0);
    assert_eq!(root_anon.runtime_name_epoch(), 1);
    anon_fibers[0].dispose().await.unwrap();

    // 2. Deep anonymous chain under a named ancestor inherits that name in O(1).
    let root_named = Context::new();
    let named_ancestor = root_named
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("service-root"))
        .unwrap();
    let mut cursor = named_ancestor.ctx();
    let mut named_chain = Vec::with_capacity(depth);
    for _ in 0..depth {
        let child = cursor
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
            .unwrap();
        cursor = child.ctx();
        named_chain.push(child);
    }
    let named_leaf = named_chain.last().unwrap();
    assert_eq!(named_leaf.name(), "service-root");
    assert_eq!(format!("{:?}", named_leaf.ctx()), "Context <service-root>");
    for fiber in &named_chain {
        assert_eq!(fiber.name_cache_misses(), 0);
    }
    assert_eq!(root_named.runtime_name_epoch(), 1);
    named_ancestor.dispose().await.unwrap();
}

#[tokio::test]
async fn replace_runtime_updates_descendant_names_and_skips_epoch_bump_when_unchanged() {
    let root = Context::new();
    let epoch = || root.runtime_name_epoch();
    assert_eq!(epoch(), 1);

    let comp_v1 = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("alpha");
    let ancestor = root.use_component(comp_v1.clone()).unwrap();
    ancestor.await_active().await.unwrap();

    let mut cursor = ancestor.ctx();
    let mut descendants = Vec::new();
    for _ in 0..16 {
        let child = cursor
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
            .unwrap();
        child.await_active().await.unwrap();
        cursor = child.ctx();
        descendants.push(child);
    }
    let leaf = descendants.last().unwrap();
    assert_eq!(ancestor.name(), "alpha");
    assert_eq!(leaf.name(), "alpha");
    assert_eq!(leaf.name_cache_misses(), 0);
    assert_eq!(epoch(), 1);

    // Replacing with the same display name must NOT bump runtime_name_epoch.
    let comp_same_name = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("alpha");
    let replaced = root.components().replace(&comp_v1, comp_same_name.clone());
    assert_eq!(replaced.len(), 1);
    assert_eq!(epoch(), 1);
    assert_eq!(ancestor.name(), "alpha");
    assert_eq!(leaf.name(), "alpha");
    assert_eq!(leaf.name_cache_misses(), 0);

    // Replacing with a new display name bumps runtime_name_epoch once and refreshes descendants.
    let comp_renamed = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("beta");
    let replaced = root
        .components()
        .replace(&comp_same_name, comp_renamed.clone());
    assert_eq!(replaced.len(), 1);
    assert_eq!(epoch(), 2);
    assert_eq!(ancestor.name(), "beta");
    assert_eq!(leaf.name(), "beta");
    assert_eq!(format!("{:?}", leaf.ctx()), "Context <beta>");
    // Subsequent lookups hit the refreshed cache without additional misses.
    let misses_after_refresh = leaf.name_cache_misses();
    assert_eq!(misses_after_refresh, 1);
    assert_eq!(leaf.name(), "beta");
    assert_eq!(leaf.name_cache_misses(), misses_after_refresh);
    // Intermediate descendants populated during leaf refresh also hit O(1) cache.
    for mid in &descendants[..descendants.len() - 1] {
        assert_eq!(mid.name(), "beta");
        assert_eq!(mid.name_cache_misses(), 0);
    }

    // Replacing named ancestor with an anonymous component falls back to "root".
    let comp_anon = Component::new(|_ctx| Ok(EffectOutput::None));
    let replaced = root.components().replace(&comp_renamed, comp_anon.clone());
    assert_eq!(replaced.len(), 1);
    assert_eq!(epoch(), 3);
    assert_eq!(ancestor.name(), "root");
    assert_eq!(leaf.name(), "root");

    // Replacing anonymous component with another anonymous component does NOT bump epoch.
    let comp_anon_2 = Component::new(|_ctx| Ok(EffectOutput::None));
    let replaced = root.components().replace(&comp_anon, comp_anon_2);
    assert_eq!(replaced.len(), 1);
    assert_eq!(epoch(), 3);
    assert_eq!(ancestor.name(), "root");
    assert_eq!(leaf.name(), "root");

    ancestor.dispose().await.unwrap();
}

#[tokio::test]
async fn isolated_realm_mutations_do_not_invalidate_other_realms() {
    #[derive(Debug)]
    struct IsoSvc(u32);
    impl Service for IsoSvc {
        const NAME: &'static str = "iso_svc";
        type Metadata = ();
    }

    let root = Context::new();
    let root_db_disp = root.provide_named("db", Arc::new(10u32)).unwrap();
    let root_svc_disp = root.provide(Arc::new(IsoSvc(100))).unwrap();

    let iso_a = root.isolate_named("db", None).isolate::<IsoSvc>(None);
    let iso_b = root.isolate_named("db", None).isolate::<IsoSvc>(None);

    let child_a = iso_a
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("tenant-a"))
        .unwrap();
    let child_b = iso_b
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("tenant-b"))
        .unwrap();
    child_a.await_active().await.unwrap();
    child_b.await_active().await.unwrap();

    let child_a_db_disp = child_a.ctx().provide_named("db", Arc::new(20u32)).unwrap();
    let _child_a_svc_disp = child_a.ctx().provide(Arc::new(IsoSvc(200))).unwrap();
    let _child_b_db_disp = child_b.ctx().provide_named("db", Arc::new(30u32)).unwrap();
    let _child_b_svc_disp = child_b.ctx().provide(Arc::new(IsoSvc(300))).unwrap();

    // Warm caches in root and both isolated tenant realms.
    assert_eq!(*root.service_named::<u32>("db").unwrap(), 10);
    assert_eq!(root.service::<IsoSvc>().unwrap().0, 100);
    assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 20);
    assert_eq!(child_a.ctx().service::<IsoSvc>().unwrap().0, 200);
    assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
    assert_eq!(child_b.ctx().service::<IsoSvc>().unwrap().0, 300);

    let a_db_epoch = child_a.service_epoch("db");
    let a_svc_epoch = child_a.service_epoch(IsoSvc::NAME);
    let b_db_epoch = child_b.service_epoch("db");
    let b_svc_epoch = child_b.service_epoch(IsoSvc::NAME);
    let a_reads = child_a.local_admission_reads();
    let b_reads = child_b.local_admission_reads();

    // Mutating root realm must not bump isolated realm counters or cause cache misses.
    root_db_disp.dispose().await.unwrap();
    let _root_db_v2 = root.provide_named("db", Arc::new(11u32)).unwrap();
    root_svc_disp.dispose().await.unwrap();
    let _root_svc_v2 = root.provide(Arc::new(IsoSvc(101))).unwrap();

    assert_eq!(*root.service_named::<u32>("db").unwrap(), 11);
    assert_eq!(root.service::<IsoSvc>().unwrap().0, 101);
    assert_eq!(child_a.service_epoch("db"), a_db_epoch);
    assert_eq!(child_a.service_epoch(IsoSvc::NAME), a_svc_epoch);
    assert_eq!(child_b.service_epoch("db"), b_db_epoch);
    assert_eq!(child_b.service_epoch(IsoSvc::NAME), b_svc_epoch);
    assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 20);
    assert_eq!(child_a.ctx().service::<IsoSvc>().unwrap().0, 200);
    assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
    assert_eq!(child_b.ctx().service::<IsoSvc>().unwrap().0, 300);
    assert_eq!(child_a.local_admission_reads(), a_reads);
    assert_eq!(child_b.local_admission_reads(), b_reads);

    // Mutating tenant-a's isolated realm must not affect root or tenant-b.
    let root_db_epoch = root.fiber().service_epoch("db");
    let root_reads = root.fiber().local_admission_reads();
    child_a_db_disp.dispose().await.unwrap();
    let _child_a_db_v2 = child_a.ctx().provide_named("db", Arc::new(21u32)).unwrap();

    assert_eq!(*child_a.ctx().service_named::<u32>("db").unwrap(), 21);
    assert_eq!(root.fiber().service_epoch("db"), root_db_epoch);
    assert_eq!(child_b.service_epoch("db"), b_db_epoch);
    assert_eq!(*root.service_named::<u32>("db").unwrap(), 11);
    assert_eq!(*child_b.ctx().service_named::<u32>("db").unwrap(), 30);
    assert_eq!(root.fiber().local_admission_reads(), root_reads);
    assert_eq!(child_b.local_admission_reads(), b_reads);

    child_a.dispose().await.unwrap();
    child_b.dispose().await.unwrap();
}

#[tokio::test]
async fn childless_sibling_mutation_only_bumps_self_epoch_and_keeps_siblings_hot() {
    let root = Context::new();
    let _root_db = root.provide_named("db", Arc::new(1u32)).unwrap();

    let sib_a = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("sib-a"))
        .unwrap();
    let sib_b = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("sib-b"))
        .unwrap();
    sib_a.await_active().await.unwrap();
    sib_b.await_active().await.unwrap();

    assert_eq!(sib_b.child_count(), 0);
    assert_eq!(*sib_a.ctx().service_named::<u32>("db").unwrap(), 1);
    assert_eq!(*sib_b.ctx().service_named::<u32>("db").unwrap(), 1);

    let root_epoch_before = sib_a.service_epoch("db");
    let sib_a_reads_before = sib_a.local_admission_reads();
    let sib_b_self_before = sib_b.self_epoch();

    // Childless sibling provides a local override: bumps only self_epoch, not root realm epoch.
    let sib_b_iso = sib_b.ctx().provide_named("db", Arc::new(2u32));
    // Root already holds "db" in the root realm, so test via local inject + own provision on a new service.
    drop(sib_b_iso);
    let _root_cache = root.provide_named("cache", Arc::new(10u32)).unwrap();
    assert_eq!(*sib_a.ctx().service_named::<u32>("cache").unwrap(), 10);
    assert_eq!(*sib_b.ctx().service_named::<u32>("cache").unwrap(), 10);

    let cache_epoch_before = sib_a.service_epoch("cache");
    let sib_a_reads_cache = sib_a.local_admission_reads();
    let sib_b_self_cache = sib_b.self_epoch();

    // Providing a brand-new service on childless sib_b bumps only sib_b.self_epoch.
    let local_disp = sib_b
        .ctx()
        .provide_named("local_only", Arc::new(77u32))
        .unwrap();
    assert_eq!(*sib_b.ctx().service_named::<u32>("local_only").unwrap(), 77);
    assert!(sib_b.self_epoch() > sib_b_self_cache);
    assert_eq!(sib_a.service_epoch("cache"), cache_epoch_before);
    assert_eq!(sib_a.service_epoch("db"), root_epoch_before);

    // Disposing the childless provision also leaves root realm counters untouched.
    let local_epoch_before = sib_b.service_epoch("local_only");
    local_disp.dispose().await.unwrap();
    assert_eq!(sib_b.service_epoch("local_only"), local_epoch_before);
    assert!(sib_b.ctx().get_named::<u32>("local_only").is_none());
    assert_eq!(*sib_a.ctx().service_named::<u32>("db").unwrap(), 1);
    assert_eq!(*sib_a.ctx().service_named::<u32>("cache").unwrap(), 10);
    assert_eq!(sib_a.local_admission_reads(), sib_a_reads_cache);
    assert!(sib_a_reads_before <= sib_a_reads_cache);
    assert!(sib_b.self_epoch() > sib_b_self_before);

    // Mounting and then disposing a child under sib_b returns child_count to 0.
    let grandchild = sib_b
        .ctx()
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("grandchild"))
        .unwrap();
    grandchild.await_active().await.unwrap();
    assert_eq!(sib_b.child_count(), 1);
    grandchild.dispose().await.unwrap();
    assert_eq!(sib_b.child_count(), 0);

    let local_epoch_after_gc = sib_b.service_epoch("local_only");
    let disp2 = sib_b
        .ctx()
        .provide_named("local_only", Arc::new(88u32))
        .unwrap();
    assert_eq!(*sib_b.ctx().service_named::<u32>("local_only").unwrap(), 88);
    assert_eq!(sib_b.service_epoch("local_only"), local_epoch_after_gc);
    disp2.dispose().await.unwrap();

    sib_a.dispose().await.unwrap();
    sib_b.dispose().await.unwrap();
}

#[tokio::test]
async fn non_leaf_mutation_is_immediately_visible_to_cached_descendants() {
    #[derive(Debug)]
    struct DynSvc(u32);
    impl Service for DynSvc {
        const NAME: &'static str = "dyn_svc";
        type Metadata = ();
    }

    let root = Context::new();
    let mid = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("mid"))
        .unwrap();
    mid.await_active().await.unwrap();
    let leaf = mid
        .ctx()
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("leaf"))
        .unwrap();
    leaf.await_active().await.unwrap();

    assert_eq!(mid.child_count(), 1);

    // Populate negative caches on leaf for both named and typed services.
    assert!(leaf.ctx().get_named::<u32>("dyn_named").is_none());
    assert!(leaf.ctx().service::<DynSvc>().is_err());

    // Non-leaf `mid` provides both services -> leaf must observe them immediately.
    let named_disp = mid
        .ctx()
        .provide_named("dyn_named", Arc::new(42u32))
        .unwrap();
    let typed_disp = mid.ctx().provide(Arc::new(DynSvc(99))).unwrap();
    assert_eq!(*leaf.ctx().service_named::<u32>("dyn_named").unwrap(), 42);
    assert_eq!(leaf.ctx().service::<DynSvc>().unwrap().0, 99);

    // Disposing on non-leaf `mid` invalidates leaf's positive caches immediately.
    named_disp.dispose().await.unwrap();
    typed_disp.dispose().await.unwrap();
    assert!(leaf.ctx().get_named::<u32>("dyn_named").is_none());
    assert!(leaf.ctx().service::<DynSvc>().is_err());

    // Re-providing on `root` (also non-leaf) invalidates leaf's negative caches immediately.
    let root_named = root.provide_named("dyn_named", Arc::new(77u32)).unwrap();
    let root_typed = root.provide(Arc::new(DynSvc(123))).unwrap();
    assert_eq!(*leaf.ctx().service_named::<u32>("dyn_named").unwrap(), 77);
    assert_eq!(leaf.ctx().service::<DynSvc>().unwrap().0, 123);

    root_named.dispose().await.unwrap();
    root_typed.dispose().await.unwrap();
    mid.dispose().await.unwrap();
}

#[tokio::test]
async fn remove_provision_btreemap_preserves_latest_impl_id_precedence() {
    let root = Context::new();
    let realm = root.realm_of_or_init_for_test("multi_prov");
    let fiber = root.fiber();

    let make_impl = |id: u64, val: u32| {
        ServiceImpl::new_for_test(
            id,
            "multi_prov",
            TypeId::of::<u32>(),
            root.clone(),
            realm,
            Arc::new(val),
        )
    };

    let impl1 = make_impl(10, 1);
    let impl2 = make_impl(20, 2);
    let impl3 = make_impl(30, 3);

    fiber.add_provision(Arc::clone(&impl1));
    fiber.add_provision(Arc::clone(&impl2));
    fiber.add_provision(Arc::clone(&impl3));

    assert_eq!(
        fiber
            .find_provision("multi_prov", Some(realm))
            .unwrap()
            .id(),
        30
    );

    // Removing an older impl_id does not change the active latest provision or bump self_epoch.
    let self_before = fiber.self_epoch();
    fiber.remove_provision(10, "multi_prov", realm);
    assert_eq!(
        fiber
            .find_provision("multi_prov", Some(realm))
            .unwrap()
            .id(),
        30
    );
    assert_eq!(fiber.self_epoch(), self_before);

    // Removing the latest impl_id falls back to the next highest impl_id (20) and bumps self_epoch.
    fiber.remove_provision(30, "multi_prov", realm);
    assert_eq!(
        fiber
            .find_provision("multi_prov", Some(realm))
            .unwrap()
            .id(),
        20
    );
    assert!(fiber.self_epoch() > self_before);

    // Removing the last remaining impl_id clears the provision entry.
    fiber.remove_provision(20, "multi_prov", realm);
    assert!(fiber.find_provision("multi_prov", Some(realm)).is_none());
}

#[tokio::test]
async fn service_mutation_scales_o1_with_large_descendant_tree() {
    const ITERS: u32 = 200;
    const FANOUT: usize = 1_500;

    // Baseline: N = 0 children.
    let small_root = Context::new();
    let small_start = std::time::Instant::now();
    for i in 0..ITERS {
        let d = small_root.provide_named("bench_svc", Arc::new(i)).unwrap();
        d.dispose().await.unwrap();
    }
    let small_ns = small_start.elapsed().as_nanos() / u128::from(ITERS);

    // Large tree: N = 1,500 isolated child fibers under root.
    let large_root = Context::new();
    let mut children = Vec::with_capacity(FANOUT);
    for _ in 0..FANOUT {
        let iso = large_root.isolate_named("bench_svc", None);
        let f = iso
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)))
            .unwrap();
        children.push(f);
    }
    large_root.flush().await;
    assert_eq!(large_root.fiber().child_count(), FANOUT);

    let large_start = std::time::Instant::now();
    for i in 0..ITERS {
        let d = large_root.provide_named("bench_svc", Arc::new(i)).unwrap();
        d.dispose().await.unwrap();
    }
    let large_ns = large_start.elapsed().as_nanos() / u128::from(ITERS);

    // O(1) root realm epoch invalidation must not degrade linearly with descendant count.
    // An unpruned subtree DFS over 1,500 fibers would be >100x slower.
    let max_allowed_ns = small_ns.saturating_mul(20).max(200_000);
    assert!(
        large_ns <= max_allowed_ns,
        "service mutation regressed from O(1): small_ns={small_ns}, large_ns={large_ns}, max_allowed_ns={max_allowed_ns}"
    );

    for f in children {
        f.dispose().await.unwrap();
    }
    assert_eq!(large_root.fiber().child_count(), 0);
}

#[tokio::test]
async fn isolated_child_disposal_prunes_dead_service_epochs_and_preserves_live_realms() {
    let root = Context::new();
    let _root_db = root.provide_named("db", Arc::new(1u32)).unwrap();
    let root_child = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("root-child"))
        .unwrap();
    root_child.await_active().await.unwrap();
    assert_eq!(*root_child.ctx().service_named::<u32>("db").unwrap(), 1);
    let root_realm = root.realm_of_or_init_for_test("db");

    // Keep one live isolated realm to verify epoch invalidation continues working.
    let live_iso_ctx = root.isolate_named("db", None);
    let live_iso_realm = live_iso_ctx.realm_of_or_init_for_test("db");
    let live_child = live_iso_ctx
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("live-iso"))
        .unwrap();
    live_child.await_active().await.unwrap();
    let live_db_v1 = live_child
        .ctx()
        .provide_named("db", Arc::new(10u32))
        .unwrap();
    assert_eq!(*live_child.ctx().service_named::<u32>("db").unwrap(), 10);

    // Keep two sibling fibers sharing one isolated realm to verify shared counters stay alive
    // until the last holder disposes.
    let shared_iso_ctx = root.isolate_named("db", None);
    let shared_iso_realm = shared_iso_ctx.realm_of_or_init_for_test("db");
    let shared_a = shared_iso_ctx
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("shared-a"))
        .unwrap();
    let shared_b = shared_iso_ctx
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("shared-b"))
        .unwrap();
    shared_a.await_active().await.unwrap();
    shared_b.await_active().await.unwrap();
    let _shared_db = shared_iso_ctx.provide_named("db", Arc::new(20u32)).unwrap();
    assert_eq!(*shared_a.ctx().service_named::<u32>("db").unwrap(), 20);
    assert_eq!(*shared_b.ctx().service_named::<u32>("db").unwrap(), 20);

    // Mount and dispose 500 ephemeral isolated child fibers resolving "db".
    for i in 0..500u32 {
        let iso = root.isolate_named("db", None);
        let child = iso
            .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("ephemeral"))
            .unwrap();
        child.await_active().await.unwrap();
        let _db = child.ctx().provide_named("db", Arc::new(i + 100)).unwrap();
        assert_eq!(*child.ctx().service_named::<u32>("db").unwrap(), i + 100);
        child.dispose().await.unwrap();
    }

    // Dead isolated realm entries must not be retained in RootState::service_epochs.
    {
        let db_realms = root
            .service_epoch_realms("db")
            .expect("live db realms must remain");
        assert_eq!(
            db_realms.len(),
            3,
            "only root, live_iso, and shared_iso realms should remain; got {}",
            db_realms.len()
        );
        assert!(db_realms.contains(&root_realm));
        assert!(db_realms.contains(&live_iso_realm));
        assert!(db_realms.contains(&shared_iso_realm));
    }

    // Disposing one sibling of a shared isolated realm preserves its counter for the other.
    shared_a.dispose().await.unwrap();
    {
        let db_realms = root
            .service_epoch_realms("db")
            .expect("db realms must remain");
        assert_eq!(db_realms.len(), 3);
        assert!(db_realms.contains(&shared_iso_realm));
    }

    // Disposing the last sibling prunes the shared isolated realm counter.
    shared_b.dispose().await.unwrap();
    {
        let db_realms = root
            .service_epoch_realms("db")
            .expect("db realms must remain");
        assert_eq!(db_realms.len(), 2);
        assert!(!db_realms.contains(&shared_iso_realm));
    }

    // Epoch invalidation still works for the live isolated realm without affecting root.
    let root_epoch_before = root.fiber().service_epoch("db");
    let live_sub = live_child
        .ctx()
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("live-sub"))
        .unwrap();
    live_sub.await_active().await.unwrap();
    assert_eq!(*live_sub.ctx().service_named::<u32>("db").unwrap(), 10);
    let live_epoch_before = live_sub.service_epoch("db");

    live_db_v1.dispose().await.unwrap();
    let _live_db_v2 = live_child
        .ctx()
        .provide_named("db", Arc::new(11u32))
        .unwrap();
    assert!(live_sub.service_epoch("db") > live_epoch_before);
    assert_eq!(*live_sub.ctx().service_named::<u32>("db").unwrap(), 11);
    assert_eq!(*root.service_named::<u32>("db").unwrap(), 1);
    assert_eq!(root.fiber().service_epoch("db"), root_epoch_before);

    live_child.dispose().await.unwrap();
    {
        let db_realms = root
            .service_epoch_realms("db")
            .expect("root db realm must remain");
        assert_eq!(db_realms.len(), 1);
        assert!(db_realms.contains(&root_realm));
    }

    // Bumping a dead weak counter prunes both the dead realm and its empty service map.
    let orphan_realm = RealmId::new();
    root.touch_service_epoch_counter("orphan_svc", orphan_realm);
    assert!(root.service_epoch_realms("orphan_svc").is_some());
    root.bump_service_epoch_for_test("orphan_svc", orphan_realm);
    assert!(root.service_epoch_realms("orphan_svc").is_none());
}
