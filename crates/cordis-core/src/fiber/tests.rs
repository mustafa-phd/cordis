use super::futures::{WaitRelease, WaitTasks};
use super::*;
use crate::component::Component;
use crate::context::Context;
use crate::error::{CoreError, FiberErrorCode};
use crate::lock::{lock, read, write};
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

    let parent_disposer = read(&child.inner.data)
        .parent_disposer
        .clone()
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
    assert!(!parent_disposer.entry.disposed.load(Ordering::SeqCst));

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
    let signal = AbortSignal::new();
    let mut aborted_fut = signal.aborted();
    for _ in 0..100 {
        assert!(Pin::new(&mut aborted_fut).poll(&mut cx).is_pending());
    }
    assert_eq!(lock(&signal.inner.wakers).len(), 1);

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
    assert_eq!(read(&child.inner.data).inertia_waiters.len(), 1);

    let mut wait_inertia = child.wait_inertia();
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_inertia).poll(&mut cx).is_pending());
    }
    assert_eq!(read(&child.inner.data).inertia_waiters.len(), 1);

    // 4. WaitTasks (fiber with an active task)
    let _task = child
        .task(futures_util::future::pending::<()>())
        .expect("loading fiber accepts task");
    let mut wait_tasks = WaitTasks {
        fiber: child.clone(),
    };
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_tasks).poll(&mut cx).is_pending());
    }
    assert_eq!(read(&child.inner.data).task_waiters.len(), 1);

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
    let mut wait_release = WaitRelease {
        fiber: provider_root.fiber().clone(),
    };
    for _ in 0..100 {
        assert!(Pin::new(&mut wait_release).poll(&mut cx).is_pending());
    }
    assert_eq!(
        read(&provider_root.fiber().inner.data)
            .release_waiters
            .len(),
        1
    );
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
    assert_eq!(read(&root.fiber().inner.data).disposables.len(), 3);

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
    assert_eq!(read(&fiber.inner.data).active_tasks, 1);

    // Deliberately poison fiber.inner.data RwLock.
    let poison_fiber = fiber.clone();
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _guard = write(&poison_fiber.inner.data);
        panic!("simulated plugin panic while holding fiber data lock");
    }));
    assert!(poison_res.is_err());
    assert!(fiber.inner.data.is_poisoned());

    // Drop the live TaskGuard during panic unwinding: must not double-panic abort.
    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _live_task = task_fut;
        panic!("unwind while dropping TaskGuard on poisoned fiber lock");
    }));
    assert!(unwind_res.is_err());

    // TaskGuard::drop recovered the poisoned lock and decremented active_tasks.
    assert_eq!(read(&fiber.inner.data).active_tasks, 0);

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
    assert_eq!(lock(&signal.inner.listeners).slots.len(), 1);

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
    assert_eq!(lock(&signal.inner.listeners).slots.len(), 64);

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
    assert_eq!(lock(&signal.inner.listeners).slots.len(), 64);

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
    let slot_a = sub_a.slot;
    let gen_a = sub_a.generation;
    drop(sub_a);
    assert_eq!(signal.listener_count(), 0);

    let received = Arc::new(Mutex::new(None::<String>));
    let received_clone = Arc::clone(&received);
    let sub_b = signal.on_abort_with_reason_scoped(move |reason| {
        *lock(&received_clone) = Some(reason.to_owned());
    });
    assert_eq!(sub_b.slot, slot_a);
    assert_ne!(sub_b.generation, gen_a);
    assert_eq!(signal.listener_count(), 1);

    // Dropping a stale guard with the old generation must NOT remove sub_b.
    let stale = AbortSubscription::new(Arc::downgrade(&signal.inner), slot_a, gen_a);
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
    let weak = Arc::downgrade(&signal.inner);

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
