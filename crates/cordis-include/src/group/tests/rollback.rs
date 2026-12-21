use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_config_core::{ConfigValue, GroupAction};
use cordis_core::lock::lock;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot, Spawner,
};
use futures_util::future::BoxFuture;

use super::make_decl;
use crate::group::validation::decl_id;
use crate::group::{Group, SpecSpawner};

#[tokio::test]
async fn reconcile_rolls_back_staged_spawns_on_partial_failure_and_recovers_on_retry() {
    let ctx = Context::new();
    let fail_target = Arc::new(AtomicBool::new(true));
    let updates = Arc::new(Mutex::new(Vec::<(String, i64)>::new()));
    let disposals = Arc::new(Mutex::new(Vec::<String>::new()));
    let spawned_fibers = Arc::new(Mutex::new(Vec::<(String, Fiber)>::new()));

    let fail_ref = Arc::clone(&fail_target);
    let updates_ref = Arc::clone(&updates);
    let disposals_ref = Arc::clone(&disposals);
    let spawned_ref = Arc::clone(&spawned_fibers);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        if id == "new_fail" && fail_ref.load(Ordering::SeqCst) {
            return Err(CoreError::custom("transient spawn failure for new_fail"));
        }

        let id_update = id.clone();
        let id_dispose = id.clone();
        let updates = Arc::clone(&updates_ref);
        let disposals = Arc::clone(&disposals_ref);

        let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
            let id_update = id_update.clone();
            let updates = Arc::clone(&updates);
            child_ctx.fiber().on_update(move |next, _restart| {
                let id_update = id_update.clone();
                let updates = Arc::clone(&updates);
                Box::pin(async move {
                    let val = match next
                        .downcast_ref::<ConfigValue>()
                        .and_then(|c| c.get("config"))
                        .and_then(|c| c.get("value"))
                    {
                        Some(ConfigValue::Int(v)) => *v,
                        _ => 0,
                    };
                    lock(&updates).push((id_update, val));
                    Ok(())
                })
            })?;

            let id_dispose = id_dispose.clone();
            let disposals = Arc::clone(&disposals);
            Ok(EffectOutput::sync(move || {
                lock(&disposals).push(id_dispose.clone());
                Ok(())
            }))
        })
        .with_name(id.clone());

        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        lock(&spawned_ref).push((id, fiber.clone()));
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    let initial = vec![
        make_decl("keep", "comp", 1),
        make_decl("remove_me", "comp", 2),
    ];
    group.reconcile(initial.clone()).unwrap();
    group.settle().await.unwrap();

    let rev_before = group.revision();
    let mut children_before: Vec<(String, u64)> = group
        .children()
        .into_iter()
        .map(|(id, f)| (id, f.id()))
        .collect();
    children_before.sort();

    // Batch with update ("keep"), removal ("remove_me"), and two creates ("new_ok", "new_fail")
    // where the second create fails.
    let target = vec![
        make_decl("keep", "comp", 10),
        make_decl("new_ok", "comp", 3),
        make_decl("new_fail", "comp", 4),
    ];
    let err = group.reconcile(target.clone()).unwrap_err();
    assert!(err.to_string().contains("transient spawn failure"));

    // State must be completely unchanged.
    assert_eq!(group.config(), initial);
    assert_eq!(group.revision(), rev_before);
    let mut children_after_fail: Vec<(String, u64)> = group
        .children()
        .into_iter()
        .map(|(id, f)| (id, f.id()))
        .collect();
    children_after_fail.sort();
    assert_eq!(children_after_fail, children_before);

    // The first staged fiber ("new_ok") must be queued for rollback disposal and
    // reach `FiberSnapshot::Disposed` once `settle()` completes (zero zombies).
    let staged_new_ok = lock(&spawned_fibers)
        .iter()
        .find(|(id, _)| id == "new_ok")
        .map(|(_, f)| f.clone())
        .expect("new_ok should have been staged before new_fail errored");
    assert_eq!(group.dying_count(), 1);
    group.settle().await.unwrap();
    assert_eq!(group.dying_count(), 0);
    assert_eq!(staged_new_ok.snapshot(), FiberSnapshot::Disposed);
    assert!(lock(&updates).is_empty());
    assert!(lock(&disposals).is_empty());

    // After the failing plugin recovers, retrying reconcile converges cleanly.
    fail_target.store(false, Ordering::SeqCst);
    let actions = group.reconcile(target.clone()).unwrap();
    assert_eq!(actions.len(), 4);
    group.settle().await.unwrap();

    assert_eq!(group.config(), target);
    assert_eq!(group.revision(), rev_before + 1);
    assert!(group.child("keep").is_some());
    assert!(group.child("remove_me").is_none());
    assert!(group.child("new_ok").is_some());
    assert!(group.child("new_fail").is_some());
    assert_eq!(group.len(), 3);
    assert_eq!(group.dying_count(), 0);
    assert_eq!(*lock(&updates), vec![("keep".to_owned(), 10)]);
    assert_eq!(*lock(&disposals), vec!["remove_me".to_owned()]);

    group.dispose().await;
    assert_eq!(lock(&disposals).len(), 4);
    for (_, fiber) in lock(&spawned_fibers).iter() {
        assert_eq!(fiber.snapshot(), FiberSnapshot::Disposed);
    }
}

#[tokio::test]
async fn apply_actions_rolls_back_staged_spawns_on_partial_failure_and_recovers_on_retry() {
    let ctx = Context::new();
    let fail_target = Arc::new(AtomicBool::new(true));
    let updates = Arc::new(Mutex::new(Vec::<(String, i64)>::new()));
    let disposals = Arc::new(Mutex::new(Vec::<String>::new()));
    let spawned_fibers = Arc::new(Mutex::new(Vec::<(String, Fiber)>::new()));

    let fail_ref = Arc::clone(&fail_target);
    let updates_ref = Arc::clone(&updates);
    let disposals_ref = Arc::clone(&disposals);
    let spawned_ref = Arc::clone(&spawned_fibers);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        if id == "new_fail" && fail_ref.load(Ordering::SeqCst) {
            return Err(CoreError::custom("apply_actions spawn failure"));
        }

        let id_update = id.clone();
        let id_dispose = id.clone();
        let updates = Arc::clone(&updates_ref);
        let disposals = Arc::clone(&disposals_ref);

        let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
            let id_update = id_update.clone();
            let updates = Arc::clone(&updates);
            child_ctx.fiber().on_update(move |next, _restart| {
                let id_update = id_update.clone();
                let updates = Arc::clone(&updates);
                Box::pin(async move {
                    let val = match next
                        .downcast_ref::<ConfigValue>()
                        .and_then(|c| c.get("config"))
                        .and_then(|c| c.get("value"))
                    {
                        Some(ConfigValue::Int(v)) => *v,
                        _ => 0,
                    };
                    lock(&updates).push((id_update, val));
                    Ok(())
                })
            })?;

            let id_dispose = id_dispose.clone();
            let disposals = Arc::clone(&disposals);
            Ok(EffectOutput::sync(move || {
                lock(&disposals).push(id_dispose.clone());
                Ok(())
            }))
        })
        .with_name(id.clone());

        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        lock(&spawned_ref).push((id, fiber.clone()));
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    let initial = vec![
        make_decl("keep", "comp", 1),
        make_decl("remove_me", "comp", 2),
    ];
    group
        .apply_actions(&[
            GroupAction::Create {
                id: "keep".to_owned(),
                config: initial[0].clone(),
            },
            GroupAction::Create {
                id: "remove_me".to_owned(),
                config: initial[1].clone(),
            },
        ])
        .unwrap();
    group.settle().await.unwrap();

    let rev_before = group.revision();
    let mut children_before: Vec<(String, u64)> = group
        .children()
        .into_iter()
        .map(|(id, f)| (id, f.id()))
        .collect();
    children_before.sort();

    let batch = vec![
        GroupAction::Update {
            id: "keep".to_owned(),
            config: make_decl("keep", "comp", 10),
        },
        GroupAction::Remove {
            id: "remove_me".to_owned(),
        },
        GroupAction::Create {
            id: "new_ok".to_owned(),
            config: make_decl("new_ok", "comp", 3),
        },
        GroupAction::Create {
            id: "new_fail".to_owned(),
            config: make_decl("new_fail", "comp", 4),
        },
    ];

    let err = group.apply_actions(&batch).unwrap_err();
    assert!(err.to_string().contains("apply_actions spawn failure"));

    assert_eq!(group.config(), initial);
    assert_eq!(group.revision(), rev_before);
    let mut children_after_fail: Vec<(String, u64)> = group
        .children()
        .into_iter()
        .map(|(id, f)| (id, f.id()))
        .collect();
    children_after_fail.sort();
    assert_eq!(children_after_fail, children_before);

    let staged_new_ok = lock(&spawned_fibers)
        .iter()
        .find(|(id, _)| id == "new_ok")
        .map(|(_, f)| f.clone())
        .expect("new_ok should have been staged before new_fail errored");
    assert_eq!(group.dying_count(), 1);
    group.settle().await.unwrap();
    assert_eq!(group.dying_count(), 0);
    assert_eq!(staged_new_ok.snapshot(), FiberSnapshot::Disposed);
    assert!(lock(&updates).is_empty());
    assert!(lock(&disposals).is_empty());

    // Retry the full action batch after recovery.
    fail_target.store(false, Ordering::SeqCst);
    group.apply_actions(&batch).unwrap();
    group.settle().await.unwrap();

    assert_eq!(group.revision(), rev_before + 1);
    assert_eq!(group.len(), 3);
    assert!(group.child("keep").is_some());
    assert!(group.child("remove_me").is_none());
    assert!(group.child("new_ok").is_some());
    assert!(group.child("new_fail").is_some());
    assert_eq!(group.dying_count(), 0);
    assert_eq!(*lock(&updates), vec![("keep".to_owned(), 10)]);
    assert_eq!(*lock(&disposals), vec!["remove_me".to_owned()]);

    let state = lock(&group.state);
    assert_eq!(state.config_index.len(), state.config.len());
    for (id, &idx) in &state.config_index {
        assert_eq!(decl_id(&state.config[idx]), Some(id.as_str()));
    }
}

#[tokio::test]
async fn settle_awaits_rollback_disposals_from_failed_reconcile() {
    struct GatedSpawner {
        handle: tokio::runtime::Handle,
        released: Arc<AtomicBool>,
        queued: Arc<Mutex<Vec<BoxFuture<'static, ()>>>>,
    }
    impl Spawner for GatedSpawner {
        fn spawn(&self, fut: BoxFuture<'static, ()>) {
            if self.released.load(Ordering::SeqCst) {
                self.handle.spawn(fut);
            } else {
                lock(&self.queued).push(fut);
            }
        }
    }

    let handle = tokio::runtime::Handle::current();
    let released = Arc::new(AtomicBool::new(false));
    let queued: Arc<Mutex<Vec<BoxFuture<'static, ()>>>> = Arc::new(Mutex::new(Vec::new()));
    let ctx = Context::with_spawner(Arc::new(GatedSpawner {
        handle: handle.clone(),
        released: Arc::clone(&released),
        queued: Arc::clone(&queued),
    }));
    let staged_fiber: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
    let staged_ref = Arc::clone(&staged_fiber);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        if id == "fail_second" {
            return Err(CoreError::custom("boom"));
        }

        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        *lock(&staged_ref) = Some(fiber.clone());
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    let err = group
        .reconcile(vec![
            make_decl("staged_first", "comp", 1),
            make_decl("fail_second", "comp", 2),
        ])
        .unwrap_err();
    assert!(err.to_string().contains("boom"));
    assert_eq!(group.dying_count(), 1);

    let settle_group = group.clone();
    let settle_handle = tokio::spawn(async move { settle_group.settle().await });

    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        !settle_handle.is_finished(),
        "settle() must not return before rollback disposals finish"
    );

    // Release queued rollback disposal tasks onto the Tokio runtime.
    released.store(true, Ordering::SeqCst);
    for fut in std::mem::take(&mut *lock(&queued)) {
        handle.spawn(fut);
    }

    settle_handle.await.unwrap().unwrap();
    assert_eq!(group.dying_count(), 0);
    let staged = lock(&staged_fiber).clone().unwrap();
    assert_eq!(staged.snapshot(), FiberSnapshot::Disposed);
}
