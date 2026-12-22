use std::any::Any;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, FiberErrorCode, FiberOptions, Spawner,
};
use cordis_include::GroupAction;
use cordis_spec::ConfigValue;
use futures_util::future::BoxFuture;

use super::make_decl;
use cordis_include::group::{Group, SpecSpawner, decl_id, validate_group_config};

#[test]
fn validates_group_declarations() {
    let ok = vec![make_decl("a", "comp", 1), make_decl("b", "comp", 2)];
    assert!(validate_group_config(&ok).is_empty());

    let bad = vec![
        ConfigValue::Int(42),
        ConfigValue::object(vec![(
            "name".to_owned(),
            ConfigValue::String("x".to_owned()),
        )]),
        make_decl("dup", "comp", 1),
        make_decl("dup", "comp", 2),
    ];
    let issues = validate_group_config(&bad);
    assert_eq!(issues.len(), 4);
    assert!(issues[0].message.contains("object"));
    assert!(issues[1].message.contains("id is required"));
    assert!(issues[2].message.contains("duplicate id dup"));
    assert!(issues[3].message.contains("duplicate id dup"));
}

#[tokio::test]
async fn manages_keyed_children_revisions_and_settle() {
    let ctx = Context::new();
    let started = Arc::new(AtomicUsize::new(0));
    let updated = Arc::new(AtomicUsize::new(0));
    let disposed = Arc::new(AtomicUsize::new(0));

    let s = Arc::clone(&started);
    let u = Arc::clone(&updated);
    let d = Arc::clone(&disposed);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let s = Arc::clone(&s);
        let u = Arc::clone(&u);
        let d = Arc::clone(&d);
        let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
            s.fetch_add(1, Ordering::SeqCst);
            let u = Arc::clone(&u);
            child_ctx.fiber().on_update(move |_next, _restart| {
                u.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            })?;
            let d = Arc::clone(&d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("test-spec");

        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx.clone(), spawner);
    assert_eq!(group.revision(), 0);

    let actions = group
        .reconcile(vec![make_decl("a", "comp", 1), make_decl("b", "comp", 2)])
        .unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(group.revision(), 1);
    group.settle().await.unwrap();
    assert_eq!(started.load(Ordering::SeqCst), 2);
    assert_eq!(group.len(), 2);

    // Update "a", remove "b", create "c"
    let actions = group
        .reconcile(vec![make_decl("a", "comp", 10), make_decl("c", "comp", 3)])
        .unwrap();
    assert_eq!(actions.len(), 3);
    assert_eq!(group.revision(), 2);
    group.settle().await.unwrap();

    assert_eq!(started.load(Ordering::SeqCst), 3);
    assert_eq!(updated.load(Ordering::SeqCst), 1);
    assert_eq!(disposed.load(Ordering::SeqCst), 1);
    assert!(group.child("a").is_some());
    assert!(group.child("b").is_none());
    assert!(group.child("c").is_some());
    assert_eq!(group.dying_count(), 0);

    group.dispose().await;
    assert_eq!(disposed.load(Ordering::SeqCst), 3);
    assert!(group.is_empty());
}

#[tokio::test]
async fn settle_aggregates_child_failures() {
    let ctx = Context::new();
    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let should_fail = decl_id(&decl) == Some("bad");
        let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
            if should_fail {
                Err(CoreError::custom("boom"))
            } else {
                Ok(EffectOutput::None)
            }
        });
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx, spawner);
    group
        .reconcile(vec![
            make_decl("ok", "comp", 1),
            make_decl("bad", "comp", 2),
        ])
        .unwrap();
    let err = group.settle().await.unwrap_err();
    assert_eq!(err.errors.len(), 1);
    assert!(err.message.contains("1 of 2 specs failed"));
}

#[tokio::test]
async fn eager_disposal_runs_without_settle_and_never_double_polls() {
    // 1. Cooperative mode: `ctx.flush()` runs disposal without calling `group.settle()`.
    let ctx = Context::new();
    let disposed = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&disposed);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let d = Arc::clone(&d);
        let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
            let d = Arc::clone(&d);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        });
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx.clone(), spawner);
    group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
    ctx.flush().await;
    assert_eq!(disposed.load(Ordering::SeqCst), 0);

    // Removing "a" schedules disposal eagerly on `ctx.spawn`.
    group.reconcile(vec![]).unwrap();
    ctx.flush().await;
    assert_eq!(disposed.load(Ordering::SeqCst), 1);
    assert_eq!(group.dying_count(), 0);

    // Calling `settle()` afterwards must not re-poll disposal.
    group.settle().await.unwrap();
    assert_eq!(disposed.load(Ordering::SeqCst), 1);

    // 2. External Spawner mode: removal disposes in the background without `settle()`.
    struct TokioSpawner(tokio::runtime::Handle);
    impl Spawner for TokioSpawner {
        fn spawn(&self, fut: BoxFuture<'static, ()>) {
            self.0.spawn(fut);
        }
    }

    let ext_ctx = Context::with_spawner(Arc::new(TokioSpawner(tokio::runtime::Handle::current())));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let ext_disposed = Arc::new(AtomicUsize::new(0));
    let ed = Arc::clone(&ext_disposed);
    let ext_spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let ed = Arc::clone(&ed);
        let tx = Arc::clone(&tx);
        let comp = Component::with_config::<ConfigValue, _>(move |_child_ctx, _cfg| {
            let ed = Arc::clone(&ed);
            let tx = Arc::clone(&tx);
            Ok(EffectOutput::sync(move || {
                ed.fetch_add(1, Ordering::SeqCst);
                if let Some(sender) = lock(&tx).take() {
                    let _ = sender.send(());
                }
                Ok(())
            }))
        });
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let ext_group = Group::new(ext_ctx, ext_spawner);
    ext_group
        .reconcile(vec![make_decl("x", "comp", 1)])
        .unwrap();
    ext_group.child("x").unwrap().await_active().await.unwrap();

    ext_group.reconcile(vec![]).unwrap();
    rx.await
        .expect("background disposal must run without settle()");
    assert_eq!(ext_disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn update_failures_surface_in_settle_and_benign_supersession_is_ignored() {
    let ctx = Context::new();
    let applied = Arc::new(Mutex::new(Vec::<i64>::new()));
    let applied_cb = Arc::clone(&applied);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let applied = Arc::clone(&applied_cb);
        let comp = Component::with_config::<ConfigValue, _>(move |child_ctx, _cfg| {
            let applied = Arc::clone(&applied);
            child_ctx.fiber().on_update(move |next, _restart| {
                let applied = Arc::clone(&applied);
                Box::pin(async move {
                    let val = match next
                        .downcast_ref::<ConfigValue>()
                        .and_then(|c| c.get("config"))
                        .and_then(|c| c.get("value"))
                    {
                        Some(ConfigValue::Int(v)) => *v,
                        _ => 0,
                    };
                    lock(&applied).push(val);
                    Ok(())
                })
            })?;
            Ok(EffectOutput::None)
        })
        .with_validator(Arc::new(|raw: Arc<dyn Any + Send + Sync>| {
            Box::pin(async move {
                let val = match raw
                    .downcast_ref::<ConfigValue>()
                    .and_then(|c| c.get("config"))
                    .and_then(|c| c.get("value"))
                {
                    Some(ConfigValue::Int(v)) => *v,
                    _ => 0,
                };
                if val < 0 {
                    Err(CoreError::custom("negative value rejected"))
                } else {
                    Ok(raw)
                }
            })
        }));
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx, spawner);
    group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
    group.settle().await.unwrap();

    // Failing update must be surfaced in `settle()` via `AggregateError`.
    group.reconcile(vec![make_decl("a", "comp", -5)]).unwrap();
    let err = group.settle().await.unwrap_err();
    assert_eq!(err.errors.len(), 1);
    assert!(err.errors[0].contains("negative value rejected"));

    // Rapid consecutive valid updates supersede the earlier update without spurious errors.
    group.reconcile(vec![make_decl("a", "comp", 10)]).unwrap();
    group.reconcile(vec![make_decl("a", "comp", 20)]).unwrap();
    group.reconcile(vec![make_decl("a", "comp", 30)]).unwrap();
    group.settle().await.unwrap();
    assert!(lock(&applied).contains(&30));
}

#[tokio::test]
async fn reconcile_validates_before_mutating_state() {
    let ctx = Context::new();
    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx, spawner);
    let initial = vec![make_decl("a", "comp", 1)];
    group.reconcile(initial.clone()).unwrap();
    group.settle().await.unwrap();
    let rev = group.revision();

    // Duplicate IDs
    let err = group
        .reconcile(vec![
            make_decl("dup", "comp", 1),
            make_decl("dup", "comp", 2),
        ])
        .unwrap_err();
    assert!(err.to_string().contains("duplicate id dup"));
    assert_eq!(group.revision(), rev);
    assert_eq!(group.config(), initial);
    assert_eq!(group.len(), 1);
    assert!(group.child("a").is_some());

    // Missing ID
    let err = group
        .reconcile(vec![ConfigValue::object(vec![(
            "name".to_owned(),
            ConfigValue::String("x".to_owned()),
        )])])
        .unwrap_err();
    assert!(err.to_string().contains("id is required"));
    assert_eq!(group.revision(), rev);
    assert_eq!(group.config(), initial);

    // Non-object entry
    let err = group.reconcile(vec![ConfigValue::Int(7)]).unwrap_err();
    assert!(err.to_string().contains("declaration must be an object"));
    assert_eq!(group.revision(), rev);
    assert_eq!(group.config(), initial);
}

#[tokio::test]
async fn disposed_group_rejects_reconcile_and_apply_actions_before_spawning() {
    let ctx = Context::new();
    let spawn_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&spawn_calls);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, _commit| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())
    });

    let group = Group::new(ctx, spawner);
    group.dispose().await;

    let err = group
        .reconcile(vec![make_decl("a", "comp", 1)])
        .unwrap_err();
    assert!(matches!(
        err.kind(),
        cordis_core::CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Disposed
    ));

    let err = group
        .apply_actions(&[GroupAction::Create {
            id: "a".to_owned(),
            config: make_decl("a", "comp", 1),
        }])
        .unwrap_err();
    assert!(matches!(
        err.kind(),
        cordis_core::CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Disposed
    ));

    assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
}
