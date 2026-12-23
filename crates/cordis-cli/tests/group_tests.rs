#![cfg(feature = "runtime")]

use std::sync::{Arc, Mutex};

use cordis_cli::include::{ComponentMap, ConfigValue, GROUP_NAME, Group, build_spec_spawner};
use cordis_core::{Component, Context, EffectOutput, FiberOptions};

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
    ConfigValue::object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
async fn group_reconciles_create_update_remove_and_preserves_order() {
    let ctx = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_comp = Arc::clone(&seen);

    let comp = Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
        let label = cfg
            .get("label")
            .and_then(ConfigValue::as_str)
            .unwrap_or("none")
            .to_owned();
        seen_comp.lock().unwrap().push(label);
        Ok(EffectOutput::None)
    });

    let map = ComponentMap::new();
    map.register("worker", comp);
    let group = Group::new(ctx.clone(), build_spec_spawner(map));

    let decl = |id: &str, label: &str| {
        obj([
            ("id", ConfigValue::String(id.into())),
            ("name", ConfigValue::String("worker".into())),
            (
                "config",
                obj([("label", ConfigValue::String(label.into()))]),
            ),
        ])
    };

    group
        .reconcile(vec![decl("b", "first"), decl("a", "second")])
        .expect("reconcile initial");
    group.settle().await.expect("settle initial");

    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["b", "a"]);
    assert!(group.child("a").is_some());
    assert!(group.child("b").is_some());

    // Remove "b" and update "a"
    group
        .reconcile(vec![decl("a", "updated")])
        .expect("reconcile update");
    group.settle().await.expect("settle update");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["a"]);
    assert!(group.child("b").is_none());

    let err = group
        .reconcile(vec![
            ConfigValue::Int(1),
            obj([("name", ConfigValue::String("a".into()))]),
            obj([("id", ConfigValue::String("dup".into()))]),
            obj([("id", ConfigValue::String("dup".into()))]),
        ])
        .expect_err("invalid group config must fail reconcile");
    let msg = err.to_string();
    assert!(msg.contains("object"), "got: {msg}");
    assert!(msg.contains("id is required"), "got: {msg}");
    assert!(msg.contains("duplicate id dup"), "got: {msg}");

    group.dispose().await;
    assert!(group.children().is_empty());
}

#[tokio::test]
async fn nested_group_component_runs_children() {
    let ctx = Context::new();
    let started = Arc::new(Mutex::new(0usize));
    let started_c = Arc::clone(&started);

    let map = ComponentMap::new();
    map.register(
        "leaf",
        Component::new(move |_| {
            *started_c.lock().unwrap() += 1;
            Ok(EffectOutput::None)
        }),
    );

    let group_comp = Group::component(build_spec_spawner(map));
    let items = vec![obj([
        ("id", ConfigValue::String("nested".into())),
        ("name", ConfigValue::String(GROUP_NAME.into())),
        (
            "config",
            ConfigValue::Array(vec![obj([
                ("id", ConfigValue::String("leaf1".into())),
                ("name", ConfigValue::String("leaf".into())),
            ])]),
        ),
    ])];

    let fiber = ctx
        .use_component_with(group_comp, Arc::new(items), FiberOptions::default())
        .expect("mount group");
    fiber.await_active().await.expect("group active");
    ctx.flush().await;
    assert_eq!(*started.lock().unwrap(), 1);
    fiber.dispose().await.expect("dispose");
}

#[tokio::test]
async fn group_apply_actions_preserves_order_and_handles_recreate() {
    use cordis_cli::include::GroupAction;

    let ctx = Context::new();
    let map = ComponentMap::new();
    map.register("worker", Component::new(|_| Ok(EffectOutput::None)));
    let group = Group::new(ctx.clone(), build_spec_spawner(map));

    let decl = |id: &str, v: i64| {
        obj([
            ("id", ConfigValue::String(id.into())),
            ("name", ConfigValue::String("worker".into())),
            ("config", obj([("v", ConfigValue::Int(v))])),
        ])
    };

    group
        .apply_actions(&[
            GroupAction::Create {
                id: "c".into(),
                config: decl("c", 1),
            },
            GroupAction::Create {
                id: "a".into(),
                config: decl("a", 2),
            },
            GroupAction::Create {
                id: "b".into(),
                config: decl("b", 3),
            },
        ])
        .expect("initial creates");
    group.settle().await.expect("settle initial");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["c", "a", "b"]);

    // Remove middle item "a", update "b", and re-create "c" in one batch.
    group
        .apply_actions(&[
            GroupAction::Remove { id: "a".into() },
            GroupAction::Update {
                id: "b".into(),
                config: decl("b", 30),
            },
            GroupAction::Remove { id: "c".into() },
            GroupAction::Create {
                id: "c".into(),
                config: decl("c", 10),
            },
        ])
        .expect("mixed batch");
    group.settle().await.expect("settle mixed");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["b", "c"]);
    assert!(group.child("a").is_none());
    assert!(group.child("b").is_some());
    assert!(group.child("c").is_some());

    group.dispose().await;
}

#[tokio::test]
async fn group_spawner_reentrant_child_lookup_succeeds_without_deadlock() {
    use cordis_core::CoreError;

    let ctx = Context::new();
    let saw_group_meta = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_group_meta);

    let spawner: cordis_cli::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
        let group = child_ctx
            .meta::<Group>("cordis.group")
            .expect("cordis.group metadata must be present");
        let _ = group.child("existing");
        let _ = group.children();
        saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        child_ctx
            .use_component_with(
                Component::new(|_| Ok(EffectOutput::None)),
                Arc::new(()),
                FiberOptions::default(),
            )
            .map_err(|e| CoreError::custom(e.to_string()))
    });

    let group = Group::new(ctx.clone(), spawner);
    let decl = |id: &str| {
        obj([
            ("id", ConfigValue::String(id.into())),
            ("name", ConfigValue::String("noop".into())),
        ])
    };

    group
        .reconcile(vec![decl("existing"), decl("second")])
        .expect("re-entrant spawner must not deadlock");
    group.settle().await.expect("settle");
    assert!(saw_group_meta.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(group.children().len(), 2);
    group.dispose().await;
}

#[tokio::test]
async fn group_mid_batch_spawner_failure_disposes_spawned_and_preserves_state() {
    use cordis_core::CoreError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let disposed_clone = Arc::clone(&disposed_count);

    let spawner: cordis_cli::include::SpecSpawner = Arc::new(move |child_ctx, cfg| {
        let id = cfg
            .get("id")
            .and_then(ConfigValue::as_str)
            .unwrap_or("")
            .to_owned();
        if id == "fail-me" {
            return Err(CoreError::custom("intentional mid-batch spawner failure"));
        }
        let counter = Arc::clone(&disposed_clone);
        let comp = Component::new(move |_| {
            let c = Arc::clone(&counter);
            Ok(EffectOutput::sync(move || {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        });
        child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())
    });

    let group = Group::new(ctx.clone(), spawner);
    let decl = |id: &str| {
        obj([
            ("id", ConfigValue::String(id.into())),
            ("name", ConfigValue::String("worker".into())),
        ])
    };

    group
        .reconcile(vec![decl("keep")])
        .expect("initial reconcile");
    group.settle().await.expect("settle initial");
    assert_eq!(group.children().len(), 1);
    let keep_fiber_id = group.child("keep").expect("keep fiber").id();

    let err = group
        .reconcile(vec![decl("keep"), decl("new-ok"), decl("fail-me")])
        .expect_err("mid-batch spawner error must fail reconcile");
    assert!(err.to_string().contains("intentional mid-batch"));

    ctx.flush().await;

    // Prior state must remain intact and the pre-spawned `new-ok` fiber must be disposed.
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["keep"]);
    assert_eq!(
        group.child("keep").expect("keep still active").id(),
        keep_fiber_id
    );
    assert!(group.child("new-ok").is_none());
    assert_eq!(
        disposed_count.load(Ordering::SeqCst),
        1,
        "already-spawned fiber must be disposed on mid-batch failure"
    );

    group.dispose().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_concurrent_dispose_during_unlocked_spawn_disposes_late_fibers() {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let disposed_count = Arc::new(AtomicUsize::new(0));

    let entered_c = Arc::clone(&entered);
    let release_c = Arc::clone(&release);
    let disposed_c = Arc::clone(&disposed_count);

    let spawner: cordis_cli::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
        entered_c.wait();
        release_c.wait();
        let c = Arc::clone(&disposed_c);
        let comp = Component::new(move |_| {
            let c = Arc::clone(&c);
            Ok(EffectOutput::sync(move || {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        });
        child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())
    });

    let group = Group::new(ctx.clone(), spawner);
    let group_spawn = group.clone();
    let decl = obj([
        ("id", ConfigValue::String("late".into())),
        ("name", ConfigValue::String("worker".into())),
    ]);

    let handle = tokio::task::spawn_blocking(move || group_spawn.reconcile(vec![decl]));

    // Wait until spawner has entered (outside the GroupState mutex).
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .expect("entered barrier");

    // While spawner is blocked outside the mutex, Group::child must not stall and Group::dispose must complete.
    assert!(group.child("late").is_none());
    group.dispose().await;

    // Release the spawner so it finishes and attempts to commit into the disposed Group.
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .expect("release barrier");

    handle
        .await
        .expect("spawn_blocking join")
        .expect("reconcile on disposed group returns Ok");
    ctx.flush().await;

    assert!(
        group.children().is_empty(),
        "disposed group must remain empty after late spawn commit"
    );
    assert_eq!(
        disposed_count.load(Ordering::SeqCst),
        1,
        "late-arriving spawned fiber must be disposed instead of leaked"
    );
}
