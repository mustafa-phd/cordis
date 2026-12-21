use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_config_core::{ConfigValue, GroupAction};
use cordis_core::lock::lock;
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions};

use super::make_decl;
use crate::group::validation::decl_id;
use crate::group::{CommitHook, Group, SpecSpawner};

#[tokio::test]
async fn write_back_commit_hook_updates_active_child_and_ignores_stale() {
    let ctx = Context::new();
    let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let hooks_ref = Arc::clone(&hooks);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        lock(&hooks_ref).insert(id, (fiber.clone(), commit));
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
    group.settle().await.unwrap();
    let rev_before = group.revision();

    let (fiber_a, hook_a) = lock(&hooks).get("a").cloned().unwrap();
    let mutated = make_decl("a", "comp", 99);
    hook_a(&fiber_a, mutated.clone());
    assert_eq!(group.revision(), rev_before + 1);
    assert_eq!(group.config(), vec![mutated]);

    // Removing "a" makes the old commit hook stale; calling it must be a no-op.
    group.reconcile(vec![]).unwrap();
    group.settle().await.unwrap();
    let rev_after_remove = group.revision();
    hook_a(&fiber_a, make_decl("a", "comp", 123));
    assert_eq!(group.revision(), rev_after_remove);
    assert!(group.config().is_empty());
}

#[tokio::test]
async fn config_index_stays_consistent_across_swap_remove_updates_and_commit_hooks() {
    let ctx = Context::new();
    let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let hooks_ref = Arc::clone(&hooks);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        let comp = Component::with_config::<ConfigValue, _>(|child_ctx, _cfg| {
            child_ctx
                .fiber()
                .on_update(|_next, _restart| Box::pin(async { Ok(()) }))?;
            Ok(EffectOutput::None)
        });
        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        lock(&hooks_ref).insert(id, (fiber.clone(), commit));
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    group
        .apply_actions(&[
            GroupAction::Create {
                id: "a".to_owned(),
                config: make_decl("a", "comp", 1),
            },
            GroupAction::Create {
                id: "b".to_owned(),
                config: make_decl("b", "comp", 2),
            },
            GroupAction::Create {
                id: "c".to_owned(),
                config: make_decl("c", "comp", 3),
            },
            GroupAction::Create {
                id: "d".to_owned(),
                config: make_decl("d", "comp", 4),
            },
        ])
        .unwrap();
    group.settle().await.unwrap();

    // Remove middle element "b" (swap_remove moves "d" into index 1), then remove "a" (moves "c" into index 0).
    group
        .apply_actions(&[
            GroupAction::Remove { id: "b".to_owned() },
            GroupAction::Remove { id: "a".to_owned() },
            GroupAction::Update {
                id: "d".to_owned(),
                config: make_decl("d", "comp", 40),
            },
        ])
        .unwrap();
    group.settle().await.unwrap();

    // Commit hook on moved elements "c" and "d" must update their exact slots in O(1).
    let (fiber_c, hook_c) = lock(&hooks).get("c").cloned().unwrap();
    let (fiber_d, hook_d) = lock(&hooks).get("d").cloned().unwrap();
    hook_c(&fiber_c, make_decl("c", "comp", 300));
    hook_d(&fiber_d, make_decl("d", "comp", 400));

    let cfg = group.config();
    assert_eq!(cfg.len(), 2);
    assert!(cfg.contains(&make_decl("c", "comp", 300)));
    assert!(cfg.contains(&make_decl("d", "comp", 400)));

    // Verify internal index matches config positions exactly.
    let state = lock(&group.state);
    assert_eq!(state.config_index.len(), state.config.len());
    for (id, &idx) in &state.config_index {
        assert_eq!(decl_id(&state.config[idx]), Some(id.as_str()));
    }
}

#[tokio::test]
async fn staged_fiber_commit_hook_is_guarded_before_phase_2_commit() {
    let ctx = Context::new();
    let fail_second = Arc::new(AtomicBool::new(true));
    let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let fail_ref = Arc::clone(&fail_second);
    let hooks_ref = Arc::clone(&hooks);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        if id == "second" && fail_ref.load(Ordering::SeqCst) {
            return Err(CoreError::custom("second failed"));
        }

        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;

        // Attempt an immediate write-back while still in Phase 1 (before Phase 2 commits).
        commit(&fiber, make_decl(&id, "comp", 999));

        lock(&hooks_ref).insert(id, (fiber.clone(), commit));
        Ok(fiber)
    });

    let group = Group::new(ctx, spawner);
    let initial = vec![make_decl("a", "comp", 1)];
    group.reconcile(initial.clone()).unwrap();
    group.settle().await.unwrap();

    // Phase 1 write-back for "a" must have been ignored; committed config is the declared one.
    assert_eq!(group.config(), initial);
    assert_eq!(group.revision(), 1);

    // Replacement fiber for "a" in Phase 1 (followed by failing "second") must NOT
    // overwrite existing "a"'s config or bump revision.
    let err = group
        .apply_actions(&[
            GroupAction::Create {
                id: "a".to_owned(),
                config: make_decl("a", "comp", 2),
            },
            GroupAction::Create {
                id: "second".to_owned(),
                config: make_decl("second", "comp", 3),
            },
        ])
        .unwrap_err();
    assert!(err.to_string().contains("second failed"));
    assert_eq!(group.config(), initial);
    assert_eq!(group.revision(), 1);
    group.settle().await.unwrap();

    // Succeeding batch: Phase 1 write-back is still ignored, but post-commit write-back works.
    fail_second.store(false, Ordering::SeqCst);
    let target = vec![make_decl("a", "comp", 1), make_decl("second", "comp", 3)];
    group.reconcile(target.clone()).unwrap();
    group.settle().await.unwrap();
    assert_eq!(group.config(), target);
    assert_eq!(group.revision(), 2);

    let (fiber_second, hook_second) = lock(&hooks).get("second").cloned().unwrap();
    let updated_second = make_decl("second", "comp", 42);
    hook_second(&fiber_second, updated_second.clone());
    assert_eq!(group.revision(), 3);
    assert_eq!(
        group.config(),
        vec![make_decl("a", "comp", 1), updated_second]
    );
}

#[tokio::test]
async fn on_commit_callback_fires_for_active_child_and_skips_stale_or_unchanged() {
    let ctx = Context::new();
    let hooks: Arc<Mutex<HashMap<String, (Fiber, CommitHook)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let hooks_ref = Arc::clone(&hooks);

    let spawner: SpecSpawner = Arc::new(move |parent_ctx, decl, commit| {
        let id = decl_id(&decl).unwrap().to_owned();
        let comp =
            Component::with_config::<ConfigValue, _>(|_child_ctx, _cfg| Ok(EffectOutput::None));
        let fiber = parent_ctx.use_component_with(comp, Arc::new(decl), FiberOptions::default())?;
        lock(&hooks_ref).insert(id, (fiber.clone(), commit));
        Ok(fiber)
    });

    let committed: Arc<Mutex<Vec<(String, ConfigValue)>>> = Arc::new(Mutex::new(Vec::new()));
    let committed_ref = Arc::clone(&committed);

    let group = Group::new(ctx, spawner).with_on_commit(Arc::new(move |id, next| {
        lock(&committed_ref).push((id.to_owned(), next.clone()));
    }));

    group.reconcile(vec![make_decl("a", "comp", 1)]).unwrap();
    group.settle().await.unwrap();

    let (fiber_a, hook_a) = lock(&hooks).get("a").cloned().unwrap();
    let mutated = make_decl("a", "comp", 55);
    hook_a(&fiber_a, mutated.clone());
    // Calling again with identical value must be a no-op.
    hook_a(&fiber_a, mutated.clone());

    assert_eq!(*lock(&committed), vec![("a".to_owned(), mutated)]);

    // Removing the child makes subsequent hook calls a no-op.
    group.reconcile(vec![]).unwrap();
    group.settle().await.unwrap();
    hook_a(&fiber_a, make_decl("a", "comp", 99));
    assert_eq!(lock(&committed).len(), 1);
}
