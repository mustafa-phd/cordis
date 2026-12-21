use cordis_core::{
    AccessErrorKind, Component, Context, CoreError, EffectMetadata, EffectOutput, FiberErrorCode,
    FiberOptions, FiberSnapshot, RealmId, UpdateSupersededError, ValidationError, ValidationIssue,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

#[tokio::test]
async fn effect_trees_leak_and_reverse_disposal_order() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);
    let o3 = Arc::clone(&order);
    let leaked_handle: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let lh = Arc::clone(&leaked_handle);

    let fiber = root
        .use_component(Component::new(move |ctx| {
            let o1_c = Arc::clone(&o1);
            let a = ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        o1_c.lock().unwrap().push("a");
                        Ok(())
                    }))
                },
                Some("effect-a"),
            )?;
            let o2_c = Arc::clone(&o2);
            let b = ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        o2_c.lock().unwrap().push("b");
                        Ok(())
                    }))
                },
                Some("effect-b"),
            )?;
            let o3_c = Arc::clone(&o3);
            let leaked = ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        o3_c.lock().unwrap().push("leaked");
                        Ok(())
                    }))
                },
                Some("effect-leaked"),
            )?;
            ctx.fiber().leak(&leaked);
            *lh.lock().unwrap() = Some(leaked);

            Ok(EffectOutput::children(vec![a, b]))
        }))
        .unwrap();

    fiber.await_active().await.unwrap();

    // Verify nested EffectMetadata tree including caller provenance
    let effects = fiber.get_effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].label.as_deref(), Some("apply"));
    assert!(effects[0].place.is_some());
    assert!(effects[0].registered_at.is_some());
    assert_eq!(effects[0].children.len(), 2);
    assert_eq!(effects[0].children[0].label.as_deref(), Some("effect-a"));
    assert!(
        effects[0].children[0]
            .place
            .as_deref()
            .is_some_and(|p| p.contains("effect_config_replace.rs"))
    );
    assert!(effects[0].children[0].registered_at.is_some());
    assert!(effects[0].children[0].children.is_empty());
    assert_eq!(effects[0].children[1].label.as_deref(), Some("effect-b"));
    assert!(
        effects[0].children[1]
            .place
            .as_deref()
            .is_some_and(|p| p.contains("effect_config_replace.rs"))
    );
    assert!(effects[0].children[1].registered_at.is_some());
    assert!(effects[0].children[1].children.is_empty());

    // Disposing fiber tears down b then a (LIFO), while leaked effect stays alive!
    fiber.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["b", "a"]);

    // Caller manually disposes leaked effect.
    let leaked = leaked_handle.lock().unwrap().take().unwrap();
    leaked.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["b", "a", "leaked"]);
}

#[tokio::test]
async fn fiber_tasks_and_abort_signal_semantics() {
    let root = Context::new();
    let gate = Arc::new(Notify::new());
    let timeline = Arc::new(Mutex::new(Vec::new()));

    let t_disp = Arc::clone(&timeline);
    let fiber = root
        .use_component(Component::new(move |ctx| {
            let td = Arc::clone(&t_disp);
            ctx.effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        td.lock().unwrap().push("disposed");
                        Ok(())
                    }))
                },
                Some("cleanup"),
            )?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    fiber.await_active().await.unwrap();

    let signal = fiber.signal();
    assert!(!signal.is_aborted());
    let t_abort = Arc::clone(&timeline);
    let fiber_for_abort = fiber.clone();
    let running_in_abort = Arc::new(AtomicBool::new(true));
    let ria = Arc::clone(&running_in_abort);
    signal.on_abort(move || {
        t_abort.lock().unwrap().push("aborted");
        ria.store(fiber_for_abort.is_running(), Ordering::SeqCst);
        assert_eq!(
            fiber_for_abort.task(async {}).err().unwrap().code,
            FiberErrorCode::NotRunning
        );
    });

    let g_task = Arc::clone(&gate);
    let t_task = Arc::clone(&timeline);
    let task_fut = fiber
        .task(async move {
            g_task.notified().await;
            t_task.lock().unwrap().push("task-done");
            42
        })
        .unwrap();

    let dispose_fut = fiber.dispose();
    tokio::pin!(dispose_fut);
    tokio::pin!(task_fut);

    tokio::select! {
        _ = &mut dispose_fut => panic!("dispose should wait for active task"),
        _ = root.tick() => {}
    }
    assert!(signal.is_aborted());
    assert!(!running_in_abort.load(Ordering::SeqCst));
    assert_eq!(*timeline.lock().unwrap(), vec!["aborted"]);

    gate.notify_one();
    let (task_val, dispose_res) = tokio::join!(task_fut, dispose_fut);
    assert_eq!(task_val, 42);
    dispose_res.unwrap();
    assert_eq!(
        *timeline.lock().unwrap(),
        vec!["aborted", "task-done", "disposed"]
    );
}

#[tokio::test]
async fn config_validation_in_place_update_and_update_superseded_error() {
    let root = Context::new();
    let gate = Arc::new(Notify::new());
    let applied = Arc::new(Mutex::new(Vec::new()));
    let runs = Arc::new(AtomicUsize::new(0));

    let g_val = Arc::clone(&gate);
    let comp = Component::with_config::<i32, _>({
        let applied = Arc::clone(&applied);
        let runs = Arc::clone(&runs);
        move |ctx, cfg| {
            runs.fetch_add(1, Ordering::SeqCst);
            applied.lock().unwrap().push(*cfg);
            let applied_upd = Arc::clone(&applied);
            ctx.fiber().on_update(move |new_cfg, next| {
                let applied_upd = Arc::clone(&applied_upd);
                Box::pin(async move {
                    let val = *new_cfg.downcast_ref::<i32>().unwrap();
                    if val == 99 {
                        // Calling next() triggers a full restart
                        return next().await;
                    }
                    // Omitting next() applies in place!
                    applied_upd.lock().unwrap().push(val);
                    Ok(())
                })
            })?;
            Ok(EffectOutput::None)
        }
    })
    .with_validator(Arc::new(move |raw| {
        let g = Arc::clone(&g_val);
        Box::pin(async move {
            let val = *raw
                .downcast_ref::<i32>()
                .ok_or_else(|| ValidationError::new(vec![ValidationIssue::new("expected i32")]))?;
            if val < 0 {
                return Err(CoreError::Validation(ValidationError::new(vec![
                    ValidationIssue::with_path("must be non-negative", vec!["value".to_owned()]),
                ])));
            }
            if val == 10 {
                // Slow validation that will be superseded by a newer update!
                g.notified().await;
            }
            Ok(Arc::new(val) as Arc<dyn std::any::Any + Send + Sync>)
        })
    }));

    let fiber = root
        .use_component_with(comp, Arc::new(1i32), FiberOptions::default())
        .unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(*applied.lock().unwrap(), vec![1]);
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // Invalid update rejects with ValidationError
    let err = fiber.update(Arc::new(-5i32)).await.unwrap_err();
    assert!(matches!(err, CoreError::Validation(_)));

    // Concurrent updates: slow update(10) is superseded by fast update(20)!
    let slow = fiber.update(Arc::new(10i32));
    let fast = fiber.update(Arc::new(20i32));
    fast.await.unwrap();
    fiber.await_active().await.unwrap();
    gate.notify_one();
    let slow_err = slow.await.unwrap_err();
    assert_eq!(
        slow_err,
        CoreError::UpdateSuperseded(UpdateSupersededError::new())
    );
    // Applied in place without restarting!
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(*applied.lock().unwrap(), vec![1, 20]);

    // Update calling next() triggers a restart
    fiber.update(Arc::new(99i32)).await.unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert_eq!(*applied.lock().unwrap(), vec![1, 20, 99]);
}

#[tokio::test]
async fn component_registry_replace_and_namespaces() {
    let root = Context::new();
    let log = Arc::new(Mutex::new(Vec::new()));

    let log_old = Arc::clone(&log);
    let old = Component::with_config::<i32, _>(move |_ctx, cfg| {
        log_old.lock().unwrap().push(format!("old:{}", *cfg));
        let l = Arc::clone(&log_old);
        Ok(EffectOutput::sync(move || {
            l.lock().unwrap().push("old:dispose".to_owned());
            Ok(())
        }))
    });

    let log_new = Arc::clone(&log);
    let next = Component::with_config::<i32, _>(move |_ctx, cfg| {
        log_new.lock().unwrap().push(format!("new:{}", *cfg));
        Ok(EffectOutput::None)
    });

    let fiber = root
        .use_component_with(old.clone(), Arc::new(7i32), FiberOptions::default())
        .unwrap();
    let orig_id = fiber.id();
    fiber.await_active().await.unwrap();

    let replaced = root.components().replace(&old, next.clone());
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].id(), orig_id);
    fiber.await_active().await.unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["old:7", "old:dispose", "new:7"]);

    // Subsequent use of `old` forwards through alias to `next`!
    let fiber2 = root
        .use_component_with(old, Arc::new(8i32), FiberOptions::default())
        .unwrap();
    fiber2.await_active().await.unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["old:7", "old:dispose", "new:7", "new:8"]
    );

    // Built-in `std` namespace and reserved name protection
    let std_err = root.provide_named("std", Arc::new(1i32)).unwrap_err();
    assert!(
        std_err
            .to_string()
            .starts_with("property \"std\" is already declared as accessor (at "),
        "unexpected error: {std_err}"
    );
    root.use_component(Component::new(|ctx| {
        ctx.provide_named("std:counter", Arc::new(42i32))?;
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
    assert_eq!(
        *root
            .service_in_namespace::<i32>("std", "counter")
            .unwrap()
            .inner(),
        Arc::new(42i32)
    );

    // Uninjected sibling child cannot read std:counter
    root.use_component(Component::new(|ctx| {
        let err = ctx
            .service_in_namespace::<i32>("std", "counter")
            .unwrap_err();
        assert_eq!(err.kind, AccessErrorKind::NotInjected);
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
}

#[test]
fn postcard_binary_serde_round_trip_for_core_metadata_types() {
    let snapshot = FiberSnapshot::Pending {
        missing: vec!["database".to_owned(), "logger".to_owned()],
    };
    let bytes = postcard::to_allocvec(&snapshot).unwrap();
    let decoded: FiberSnapshot = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, snapshot);

    let effects = EffectMetadata {
        label: Some("apply".to_owned()),
        children: vec![EffectMetadata {
            label: Some("ctx.on(\"ping\")".to_owned()),
            children: vec![],
            place: Some("tests/effect_config_replace.rs:10:5".to_owned()),
            registered_at: Some(cordis_core::Timestamp::from_unix(
                1_700_000_000,
                123_000_000,
            )),
        }],
        place: Some("tests/effect_config_replace.rs:5:1".to_owned()),
        registered_at: Some(cordis_core::Timestamp::from_unix(1_700_000_000, 0)),
    };
    let bytes = postcard::to_allocvec(&effects).unwrap();
    let decoded: EffectMetadata = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, effects);

    let realm = RealmId::new();
    let bytes = postcard::to_allocvec(&realm).unwrap();
    let decoded: RealmId = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, realm);

    let superseded = CoreError::UpdateSuperseded(UpdateSupersededError::new());
    let bytes = postcard::to_allocvec(&superseded).unwrap();
    let decoded: CoreError = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, superseded);
}
