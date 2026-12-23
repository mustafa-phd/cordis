use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use cordis_core::{
    Component, Context, Disposable, EffectOutput, FiberOptions, FiberState, Service,
};

struct PayloadConfig {
    _bytes: Vec<u8>,
}

struct DropProbe;

struct EchoService {
    value: u32,
}

impl Service for EchoService {
    const NAME: &'static str = "echo";
    type Metadata = ();
}

#[tokio::test]
async fn disposing_100_child_components_drops_all_64kib_configs() {
    let root = Context::new();
    let mut weak_configs: Vec<Weak<PayloadConfig>> = Vec::with_capacity(100);

    for i in 0..100 {
        let cfg = Arc::new(PayloadConfig {
            _bytes: vec![i as u8; 64 * 1024],
        });
        weak_configs.push(Arc::downgrade(&cfg));

        let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name(format!("child-{i}"));
        let cfg_any: Arc<dyn Any + Send + Sync> = cfg;
        let fiber = root
            .use_component_with(comp, cfg_any, FiberOptions::default())
            .unwrap();
        fiber.await_active().await.unwrap();
        fiber.dispose().await.unwrap();
        drop(fiber);
    }

    let leaked = weak_configs
        .iter()
        .filter(|weak| weak.upgrade().is_some())
        .count();
    assert_eq!(
        leaked, 0,
        "all 100 disposed child 64 KiB configs must be dropped"
    );
}

#[tokio::test]
async fn disposing_child_with_inject_services_drops_config_and_runtime() {
    let root = Context::new();
    let provider = Component::new(|ctx| {
        ctx.provide(Arc::new(EchoService { value: 42 }))?;
        Ok(EffectOutput::None)
    })
    .with_name("echo-provider");
    let provider_fiber = root.use_component(provider).unwrap();
    provider_fiber.await_active().await.unwrap();

    let cfg = Arc::new(PayloadConfig {
        _bytes: vec![7u8; 64 * 1024],
    });
    let weak_cfg = Arc::downgrade(&cfg);

    let comp = Component::with_config::<PayloadConfig, _>(|ctx, _cfg| {
        // Populate both typed and named admission caches on the child fiber.
        let svc = ctx.service::<EchoService>().unwrap();
        assert_eq!(svc.value, 42);
        let located = ctx.service_named::<EchoService>(EchoService::NAME);
        assert!(located.is_ok());
        Ok(EffectOutput::None)
    })
    .with_name("echo-consumer")
    .with_inject([EchoService::NAME]);

    let cfg_any: Arc<dyn Any + Send + Sync> = cfg;
    let fiber = root
        .use_component_with(comp.clone(), cfg_any, FiberOptions::default())
        .unwrap();
    fiber.await_active().await.unwrap();

    let runtime = root
        .components()
        .get(&comp)
        .expect("active child fiber should have a ComponentRuntime");
    let weak_runtime = Arc::downgrade(&runtime);
    drop(runtime);

    fiber.dispose().await.unwrap();
    drop(fiber);

    assert!(
        weak_cfg.upgrade().is_none(),
        "child config must drop after dispose when inject populated local_admission and admission_cache"
    );
    assert!(
        weak_runtime.upgrade().is_none(),
        "child ComponentRuntime must drop after dispose"
    );
}

#[tokio::test]
async fn leaked_disposable_does_not_pin_disposed_child_fiber_or_config() {
    let root = Context::new();
    let cfg = Arc::new(PayloadConfig {
        _bytes: vec![1u8; 64 * 1024],
    });
    let weak_cfg = Arc::downgrade(&cfg);

    let probe = Arc::new(DropProbe);
    let weak_probe = Arc::downgrade(&probe);
    let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
    drop(probe);

    let leaked_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let disposer_ran = Arc::new(AtomicBool::new(false));

    let leaked_slot_clone = Arc::clone(&leaked_slot);
    let disposer_ran_clone = Arc::clone(&disposer_ran);
    let comp = Component::with_config::<PayloadConfig, _>(move |ctx, _cfg| {
        let ran = Arc::clone(&disposer_ran_clone);
        let disposable = ctx.fiber().effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    ran.store(true, Ordering::SeqCst);
                    Ok(())
                }))
            },
            Some("leaked-effect"),
        )?;
        ctx.fiber().leak(&disposable);
        *leaked_slot_clone.lock().unwrap() = Some(disposable);
        Ok(EffectOutput::None)
    })
    .with_name("leaking-child");

    let cfg_any: Arc<dyn Any + Send + Sync> = cfg;
    let fiber = scoped_parent
        .use_component_with(comp, cfg_any, FiberOptions::default())
        .unwrap();
    drop(scoped_parent);

    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();
    drop(fiber);

    let leaked_disposable = leaked_slot
        .lock()
        .unwrap()
        .take()
        .expect("component should have stored leaked disposable");

    assert!(
        !disposer_ran.load(Ordering::SeqCst),
        "leaked disposable must not have been disposed automatically on fiber teardown"
    );
    assert!(
        weak_cfg.upgrade().is_none(),
        "disposed child config must drop while leaked disposable stays alive"
    );
    assert!(
        weak_probe.upgrade().is_none(),
        "disposed child fiber must drop while leaked disposable stays alive"
    );

    leaked_disposable.dispose().await.unwrap();
    assert!(
        disposer_ran.load(Ordering::SeqCst),
        "disposing leaked disposable afterward must execute its disposer"
    );
}

#[tokio::test]
async fn inspecting_ctx_and_config_after_dispose_does_not_panic_or_reintroduce_cycle() {
    let root = Context::new();
    let cfg = Arc::new(PayloadConfig {
        _bytes: vec![9u8; 64 * 1024],
    });
    let weak_cfg = Arc::downgrade(&cfg);

    let probe = Arc::new(DropProbe);
    let weak_probe = Arc::downgrade(&probe);
    let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
    drop(probe);

    let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None))
        .with_name("inspect-after-dispose");
    let cfg_any: Arc<dyn Any + Send + Sync> = cfg;
    let fiber = scoped_parent
        .use_component_with(comp, cfg_any, FiberOptions::default())
        .unwrap();
    drop(scoped_parent);

    fiber.await_active().await.unwrap();
    let fiber_id = fiber.id();

    fiber.dispose().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert!(
        weak_cfg.upgrade().is_none(),
        "config payload should already be released after dispose"
    );

    // Calling ctx() and config() on a disposed fiber must not panic.
    let disposed_ctx = fiber.ctx();
    let disposed_cfg = fiber.config();
    assert_eq!(disposed_ctx.fiber().id(), fiber_id);
    assert_eq!(disposed_ctx.fiber().state(), FiberState::Disposed);
    assert!(disposed_ctx.meta::<Arc<DropProbe>>("probe").is_some());
    assert!(disposed_cfg.downcast_ref::<()>().is_some());
    let _ = disposed_ctx.root();

    // Once the returned Context and Fiber handles are dropped, the fiber itself must drop.
    drop(disposed_ctx);
    drop(disposed_cfg);
    drop(fiber);

    assert!(
        weak_probe.upgrade().is_none(),
        "fiber must drop once transient Context and Fiber handles are dropped"
    );
}

#[tokio::test]
async fn teardown_hooks_see_active_context_and_root_restart_reuses_root_fiber() {
    let root = Context::new();
    let saw_ctx_in_effect_disposer = Arc::new(AtomicBool::new(false));

    let effect_flag = Arc::clone(&saw_ctx_in_effect_disposer);
    let comp = Component::new(move |ctx| {
        let fiber = ctx.fiber().clone();
        let flag = Arc::clone(&effect_flag);
        Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
                if fiber.ctx().fiber().id() == fiber.id() {
                    flag.store(true, Ordering::SeqCst);
                }
                Ok(())
            })
        }))
    })
    .with_name("teardown-visibility");

    let fiber = root
        .use_component_with(comp, Arc::new(()), FiberOptions::default())
        .unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();

    assert!(saw_ctx_in_effect_disposer.load(Ordering::SeqCst));

    // Root fiber restart via dispose() must reuse the root fiber and remain active.
    let gen_before = root.fiber().generation();
    root.fiber().dispose().await.unwrap();
    assert_eq!(root.fiber().state(), FiberState::Active);
    assert!(root.fiber().generation() > gen_before);
    assert_eq!(root.fiber().ctx().fiber().id(), 0);
}

#[tokio::test]
async fn leaking_parent_effect_preserves_adopted_children_on_fiber_dispose() {
    let root = Context::new();
    let disposed_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let leaked_parent: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

    let log_comp = Arc::clone(&disposed_log);
    let leaked_slot = Arc::clone(&leaked_parent);
    let comp = Component::new(move |ctx| {
        let log1 = Arc::clone(&log_comp);
        let child1 = ctx.fiber().effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    log1.lock().unwrap().push("child1");
                    Ok(())
                }))
            },
            Some("child1"),
        )?;

        let log2 = Arc::clone(&log_comp);
        let child2 = ctx.fiber().effect(
            move || {
                Ok(EffectOutput::sync(move || {
                    log2.lock().unwrap().push("child2");
                    Ok(())
                }))
            },
            Some("child2"),
        )?;

        let parent = ctx.fiber().effect(
            move || Ok(EffectOutput::Children(vec![child1, child2])),
            Some("parent"),
        )?;
        ctx.fiber().leak(&parent);
        *leaked_slot.lock().unwrap() = Some(parent);
        Ok(EffectOutput::None)
    })
    .with_name("leak-parent-with-children");

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();
    drop(fiber);

    assert!(
        disposed_log.lock().unwrap().is_empty(),
        "adopted children of a leaked parent effect must not be disposed when the fiber disposes"
    );

    let parent = leaked_parent
        .lock()
        .unwrap()
        .take()
        .expect("leaked parent disposable must be stored");
    parent.dispose().await.unwrap();
    assert_eq!(*disposed_log.lock().unwrap(), vec!["child2", "child1"]);
}

#[tokio::test]
async fn early_parent_disposal_removes_adopted_child_slots_from_fiber_disposables() {
    let root = Context::new();
    let probe_same = Arc::new(DropProbe);
    let weak_same = Arc::downgrade(&probe_same);
    let probe_other = Arc::new(DropProbe);
    let weak_other = Arc::downgrade(&probe_other);

    // Create a second live fiber whose child disposable will be adopted by `fiber_a`.
    let other_fiber = root
        .use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("other-owner"))
        .unwrap();
    other_fiber.await_active().await.unwrap();

    let child_same_ran = Arc::new(AtomicBool::new(false));
    let child_other_ran = Arc::new(AtomicBool::new(false));

    let child_other = other_fiber
        .effect(
            {
                let ran = Arc::clone(&child_other_ran);
                let probe = Arc::clone(&probe_other);
                move || {
                    Ok(EffectOutput::sync(move || {
                        let _keep = probe;
                        ran.store(true, Ordering::SeqCst);
                        Ok(())
                    }))
                }
            },
            Some("child-from-other-fiber"),
        )
        .unwrap();
    drop(probe_other);

    let parent_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let parent_slot_cb = Arc::clone(&parent_slot);
    let child_same_ran_cb = Arc::clone(&child_same_ran);
    let child_other_slot = Arc::new(Mutex::new(Some(child_other)));
    let child_other_slot_cb = Arc::clone(&child_other_slot);
    let probe_same_slot = Arc::new(Mutex::new(Some(probe_same)));
    let probe_same_slot_cb = Arc::clone(&probe_same_slot);

    let fiber_a = root
        .use_component(
            Component::new(move |ctx| {
                let probe = probe_same_slot_cb.lock().unwrap().take().unwrap();
                let ran = Arc::clone(&child_same_ran_cb);
                let child_same = ctx.fiber().effect(
                    move || {
                        Ok(EffectOutput::sync(move || {
                            let _keep = probe;
                            ran.store(true, Ordering::SeqCst);
                            Ok(())
                        }))
                    },
                    Some("child-from-same-fiber"),
                )?;
                let child_other = child_other_slot_cb.lock().unwrap().take().unwrap();
                let parent = ctx.fiber().effect(
                    move || Ok(EffectOutput::Children(vec![child_same, child_other])),
                    Some("parent-effect"),
                )?;
                *parent_slot_cb.lock().unwrap() = Some(parent);
                Ok(EffectOutput::None)
            })
            .with_name("adopting-owner"),
        )
        .unwrap();
    fiber_a.await_active().await.unwrap();

    // Dispose parent early while both `fiber_a` and `other_fiber` remain active.
    let parent = parent_slot.lock().unwrap().take().unwrap();
    parent.dispose().await.unwrap();
    drop(parent);

    assert!(child_same_ran.load(Ordering::SeqCst));
    assert!(child_other_ran.load(Ordering::SeqCst));
    assert!(
        weak_same.upgrade().is_none(),
        "disposing parent early must detach adopted child from same fiber's disposables"
    );
    assert!(
        weak_other.upgrade().is_none(),
        "disposing parent early must detach adopted child from previous owner fiber's disposables"
    );

    fiber_a.dispose().await.unwrap();
    other_fiber.dispose().await.unwrap();
}
