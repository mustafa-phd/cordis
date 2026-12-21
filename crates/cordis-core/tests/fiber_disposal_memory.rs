use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use cordis_core::reflect;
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
        let located = reflect::locate(&ctx, EchoService::NAME);
        assert!(located.is_some());
        Ok(EffectOutput::None)
    })
    .with_name("echo-consumer")
    .with_inject([EchoService::NAME]);

    let cfg_any: Arc<dyn Any + Send + Sync> = cfg;
    let fiber = root
        .use_component_with(comp, cfg_any, FiberOptions::default())
        .unwrap();
    fiber.await_active().await.unwrap();

    let runtime = fiber
        .runtime()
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
    let saw_runtime_in_dispose_hook = Arc::new(AtomicBool::new(false));
    let saw_runtime_in_effect_disposer = Arc::new(AtomicBool::new(false));

    let hook_flag = Arc::clone(&saw_runtime_in_dispose_hook);
    let options = FiberOptions {
        dispose: Some(Arc::new(move |fiber| {
            if fiber.runtime().is_some() && fiber.ctx().fiber().id() == fiber.id() {
                hook_flag.store(true, Ordering::SeqCst);
            }
        })),
        ..FiberOptions::default()
    };

    let effect_flag = Arc::clone(&saw_runtime_in_effect_disposer);
    let comp = Component::new(move |ctx| {
        let fiber = ctx.fiber().clone();
        let flag = Arc::clone(&effect_flag);
        Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
                if fiber.runtime().is_some() && fiber.ctx().fiber().id() == fiber.id() {
                    flag.store(true, Ordering::SeqCst);
                }
                Ok(())
            })
        }))
    })
    .with_name("teardown-visibility");

    let fiber = root
        .use_component_with(comp, Arc::new(()), options)
        .unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();

    assert!(saw_runtime_in_dispose_hook.load(Ordering::SeqCst));
    assert!(saw_runtime_in_effect_disposer.load(Ordering::SeqCst));

    // Root fiber restart via dispose() must reuse the root fiber and remain active.
    let gen_before = root.fiber().generation();
    root.fiber().dispose().await.unwrap();
    assert_eq!(root.fiber().state(), FiberState::Active);
    assert!(root.fiber().generation() > gen_before);
    assert_eq!(root.fiber().ctx().fiber().id(), 0);
}
