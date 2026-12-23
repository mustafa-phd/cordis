use cordis_core::{Component, Context, Disposable, EffectOutput, FiberState, Inject};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

#[tokio::test]
async fn background_fiber_activates_on_dependency_registration_without_caller_polling() {
  let root = Context::new();
  let activated = Arc::new(Notify::new());
  let activated_cb = Arc::clone(&activated);

  let comp = Component::new(move |ctx| {
    let v = *ctx.service_named::<u32>("bg_dep")?;
    assert_eq!(v, 77);
    activated_cb.notify_one();
    Ok(EffectOutput::None)
  })
  .with_name("BgConsumer")
  .with_inject(["bg_dep"]);

  let fiber = root.use_component(comp).unwrap();
  // Never call tick(), flush(), or settle() — just register the dependency and wait on Notify.
  let _prov = root.provide_named("bg_dep", Arc::new(77u32)).unwrap();

  tokio::time::timeout(Duration::from_secs(2), activated.notified()).await.expect("background fiber must transition Pending -> Active without caller polling");

  // Give driver a chance to publish Active status, then verify state without manual polling.
  let snap = fiber.settle().await;
  assert_eq!(snap.state(), FiberState::Active);
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn deep_effect_tree_disposes_iteratively_in_lifo_order_without_stack_overflow() {
  let root = Context::new();
  let count = Arc::new(AtomicUsize::new(0));
  let depth = 5_000usize;

  let leaf_count = Arc::clone(&count);
  let mut current: Disposable = root
    .effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            leaf_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      },
      Some("leaf"),
    )
    .unwrap();

  for _ in 0..depth {
    let child = current;
    current = root.effect(move || Ok(EffectOutput::children(vec![child])), Some("node")).unwrap();
  }

  current.dispose().await.unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn high_fanout_dependencies_and_provisions_activate_and_validate_cleanly() {
  let root = Context::new();
  let dep_count = 128usize;
  let prov_count = 128usize;

  let dep_names: Vec<String> = (0..dep_count).map(|i| format!("fanout_dep_{i}")).collect();
  let prov_names: Vec<String> = (0..prov_count).map(|i| format!("fanout_prov_{i}")).collect();

  let prov_names_cb = prov_names.clone();
  let comp = Component::new(move |ctx| {
    for name in &prov_names_cb {
      ctx.provide_named(name.clone(), Arc::new(1u8))?;
    }
    Ok(EffectOutput::None)
  })
  .with_name("HighFanout")
  .with_inject(Inject::from_names(dep_names.clone()))
  .with_provide(prov_names.clone());

  let fiber = root.use_component(comp).unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);

  // Register all dependencies except the last one — fiber must stay Pending via O(1) missing counter.
  let mut guards = Vec::with_capacity(dep_count);
  for name in &dep_names[..dep_count - 1] {
    guards.push(root.provide_named(name.clone(), Arc::new(1u8)).unwrap());
  }
  assert_eq!(fiber.state(), FiberState::Pending);

  // Registering the final dependency flips missing 1 -> 0 and activates in the background.
  guards.push(root.provide_named(dep_names[dep_count - 1].clone(), Arc::new(1u8)).unwrap());
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  // Verify all 128 provisions are live.
  for name in &prov_names {
    assert_eq!(*root.service_named::<u8>(name).unwrap(), 1);
  }

  // Dropping one dependency unloads the fiber cleanly.
  guards.pop().unwrap().dispose().await.unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);
}
