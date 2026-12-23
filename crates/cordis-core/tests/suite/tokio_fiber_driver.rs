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

#[tokio::test]
async fn notify_waiters_loops_drain_tasks_flush_and_release_dependents_without_hanging() {
  let root = Context::new();

  for iter in 0..32u32 {
    let svc_name = format!("notify_svc_{iter}");
    let prov = root.provide_named(svc_name.clone(), Arc::new(iter)).unwrap();

    let task_done = Arc::new(AtomicUsize::new(0));
    let task_done_cb = Arc::clone(&task_done);
    let comp = Component::new(move |ctx| {
      let _ = ctx.service_named::<u32>(&svc_name)?;
      let done = Arc::clone(&task_done_cb);
      let fut = ctx.fiber().task(async move {
        tokio::task::yield_now().await;
        done.fetch_add(1, Ordering::SeqCst);
      })?;
      tokio::spawn(fut);
      Ok(EffectOutput::None)
    })
    .with_name("NotifyWaitersConsumer")
    .with_inject(vec![format!("notify_svc_{iter}")]);

    let fiber = root.use_component(comp).unwrap();

    // Exercises RuntimeTracker::flush
    tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("RuntimeTracker::flush must not hang");
    assert_eq!(fiber.state(), FiberState::Active);

    // Exercises ServiceImpl::wait_until_released and TaskTracker::wait_idle during dependent unload
    tokio::time::timeout(Duration::from_secs(2), prov.dispose()).await.expect("ServiceImpl::wait_until_released must not hang").unwrap();
    assert_eq!(task_done.load(Ordering::SeqCst), 1);

    // Exercises TaskTracker::wait_idle and RuntimeTracker::flush on fiber disposal
    tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("fiber.dispose() must not hang").unwrap();
    tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("post-dispose RuntimeTracker::flush must not hang");
  }
}

#[tokio::test]
async fn concurrent_fiber_mount_and_service_registration_never_hangs_await_active() {
  let handle = tokio::runtime::Handle::current();
  for iter in 0..64u32 {
    let root = Context::new();
    let dep_a = format!("race_dep_a_{iter}");
    let dep_b = format!("race_dep_b_{iter}");
    let dep_c = format!("race_dep_c_{iter}");
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let root_mount = root.clone();
    let barrier_mount = Arc::clone(&barrier);
    let deps_mount = vec![dep_a.clone(), dep_b.clone(), dep_c.clone()];
    let h_mount = handle.clone();
    let mount_thread = std::thread::spawn(move || {
      let _guard = h_mount.enter();
      barrier_mount.wait();
      let mut fibers = Vec::with_capacity(8);
      for idx in 0..8usize {
        let comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("RaceMount_{iter}_{idx}")).with_inject(Inject::from_names(deps_mount.clone()));
        fibers.push(root_mount.use_component(comp).unwrap());
      }
      fibers
    });

    let root_prov = root.clone();
    let barrier_prov = Arc::clone(&barrier);
    let h_prov = handle.clone();
    let prov_thread = std::thread::spawn(move || {
      let _guard = h_prov.enter();
      barrier_prov.wait();
      let g1 = root_prov.provide_named(dep_a, Arc::new(1u32)).unwrap();
      let g2 = root_prov.provide_named(dep_b, Arc::new(2u32)).unwrap();
      let g3 = root_prov.provide_named(dep_c, Arc::new(3u32)).unwrap();
      (g1, g2, g3)
    });

    let fibers = mount_thread.join().unwrap();
    let _guards = prov_thread.join().unwrap();

    for fiber in &fibers {
      tokio::time::timeout(Duration::from_secs(2), fiber.await_active()).await.expect("fiber.await_active() must not hang on concurrent mount + service registration").unwrap();
      assert_eq!(fiber.state(), FiberState::Active);
    }
  }
}

#[tokio::test]
async fn concurrent_replace_runtime_and_service_registration_never_strands_fiber() {
  let handle = tokio::runtime::Handle::current();
  for iter in 0..48u32 {
    let root = Context::new();
    let new_dep_a = format!("rep_dep_a_{iter}");
    let new_dep_b = format!("rep_dep_b_{iter}");

    let comp_v1 = Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("RepTarget_{iter}"));
    let fiber = root.use_component(comp_v1.clone()).unwrap();
    fiber.await_active().await.unwrap();

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let root_rep = root.clone();
    let barrier_rep = Arc::clone(&barrier);
    let comp_v2 = Component::new(|_ctx| Ok(EffectOutput::None)).with_name(format!("RepTarget_{iter}_v2")).with_inject(Inject::from_names(vec![new_dep_a.clone(), new_dep_b.clone()]));
    let h_rep = handle.clone();
    let rep_thread = std::thread::spawn(move || {
      let _guard = h_rep.enter();
      barrier_rep.wait();
      root_rep.components().replace(&comp_v1, comp_v2);
    });

    let root_prov = root.clone();
    let barrier_prov = Arc::clone(&barrier);
    let h_prov = handle.clone();
    let prov_thread = std::thread::spawn(move || {
      let _guard = h_prov.enter();
      barrier_prov.wait();
      let g1 = root_prov.provide_named(new_dep_a, Arc::new(10u32)).unwrap();
      let g2 = root_prov.provide_named(new_dep_b, Arc::new(20u32)).unwrap();
      (g1, g2)
    });

    rep_thread.join().unwrap();
    let _guards = prov_thread.join().unwrap();

    tokio::time::timeout(Duration::from_secs(2), fiber.await_active()).await.expect("fiber.await_active() must not hang on concurrent replace_runtime + service registration").unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
  }
}
