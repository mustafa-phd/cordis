use crate::common::{assert_fiber_error, noop_component, postcard_roundtrip, strings};
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberError, FiberErrorCode, FiberState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn provide_named_component<T: Clone + Send + Sync + 'static>(name: &str, svc: &'static str, val: T) -> Component {
  Component::new(move |ctx| {
    ctx.provide_named(svc, Arc::new(val.clone()))?;
    Ok(EffectOutput::None)
  })
  .with_name(name)
}

fn counted_provider(name: &str, svc: &'static str, val: &'static str, unloads: &Arc<AtomicUsize>) -> Component {
  let counter = Arc::clone(unloads);
  Component::new(move |ctx| {
    ctx.provide_named(svc, Arc::new(val))?;
    let c = Arc::clone(&counter);
    Ok(EffectOutput::sync(move || {
      c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  })
  .with_name(name)
}

// ---------------------------------------------------------------------------
// Circular dependency detection & atomic replacement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_direct_two_node_cycle_eagerly_without_orphaned_fiber() {
  let root = Context::new();
  let comp_a = provide_named_component("PluginA", "svc_a", 1u32).with_provide(["svc_a"]).with_inject(["svc_b"]);
  let comp_b = provide_named_component("PluginB", "svc_b", 2u32).with_provide(["svc_b"]).with_inject(["svc_a"]);

  let fiber_a = root.use_component(comp_a).unwrap();
  assert_eq!(root.components().len(), 1);

  let err = root.use_component(comp_b.clone()).expect_err("expected circular dependency error");
  let fe = assert_fiber_error(&err, FiberErrorCode::CircularDependency);
  assert_eq!(fe.cycle, Some(strings(&["PluginB", "PluginA", "PluginB"])));

  assert_eq!(root.components().len(), 1);
  assert!(!root.components().has(&comp_b));
  assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn rejects_n_node_transitive_cycle_and_self_cycle() {
  let root = Context::new();

  let self_comp = noop_component("SelfLoop").with_provide(["loop_svc"]).with_inject(["loop_svc"]);
  let self_err = root.use_component(self_comp).expect_err("expected self-cycle error");
  assert_eq!(assert_fiber_error(&self_err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["SelfLoop", "SelfLoop"])));
  assert!(root.components().is_empty());

  let n1 = noop_component("N1").with_provide(["s1"]).with_inject(["s2"]);
  let n2 = noop_component("N2").with_provide(["s2"]).with_inject(["s3"]);
  let n3 = noop_component("N3").with_provide(["s3"]).with_inject(["s4"]);
  let n4 = noop_component("N4").with_provide(["s4"]).with_inject(["s1"]);

  root.use_component(n1).unwrap();
  root.use_component(n2).unwrap();
  root.use_component(n3).unwrap();

  let err = root.use_component(n4.clone()).expect_err("expected 4-node cycle error");
  assert_eq!(assert_fiber_error(&err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["N4", "N1", "N2", "N3", "N4"])));
  assert!(!root.components().has(&n4));
}

#[tokio::test]
async fn rejects_dynamic_provide_and_set_inject_cycles() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  root.provide_named("base", Arc::new(1u32)).unwrap();

  let dyn_self = provide_named_component("DynSelf", "base", 2u32).with_inject(["base"]);
  let dyn_self_fiber = root.use_component(dyn_self).unwrap();
  let err = dyn_self_fiber.await_active().await.unwrap_err();
  assert_eq!(assert_fiber_error(&err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["DynSelf", "DynSelf"])));
  assert_eq!(*root.service_named::<u32>("base").unwrap(), 1);
}

#[tokio::test]
async fn realm_isolation_prevents_false_positive_cycles() {
  let root = Context::new();
  let realm1 = root.isolate_named("alpha", None).isolate_named("beta", None);
  let realm2 = root.isolate_named("alpha", None).isolate_named("beta", None);

  let comp_a = noop_component("A").with_provide(["alpha"]).with_inject(["beta"]);
  let comp_b = noop_component("B").with_provide(["beta"]).with_inject(["alpha"]);

  let fa = realm1.use_component(comp_a).unwrap();
  let fb = realm2.use_component(comp_b.clone()).unwrap();
  assert_eq!(fa.state(), FiberState::Pending);
  assert_eq!(fb.state(), FiberState::Pending);

  let err = realm1.use_component(comp_b).expect_err("expected same-realm cycle error");
  assert_fiber_error(&err, FiberErrorCode::CircularDependency);
}

#[tokio::test]
async fn enforces_with_provide_declarations_while_preserving_dynamic_provisions() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let undeclared = Component::new(|ctx| {
    ctx.provide_named("declared_svc", Arc::new(1u32))?;
    ctx.provide_named("sneaky_svc", Arc::new(2u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("UndeclaredProvider")
  .with_provide(["declared_svc"]);

  let f_undeclared = root.use_component(undeclared).unwrap();
  let err = f_undeclared.await_active().await.unwrap_err();
  assert!(err.to_string().contains("undeclared"), "expected undeclared provide error, got: {err}");
  assert_eq!(f_undeclared.state(), FiberState::Failed);
  assert!(root.services().get_named::<u32>("sneaky_svc").is_none());

  let missing_provide = provide_named_component("IncompleteProvider", "first_svc", 1u32).with_provide(["first_svc", "second_svc"]);
  let f_missing = root.use_component(missing_provide).unwrap();
  let err = f_missing.await_active().await.unwrap_err();
  assert!(err.to_string().contains("second_svc"), "expected missing declared service error, got: {err}");
  assert_eq!(f_missing.state(), FiberState::Failed);
  assert!(root.services().get_named::<u32>("first_svc").is_none());

  let f_dyn = root.use_component(provide_named_component("DynamicProvider", "dynamic_svc", 99u32)).unwrap();
  f_dyn.await_active().await.unwrap();
  assert_eq!(*root.service_named::<u32>("dynamic_svc").unwrap(), 99);
}

#[tokio::test]
async fn try_replace_and_try_replace_batch_reject_cycles_without_unloading_live_fibers() {
  let root = Context::new();
  let a_unloads = Arc::new(AtomicUsize::new(0));
  let b_unloads = Arc::new(AtomicUsize::new(0));

  let comp_a_v1 = counted_provider("CompA", "svc_a", "a_v1", &a_unloads).with_provide(["svc_a"]);
  let comp_b_v1 = counted_provider("CompB", "svc_b", "b_v1", &b_unloads).with_provide(["svc_b"]).with_inject(["svc_a"]);

  let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
  let fiber_b = root.use_component(comp_b_v1.clone()).unwrap();
  fiber_a.await_active().await.unwrap();
  fiber_b.await_active().await.unwrap();

  let comp_a_bad = provide_named_component("CompA", "svc_a", "a_bad").with_provide(["svc_a"]).with_inject(["svc_b"]);
  let err = root.components().try_replace(&comp_a_v1, comp_a_bad.clone()).expect_err("expected try_replace circular dependency error");
  assert_eq!(assert_fiber_error(&err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["CompA", "CompB", "CompA"])));
  assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("svc_a").unwrap(), "a_v1");

  let comp_b_bad = provide_named_component("CompB", "svc_b", "b_bad").with_provide(["svc_b"]).with_inject(["svc_a"]);
  let batch_err = root.components().try_replace_batch([(comp_a_v1.clone(), comp_a_bad), (comp_b_v1.clone(), comp_b_bad)]).expect_err("expected try_replace_batch circular dependency error");
  assert_fiber_error(&batch_err, FiberErrorCode::CircularDependency);
  assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);

  let comp_a_v2 = provide_named_component("CompA", "svc_a", "a_v2").with_provide(["svc_a"]).with_inject(["svc_b"]);
  let comp_b_v2 = provide_named_component("CompB", "svc_b", "b_v2").with_provide(["svc_b"]);
  let replaced = root.components().try_replace_batch([(comp_a_v1, comp_a_v2), (comp_b_v1, comp_b_v2)]).unwrap();
  assert_eq!(replaced.len(), 2);

  fiber_b.await_active().await.unwrap();
  fiber_a.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("svc_a").unwrap(), "a_v2");
  assert_eq!(*root.service_named::<&'static str>("svc_b").unwrap(), "b_v2");
}

#[test]
fn circular_dependency_and_aborted_errors_round_trip_through_postcard() {
  let circ = CoreError::from(FiberError::circular_dependency(Some("Alpha".to_owned()), strings(&["Alpha", "Beta", "Alpha"])));
  postcard_roundtrip(&circ);
  postcard_roundtrip(&CoreError::aborted());
}

#[tokio::test]
async fn try_replace_and_batch_preserve_live_provisions_for_dynamic_providers() {
  let root = Context::new();
  let a_unloads = Arc::new(AtomicUsize::new(0));
  let b_unloads = Arc::new(AtomicUsize::new(0));

  let comp_a_v1 = counted_provider("DynA", "dyn_a", "a_v1", &a_unloads);
  let comp_b_v1 = counted_provider("DynB", "dyn_b", "b_v1", &b_unloads).with_inject(["dyn_a"]);

  let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
  let fiber_b = root.use_component(comp_b_v1.clone()).unwrap();
  fiber_a.await_active().await.unwrap();
  fiber_b.await_active().await.unwrap();

  let comp_a_bad = provide_named_component("DynA", "dyn_a", "a_bad").with_inject(["dyn_b"]);
  let err = root.components().try_replace(&comp_a_v1, comp_a_bad.clone()).expect_err("expected try_replace circular dependency error for dynamic provider");
  assert_eq!(assert_fiber_error(&err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["DynA", "DynB", "DynA"])));
  assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("dyn_a").unwrap(), "a_v1");

  let comp_b_bad = provide_named_component("DynB", "dyn_b", "b_bad").with_inject(["dyn_a"]);
  let batch_err =
    root.components().try_replace_batch([(comp_a_v1.clone(), comp_a_bad), (comp_b_v1.clone(), comp_b_bad)]).expect_err("expected try_replace_batch circular dependency error for dynamic providers");
  assert_fiber_error(&batch_err, FiberErrorCode::CircularDependency);
  assert_eq!(a_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(b_unloads.load(Ordering::SeqCst), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);

  let comp_a_v2 = provide_named_component("DynA", "dyn_a", "a_v2").with_inject(["dyn_b"]);
  let comp_b_v2 = provide_named_component("DynB", "dyn_b", "b_v2");
  let replaced = root.components().try_replace_batch([(comp_a_v1, comp_a_v2), (comp_b_v1, comp_b_v2)]).unwrap();
  assert_eq!(replaced.len(), 2);

  fiber_b.await_active().await.unwrap();
  fiber_a.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("dyn_a").unwrap(), "a_v2");
  assert_eq!(*root.service_named::<&'static str>("dyn_b").unwrap(), "b_v2");
}

#[tokio::test]
async fn try_replace_static_provider_clearing_provide_does_not_inherit_stale_live_provisions() {
  let root = Context::new();
  let comp_a_v1 = provide_named_component("StaticA", "svc_a", "a_v1").with_provide(["svc_a"]);
  let comp_b = provide_named_component("StaticB", "svc_b", "b_v1").with_provide(["svc_b"]).with_inject(["svc_a"]);

  let fiber_a = root.use_component(comp_a_v1.clone()).unwrap();
  let fiber_b = root.use_component(comp_b).unwrap();
  fiber_a.await_active().await.unwrap();
  fiber_b.await_active().await.unwrap();

  let comp_a_v2 = noop_component("StaticA").with_inject(["svc_b"]);
  let replaced = root.components().try_replace(&comp_a_v1, comp_a_v2).expect("clearing static with_provide must not inherit stale live provisions");
  assert_eq!(replaced.len(), 1);
}

#[tokio::test]
async fn try_replace_dynamic_providers_in_isolated_realms_do_not_false_positive() {
  let root = Context::new();
  let realm1 = root.isolate_named("iso_a", None).isolate_named("iso_b", None);
  let realm2 = root.isolate_named("iso_a", None).isolate_named("iso_b", None);

  let comp_a_v1 = provide_named_component("IsoDynA", "iso_a", 1u32);
  let comp_b = provide_named_component("IsoDynB", "iso_b", 2u32).with_inject(["iso_a"]);

  realm2.provide_named("iso_a", Arc::new(10u32)).unwrap();
  let fa = realm1.use_component(comp_a_v1.clone()).unwrap();
  let fb = realm2.use_component(comp_b).unwrap();
  fa.await_active().await.unwrap();
  fb.await_active().await.unwrap();

  let comp_a_v2 = provide_named_component("IsoDynA", "iso_a", 3u32).with_inject(["iso_b"]);
  let replaced = root.components().try_replace(&comp_a_v1, comp_a_v2).expect("isolated realms must not trigger false-positive dynamic cycles");
  assert_eq!(replaced.len(), 1);
}

// ---------------------------------------------------------------------------
// Diagnostics & pending/cycle error reporting
// ---------------------------------------------------------------------------

#[test]
fn fiber_error_pending_remains_backward_compatible() {
  let err = FiberError::pending(strings(&["alpha", "beta"]));
  assert_eq!(err.code, FiberErrorCode::Pending);
  assert_eq!(err.message, "fiber is pending: missing alpha, beta");
  assert_eq!(err.missing, Some(strings(&["alpha", "beta"])));
  assert_eq!(err.component, None);
  assert_eq!(err.cycle, None);

  let empty = FiberError::pending(Vec::new());
  assert_eq!(empty.message, "fiber is pending");
  assert_eq!(empty.missing, Some(Vec::new()));
}

#[tokio::test]
async fn await_active_reports_pending_fiber_error_with_missing_deps() {
  let root = Context::new();
  root.provide_named("database", Arc::new(1usize)).unwrap();
  root.provide_named("logger", Arc::new(2usize)).unwrap();

  let fiber = root.use_component(noop_component("UserService").with_inject(["databse", "loggr", "unrelated"])).unwrap();
  let err = fiber.await_active().await.unwrap_err();
  let fe = assert_fiber_error(&err, FiberErrorCode::Pending);
  assert_eq!(fe.missing, Some(strings(&["databse", "loggr", "unrelated"])));
  assert_eq!(fe.cycle, None);
  assert!(fe.message.contains("databse"));
  assert!(fe.message.contains("loggr"));
  assert!(fe.message.contains("unrelated"));
}

#[tokio::test]
async fn detects_three_node_cycle_with_explicit_provide_metadata() {
  let root = Context::new();
  let alpha = noop_component("AlphaPlugin").with_provide(["svc:alpha"]).with_inject(["svc:beta"]);
  let beta = noop_component("BetaPlugin").with_provide(["svc:beta"]).with_inject(["svc:gamma"]);
  let gamma = noop_component("GammaPlugin").with_provide(["svc:gamma"]).with_inject(["svc:alpha"]);

  let fiber_alpha = root.use_component(alpha.clone()).unwrap();
  let _fiber_beta = root.use_component(beta).unwrap();
  let err = root.use_component(gamma).expect_err("expected circular dependency error");

  assert_eq!(fiber_alpha.state(), FiberState::Pending);
  let fe = assert_fiber_error(&err, FiberErrorCode::CircularDependency);
  assert_eq!(fe.cycle, Some(strings(&["GammaPlugin", "AlphaPlugin", "BetaPlugin", "GammaPlugin"])));
  assert!(fe.message.contains("GammaPlugin -> AlphaPlugin -> BetaPlugin -> GammaPlugin"));
}

#[tokio::test]
async fn avoids_false_positive_cycles_across_isolated_realms() {
  let root = Context::new();
  let realm1 = root.isolate_named("serviceA", None).isolate_named("serviceB", None);
  let realm2 = root.isolate_named("serviceA", None).isolate_named("serviceB", None);

  let service_a = noop_component("ServiceA").with_provide(["serviceA"]).with_inject(["serviceB"]);
  let service_b = noop_component("ServiceB").with_provide(["serviceB"]).with_inject(["serviceA"]);

  let fiber_a = realm1.use_component(service_a).unwrap();
  let fiber_b = realm2.use_component(service_b.clone()).unwrap();

  assert_eq!(assert_fiber_error(&fiber_a.await_active().await.unwrap_err(), FiberErrorCode::Pending).cycle, None);
  assert_eq!(assert_fiber_error(&fiber_b.await_active().await.unwrap_err(), FiberErrorCode::Pending).cycle, None);

  let err = realm1.use_component(service_b).expect_err("expected circular dependency error");
  assert_eq!(assert_fiber_error(&err, FiberErrorCode::CircularDependency).cycle, Some(strings(&["ServiceB", "ServiceA", "ServiceB"])));
  assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn preserves_late_loading_activation() {
  let root = Context::new();
  let activated = Arc::new(AtomicBool::new(false));
  let activated_cb = Arc::clone(&activated);

  let comp = Component::new(move |_ctx| {
    activated_cb.store(true, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("LateConsumer")
  .with_inject(["lateService"]);

  let fiber = root.use_component(comp).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Pending);
  assert!(!activated.load(Ordering::SeqCst));

  root.provide_named("lateService", Arc::new(true)).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(activated.load(Ordering::SeqCst));
}

#[test]
fn fiber_error_round_trips_through_postcard() {
  postcard_roundtrip(&FiberError::pending(strings(&["databse"])));
}
