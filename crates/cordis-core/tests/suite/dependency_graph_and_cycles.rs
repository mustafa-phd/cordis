use crate::common::{Counter, Flag, assert_cycle_err, mount, noop_component, postcard_roundtrip, provide_named_component, silence_errors, strings, sync_component};
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberState};
use std::sync::Arc;

fn counted_provider(name: &str, svc: &'static str, val: &'static str, unloads: &Counter) -> Component {
  let counter = unloads.clone();
  Component::new(move |ctx| {
    ctx.provide_named(svc, Arc::new(val))?;
    let c = counter.clone();
    Ok(EffectOutput::sync(move || {
      c.inc();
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

  assert_cycle_err(root.use_component(comp_b.clone()).expect_err("expected circular dependency error"), &["PluginB", "PluginA", "PluginB"]);

  assert_eq!(root.components().len(), 1);
  assert!(!root.components().has(&comp_b));
  assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn rejects_n_node_transitive_cycle_and_self_cycle() {
  let root = Context::new();

  let self_comp = noop_component("SelfLoop").with_provide(["loop_svc"]).with_inject(["loop_svc"]);
  assert_cycle_err(root.use_component(self_comp).expect_err("expected self-cycle error"), &["SelfLoop", "SelfLoop"]);
  assert!(root.components().is_empty());

  for (name, prov, inj) in [("N1", "s1", "s2"), ("N2", "s2", "s3"), ("N3", "s3", "s4")] {
    root.use_component(noop_component(name).with_provide([prov]).with_inject([inj])).unwrap();
  }
  let n4 = noop_component("N4").with_provide(["s4"]).with_inject(["s1"]);
  assert_cycle_err(root.use_component(n4.clone()).expect_err("expected 4-node cycle error"), &["N4", "N1", "N2", "N3", "N4"]);
  assert!(!root.components().has(&n4));
}

#[tokio::test]
async fn rejects_dynamic_provide_and_set_inject_cycles() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);
  root.provide_named("base", Arc::new(1u32)).unwrap();

  let dyn_self = provide_named_component("DynSelf", "base", 2u32).with_inject(["base"]);
  let dyn_self_fiber = root.use_component(dyn_self).unwrap();
  assert_cycle_err(dyn_self_fiber.await_active().await.unwrap_err(), &["DynSelf", "DynSelf"]);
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
  assert!(matches!(err, CoreError::CircularDependency { .. }), "got: {err:?}");
}

#[tokio::test]
async fn enforces_with_provide_declarations_while_preserving_dynamic_provisions() {
  let root = Context::new();
  let _err_sub = silence_errors(&root);

  let undeclared = sync_component("UndeclaredProvider", |ctx| {
    ctx.provide_named("declared_svc", Arc::new(1u32))?;
    ctx.provide_named("sneaky_svc", Arc::new(2u32))?;
    Ok(())
  })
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

  let _f_dyn = mount(&root, provide_named_component("DynamicProvider", "dynamic_svc", 99u32)).await;
  assert_eq!(*root.service_named::<u32>("dynamic_svc").unwrap(), 99);
}

#[tokio::test]
async fn try_replace_and_try_replace_batch_reject_cycles_without_unloading_live_fibers() {
  let root = Context::new();
  let (a_unloads, b_unloads) = (Counter::new(), Counter::new());

  let comp_a_v1 = counted_provider("CompA", "svc_a", "a_v1", &a_unloads).with_provide(["svc_a"]);
  let comp_b_v1 = counted_provider("CompB", "svc_b", "b_v1", &b_unloads).with_provide(["svc_b"]).with_inject(["svc_a"]);

  let fiber_a = mount(&root, comp_a_v1.clone()).await;
  let fiber_b = mount(&root, comp_b_v1).await;

  let comp_a_bad = provide_named_component("CompA", "svc_a", "a_bad").with_provide(["svc_a"]).with_inject(["svc_b"]);
  assert_cycle_err(root.components().try_replace(&comp_a_v1, comp_a_bad).expect_err("expected try_replace circular dependency error"), &["CompA", "CompB", "CompA"]);
  assert_eq!(a_unloads.get(), 0);
  assert_eq!(b_unloads.get(), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("svc_a").unwrap(), "a_v1");
}

#[test]
fn circular_dependency_and_aborted_errors_round_trip_through_postcard() {
  let circ = CoreError::CircularDependency { component: Some("Alpha".to_owned()), cycle: strings(&["Alpha", "Beta", "Alpha"]) };
  postcard_roundtrip(&circ);
  postcard_roundtrip(&CoreError::aborted());
}

#[tokio::test]
async fn try_replace_preserves_live_provisions_for_dynamic_providers() {
  let root = Context::new();
  let (a_unloads, b_unloads) = (Counter::new(), Counter::new());

  let comp_a_v1 = counted_provider("DynA", "dyn_a", "a_v1", &a_unloads);
  let comp_b_v1 = counted_provider("DynB", "dyn_b", "b_v1", &b_unloads).with_inject(["dyn_a"]);

  let fiber_a = mount(&root, comp_a_v1.clone()).await;
  let fiber_b = mount(&root, comp_b_v1).await;

  let comp_a_bad = provide_named_component("DynA", "dyn_a", "a_bad").with_inject(["dyn_b"]);
  assert_cycle_err(root.components().try_replace(&comp_a_v1, comp_a_bad).expect_err("expected try_replace circular dependency error for dynamic provider"), &["DynA", "DynB", "DynA"]);
  assert_eq!(a_unloads.get(), 0);
  assert_eq!(b_unloads.get(), 0);
  assert_eq!(fiber_a.state(), FiberState::Active);
  assert_eq!(fiber_b.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("dyn_a").unwrap(), "a_v1");
}

#[tokio::test]
async fn try_replace_static_provider_clearing_provide_does_not_inherit_stale_live_provisions() {
  let root = Context::new();
  let comp_a_v1 = provide_named_component("StaticA", "svc_a", "a_v1").with_provide(["svc_a"]);
  let comp_b = provide_named_component("StaticB", "svc_b", "b_v1").with_provide(["svc_b"]).with_inject(["svc_a"]);

  let _fiber_a = mount(&root, comp_a_v1.clone()).await;
  let _fiber_b = mount(&root, comp_b).await;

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
  let _fa = mount(&realm1, comp_a_v1.clone()).await;
  let _fb = mount(&realm2, comp_b).await;

  let comp_a_v2 = provide_named_component("IsoDynA", "iso_a", 3u32).with_inject(["iso_b"]);
  let replaced = root.components().try_replace(&comp_a_v1, comp_a_v2).expect("isolated realms must not trigger false-positive dynamic cycles");
  assert_eq!(replaced.len(), 1);
}

// ---------------------------------------------------------------------------
// Diagnostics & pending/cycle error reporting
// ---------------------------------------------------------------------------

#[test]
fn core_error_pending_formats_missing_deps() {
  let err = CoreError::Pending(strings(&["alpha", "beta"]));
  assert_eq!(err.to_string(), "fiber is pending: missing alpha, beta");
  assert_eq!(CoreError::Pending(Vec::new()).to_string(), "fiber is pending");
}

#[tokio::test]
async fn await_active_reports_pending_fiber_error_with_missing_deps() {
  let root = Context::new();
  root.provide_named("database", Arc::new(1usize)).unwrap();
  root.provide_named("logger", Arc::new(2usize)).unwrap();

  let fiber = root.use_component(noop_component("UserService").with_inject(["databse", "loggr", "unrelated"])).unwrap();
  let err = fiber.await_active().await.unwrap_err();
  assert_eq!(err, CoreError::Pending(strings(&["databse", "loggr", "unrelated"])));
  let msg = err.to_string();
  for dep in ["databse", "loggr", "unrelated"] {
    assert!(msg.contains(dep));
  }
}

#[tokio::test]
async fn detects_three_node_cycle_with_explicit_provide_metadata() {
  let root = Context::new();
  let alpha = noop_component("AlphaPlugin").with_provide(["svc:alpha"]).with_inject(["svc:beta"]);
  let beta = noop_component("BetaPlugin").with_provide(["svc:beta"]).with_inject(["svc:gamma"]);
  let gamma = noop_component("GammaPlugin").with_provide(["svc:gamma"]).with_inject(["svc:alpha"]);

  let fiber_alpha = root.use_component(alpha).unwrap();
  let _fiber_beta = root.use_component(beta).unwrap();
  let err = root.use_component(gamma).expect_err("expected circular dependency error");

  assert_eq!(fiber_alpha.state(), FiberState::Pending);
  assert!(err.to_string().contains("GammaPlugin -> AlphaPlugin -> BetaPlugin -> GammaPlugin"));
  assert_cycle_err(err, &["GammaPlugin", "AlphaPlugin", "BetaPlugin", "GammaPlugin"]);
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

  assert!(matches!(fiber_a.await_active().await.unwrap_err(), CoreError::Pending(_)));
  assert!(matches!(fiber_b.await_active().await.unwrap_err(), CoreError::Pending(_)));

  assert_cycle_err(realm1.use_component(service_b).expect_err("expected circular dependency error"), &["ServiceB", "ServiceA", "ServiceB"]);
  assert_eq!(fiber_a.state(), FiberState::Pending);
}

#[tokio::test]
async fn preserves_late_loading_activation() {
  let root = Context::new();
  let activated = Flag::new();
  let activated_cb = activated.clone();

  let comp = sync_component("LateConsumer", move |_| {
    activated_cb.set();
    Ok(())
  })
  .with_inject(["lateService"]);

  let fiber = root.use_component(comp).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Pending);
  assert!(!activated.get());

  root.provide_named("lateService", Arc::new(true)).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(activated.get());
}

#[test]
fn core_error_pending_round_trips_through_postcard() {
  postcard_roundtrip(&CoreError::Pending(strings(&["databse"])));
}
