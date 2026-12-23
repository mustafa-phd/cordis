use crate::common::{assert_fiber_error, noop_component, postcard_roundtrip, strings};
use cordis_core::{
  Component, Context, CoreError, DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, EffectOutput, FiberError, FiberErrorCode, FiberOptions, FiberState, RealmId, decode_postcard,
  encode_postcard,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::Notify;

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
// Dependency graph snapshots & bounded FIFO retention
// ---------------------------------------------------------------------------

#[tokio::test]
async fn component_registry_and_context_dependency_graph_match_and_are_sorted() {
  let root = Context::new();
  root.provide_named("root_db", Arc::new(1u32)).unwrap();

  let prov = provide_named_component("CacheProvider", "cache", 2u32).with_provide(["cache"]);
  let consumer = noop_component("ApiConsumer").with_inject(["root_db", "cache"]);
  let missing_consumer = noop_component("PendingWorker").with_inject(["nonexistent_queue"]);

  let f_prov = root.use_component(prov).unwrap();
  let f_cons = root.use_component(consumer).unwrap();
  let f_pend = root.use_component(missing_consumer).unwrap();

  f_prov.await_active().await.unwrap();
  f_cons.await_active().await.unwrap();
  root.flush().await;

  let snap_ctx = root.dependency_graph();
  let snap_reg = root.components().dependency_graph();
  assert_eq!(snap_ctx, snap_reg);

  let ids: Vec<u64> = snap_ctx.nodes.iter().map(|n| n.fiber_id).collect();
  assert_eq!(ids, vec![0, f_prov.id(), f_cons.id(), f_pend.id()]);

  let root_node = &snap_ctx.nodes[0];
  assert_eq!(root_node.name, "root");
  assert_eq!(root_node.state, FiberState::Active);
  assert!(root_node.live_provides.contains(&"root_db".to_string()));

  let prov_node = &snap_ctx.nodes[1];
  assert_eq!(prov_node.name, "CacheProvider");
  assert_eq!(prov_node.state, FiberState::Active);
  assert_eq!(prov_node.declared_provides, vec!["cache".to_string()]);
  assert_eq!(prov_node.live_provides, vec!["cache".to_string()]);

  assert_eq!(snap_ctx.nodes[2].state, FiberState::Active);
  assert_eq!(snap_ctx.nodes[3].state, FiberState::Pending);

  let cons_edges: Vec<&DependencyGraphEdge> = snap_ctx.edges.iter().filter(|e| e.from_fiber_id == f_cons.id()).collect();
  assert_eq!(cons_edges.len(), 2);
  assert_eq!(cons_edges[0].service, "cache");
  assert_eq!(cons_edges[0].to_fiber_id, Some(f_prov.id()));
  assert!(cons_edges[0].resolved);
  assert_eq!(cons_edges[1].service, "root_db");
  assert_eq!(cons_edges[1].to_fiber_id, Some(0));
  assert!(cons_edges[1].resolved);

  let pend_edges: Vec<&DependencyGraphEdge> = snap_ctx.edges.iter().filter(|e| e.from_fiber_id == f_pend.id()).collect();
  assert_eq!(pend_edges.len(), 1);
  assert_eq!(pend_edges[0].service, "nonexistent_queue");
  assert_eq!(pend_edges[0].to_fiber_id, None);
  assert!(!pend_edges[0].resolved);
}

#[tokio::test]
async fn all_seven_fiber_states_appear_in_dependency_graph_snapshot() {
  let root = Context::new();

  let f_active = root.use_component(noop_component("active-fiber")).unwrap();
  f_active.await_active().await.unwrap();

  let f_pending = root.use_component(noop_component("pending-fiber").with_inject(["missing-dep"])).unwrap();

  let f_failed = root.use_component(Component::new(|_ctx| Err(CoreError::custom("boom"))).with_name("failed-fiber")).unwrap();
  let _ = f_failed.await_active().await;

  let f_disposed = root.use_component(noop_component("disposed-fiber")).unwrap();
  f_disposed.await_active().await.unwrap();
  f_disposed.dispose().await.unwrap();

  let load_entered = Arc::new(Notify::new());
  let load_release = Arc::new(Notify::new());
  let (le, lr) = (Arc::clone(&load_entered), Arc::clone(&load_release));
  let loading_comp = Component::with_config_async::<(), _>(move |_ctx, _| {
    let (le, lr) = (Arc::clone(&le), Arc::clone(&lr));
    Box::pin(async move {
      le.notify_one();
      lr.notified().await;
      Ok(EffectOutput::None)
    })
  })
  .with_name("loading-fiber");
  let f_loading = root.use_component(loading_comp).unwrap();
  let f_loading_clone = f_loading.clone();
  let load_task = tokio::spawn(async move { f_loading_clone.await_active().await });
  load_entered.notified().await;

  let unload_entered = Arc::new(Notify::new());
  let unload_release = Arc::new(Notify::new());
  let (ue, ur) = (Arc::clone(&unload_entered), Arc::clone(&unload_release));
  let unloading_comp = Component::new(move |_ctx| {
    let (ue, ur) = (Arc::clone(&ue), Arc::clone(&ur));
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        ue.notify_one();
        ur.notified().await;
        Ok(())
      })
    }))
  })
  .with_name("unloading-fiber");
  let f_unloading = root.use_component(unloading_comp).unwrap();
  f_unloading.await_active().await.unwrap();
  let f_unloading_clone = f_unloading.clone();
  let dispose_task = tokio::spawn(async move { f_unloading_clone.dispose().await });
  unload_entered.notified().await;

  let update_entered = Arc::new(Notify::new());
  let update_release = Arc::new(Notify::new());
  let (upe, upr) = (Arc::clone(&update_entered), Arc::clone(&update_release));
  let updating_comp = Component::with_config::<u32, _>(move |ctx, _cfg| {
    let (upe, upr) = (Arc::clone(&upe), Arc::clone(&upr));
    ctx.fiber().on_update(move |_cfg, _commit| {
      let (upe, upr) = (Arc::clone(&upe), Arc::clone(&upr));
      Box::pin(async move {
        upe.notify_one();
        upr.notified().await;
        Ok(())
      })
    })?;
    Ok(EffectOutput::None)
  })
  .with_name("updating-fiber");
  let f_updating = root.use_component_with(updating_comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  f_updating.await_active().await.unwrap();
  let f_updating_clone = f_updating.clone();
  let update_task = tokio::spawn(async move { f_updating_clone.update(Arc::new(2u32)).await });
  update_entered.notified().await;

  let snap = root.dependency_graph();
  let state_of = |id: u64| snap.nodes.iter().find(|n| n.fiber_id == id).map(|n| n.state).expect("fiber should be present in snapshot");

  assert_eq!(state_of(f_active.id()), FiberState::Active);
  assert_eq!(state_of(f_pending.id()), FiberState::Pending);
  assert_eq!(state_of(f_failed.id()), FiberState::Failed);
  assert_eq!(state_of(f_disposed.id()), FiberState::Disposed);
  assert_eq!(state_of(f_loading.id()), FiberState::Loading);
  assert_eq!(state_of(f_unloading.id()), FiberState::Unloading);
  assert_eq!(state_of(f_updating.id()), FiberState::Updating);

  load_release.notify_one();
  unload_release.notify_one();
  update_release.notify_one();

  load_task.await.unwrap().unwrap();
  dispose_task.await.unwrap().unwrap();
  update_task.await.unwrap().unwrap();

  let final_snap = root.dependency_graph();
  let unloaded_node = final_snap.nodes.iter().find(|n| n.fiber_id == f_unloading.id()).expect("unloaded fiber should remain as Disposed");
  assert_eq!(unloaded_node.state, FiberState::Disposed);
}

#[tokio::test]
async fn multiple_isolation_realms_keep_providers_and_edges_isolated() {
  let root = Context::new();
  let realm_a = RealmId::new();
  let realm_b = RealmId::new();

  let ctx_a = root.isolate_named("db", Some(realm_a));
  let ctx_b = root.isolate_named("db", Some(realm_b));

  let f_prov_a = ctx_a.use_component(provide_named_component("DbA", "db", "A").with_provide(["db"])).unwrap();
  let f_cons_a = ctx_a.use_component(noop_component("ConsumerA").with_inject(["db"])).unwrap();
  let f_cons_b = ctx_b.use_component(noop_component("ConsumerB").with_inject(["db"])).unwrap();

  f_prov_a.await_active().await.unwrap();
  f_cons_a.await_active().await.unwrap();
  root.flush().await;

  let snap = root.dependency_graph();

  let edge_a = snap.edges.iter().find(|e| e.from_fiber_id == f_cons_a.id() && e.service == "db").expect("ConsumerA edge");
  assert_eq!(edge_a.realm_id, realm_a);
  assert_eq!(edge_a.to_fiber_id, Some(f_prov_a.id()));
  assert!(edge_a.resolved);

  let edge_b = snap.edges.iter().find(|e| e.from_fiber_id == f_cons_b.id() && e.service == "db").expect("ConsumerB edge");
  assert_eq!(edge_b.realm_id, realm_b);
  assert_eq!(edge_b.to_fiber_id, None);
  assert!(!edge_b.resolved);

  let node_a = snap.nodes.iter().find(|n| n.fiber_id == f_prov_a.id()).unwrap();
  assert_eq!(node_a.realms, vec![realm_a]);
}

#[tokio::test]
async fn circular_dependencies_and_disposed_providers_are_captured() {
  let root = Context::new();
  let f_alpha = root.use_component(provide_named_component("Alpha", "alpha_svc", 1u8).with_inject(["beta_svc"])).unwrap();
  let f_beta = root.use_component(provide_named_component("Beta", "beta_svc", 2u8).with_inject(["alpha_svc"])).unwrap();
  root.flush().await;

  let snap = root.dependency_graph();
  assert!(snap.nodes.iter().any(|n| n.fiber_id == f_alpha.id() && n.state == FiberState::Pending));
  assert!(snap.nodes.iter().any(|n| n.fiber_id == f_beta.id() && n.state == FiberState::Pending));
  assert!(snap.edges.iter().any(|e| e.from_fiber_id == f_alpha.id() && e.service == "beta_svc" && !e.resolved));
  assert!(snap.edges.iter().any(|e| e.from_fiber_id == f_beta.id() && e.service == "alpha_svc" && !e.resolved));

  let disposed_flag = Arc::new(AtomicBool::new(false));
  let flag_clone = Arc::clone(&disposed_flag);
  let ephemeral_provider = Component::new(move |ctx| {
    ctx.provide_named("temp_svc", Arc::new(true))?;
    let flag = Arc::clone(&flag_clone);
    Ok(EffectOutput::sync(move || {
      flag.store(true, Ordering::SeqCst);
      Ok(())
    }))
  })
  .with_name("Ephemeral")
  .with_provide(["temp_svc"]);

  let f_eph = root.use_component(ephemeral_provider).unwrap();
  f_eph.await_active().await.unwrap();
  f_eph.dispose().await.unwrap();
  assert!(disposed_flag.load(Ordering::SeqCst));

  let snap_after = root.dependency_graph();
  let eph_node = snap_after.nodes.iter().find(|n| n.fiber_id == f_eph.id()).expect("disposed fiber must be present");
  assert_eq!(eph_node.state, FiberState::Disposed);
  assert!(eph_node.live_provides.is_empty());
}

#[test]
fn postcard_round_trip_works_deterministically() {
  let realm = RealmId::new();
  let snapshot = DependencyGraphSnapshot {
    nodes: vec![
      DependencyGraphNode {
        fiber_id: 0,
        name: "root".to_string(),
        state: FiberState::Active,
        realms: vec![realm],
        declared_provides: Vec::new(),
        live_provides: vec!["svc[\"a\"]\nline2".to_string()],
      },
      DependencyGraphNode {
        fiber_id: 1,
        name: "plugin \"alpha\" [v1]\nnext".to_string(),
        state: FiberState::Pending,
        realms: vec![realm],
        declared_provides: vec!["out".to_string()],
        live_provides: Vec::new(),
      },
    ],
    edges: vec![
      DependencyGraphEdge { from_fiber_id: 1, to_fiber_id: Some(0), service: "svc[\"a\"]\nline2".to_string(), realm_id: realm, resolved: true, optional: false },
      DependencyGraphEdge { from_fiber_id: 1, to_fiber_id: None, service: "missing [\"x\"]\nend".to_string(), realm_id: realm, resolved: false, optional: false },
    ],
  };

  let encoded = encode_postcard(&snapshot).expect("encode_postcard should succeed");
  let decoded: DependencyGraphSnapshot = decode_postcard(&encoded).expect("decode_postcard should succeed");
  assert_eq!(decoded, snapshot);
}

#[tokio::test]
async fn disposed_fibers_are_bounded_with_fifo_eviction_and_emit_zero_edges() {
  const RETENTION_CAP: usize = 256;
  const TOTAL_DISPOSED: usize = RETENTION_CAP + 14;

  let root = Context::new();
  root.provide_named("base_svc", Arc::new(1u32)).unwrap();

  let f_active = root.use_component(noop_component("ActiveConsumer").with_inject(["base_svc"])).unwrap();
  f_active.await_active().await.unwrap();

  let mut disposed_ids = Vec::with_capacity(TOTAL_DISPOSED);
  for idx in 0..TOTAL_DISPOSED {
    let comp = provide_named_component(&format!("Ephemeral-{idx}"), "ephemeral_out", idx).with_inject(["base_svc"]).with_provide(["ephemeral_out"]);
    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    let fid = fiber.id();
    fiber.dispose().await.unwrap();
    disposed_ids.push(fid);
  }
  root.flush().await;

  let snap = root.dependency_graph();
  assert_eq!(snap.nodes.len(), 2 + RETENTION_CAP);

  let evicted = &disposed_ids[..TOTAL_DISPOSED - RETENTION_CAP];
  let retained = &disposed_ids[TOTAL_DISPOSED - RETENTION_CAP..];
  for &fid in evicted {
    assert!(!snap.nodes.iter().any(|n| n.fiber_id == fid), "oldest disposed fiber {fid} should have been evicted");
  }
  for &fid in retained {
    let node = snap.nodes.iter().find(|n| n.fiber_id == fid).unwrap_or_else(|| panic!("recently disposed fiber {fid} should be retained"));
    assert_eq!(node.state, FiberState::Disposed);
    assert!(node.live_provides.is_empty());
    assert_eq!(node.declared_provides, vec!["ephemeral_out".to_string()]);
  }

  assert_eq!(snap.edges.len(), 1);
  assert_eq!(snap.edges[0].from_fiber_id, f_active.id());
  assert_eq!(snap.edges[0].to_fiber_id, Some(0));
  assert_eq!(snap.edges[0].service, "base_svc");
  assert!(snap.edges[0].resolved);
}

#[tokio::test]
async fn disposed_fiber_emits_no_resolved_or_unresolved_edges_while_retained() {
  let root = Context::new();
  root.provide_named("ready_svc", Arc::new(42u32)).unwrap();

  let fiber = root.use_component(noop_component("MixedConsumer").with_inject(["ready_svc", "missing_svc"])).unwrap();
  let fid = fiber.id();
  root.flush().await;

  let snap_before = root.dependency_graph();
  assert_eq!(snap_before.edges.iter().filter(|e| e.from_fiber_id == fid).count(), 2);

  fiber.dispose().await.unwrap();
  root.flush().await;

  let snap_after = root.dependency_graph();
  let disposed_node = snap_after.nodes.iter().find(|n| n.fiber_id == fid).expect("disposed fiber should be retained in snapshot");
  assert_eq!(disposed_node.state, FiberState::Disposed);
  assert!(disposed_node.live_provides.is_empty());
  assert!(!snap_after.edges.iter().any(|e| e.from_fiber_id == fid), "disposed fiber must emit zero outgoing edges");
}

#[tokio::test]
async fn five_thousand_mount_dispose_cycles_keep_dependency_graph_bounded_with_fifo_eviction() {
  const RETENTION_CAP: usize = 256;
  const TOTAL_CYCLES: usize = 5_000;

  let root = Context::new();
  root.provide_named("shared_dep", Arc::new(1u32)).unwrap();

  let mut disposed_ids = Vec::with_capacity(TOTAL_CYCLES);
  for idx in 0..TOTAL_CYCLES {
    let fiber = root.use_component(noop_component(&format!("Cycle-{idx}")).with_inject(["shared_dep"])).unwrap();
    fiber.await_active().await.unwrap();
    disposed_ids.push(fiber.id());
    fiber.dispose().await.unwrap();
  }

  let snap = root.dependency_graph();
  assert_eq!(snap.nodes.len(), 1 + RETENTION_CAP);
  assert!(snap.edges.is_empty());

  let expected_retained_ids: Vec<u64> = std::iter::once(0).chain(disposed_ids[TOTAL_CYCLES - RETENTION_CAP..].iter().copied()).collect();
  let actual_ids: Vec<u64> = snap.nodes.iter().map(|n| n.fiber_id).collect();
  assert_eq!(actual_ids, expected_retained_ids);
  assert_eq!(snap.nodes[0].state, FiberState::Active);
  for node in &snap.nodes[1..] {
    assert_eq!(node.state, FiberState::Disposed);
  }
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
