use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_core::{
    Component, Context, CoreError, DependencyGraphEdge, DependencyGraphNode,
    DependencyGraphSnapshot, EffectOutput, FiberOptions, FiberState, RealmId, decode_postcard,
    encode_postcard,
};
use tokio::sync::Notify;

#[tokio::test]
async fn component_registry_and_context_dependency_graph_match_and_are_sorted() {
    let root = Context::new();
    root.provide_named("root_db", Arc::new(1u32)).unwrap();

    let prov = Component::new(|ctx| {
        ctx.provide_named("cache", Arc::new(2u32))?;
        Ok(EffectOutput::None)
    })
    .with_name("CacheProvider")
    .with_provide(["cache"]);

    let consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ApiConsumer")
        .with_inject(["root_db", "cache"]);

    let missing_consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("PendingWorker")
        .with_inject(["nonexistent_queue"]);

    let f_prov = root.use_component(prov).unwrap();
    let f_cons = root.use_component(consumer).unwrap();
    let f_pend = root.use_component(missing_consumer).unwrap();

    f_prov.await_active().await.unwrap();
    f_cons.await_active().await.unwrap();
    root.flush().await;

    let snap_ctx = root.dependency_graph();
    let snap_reg = root.components().dependency_graph();
    assert_eq!(snap_ctx, snap_reg);

    // Nodes sorted strictly by fiber_id.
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

    let cons_node = &snap_ctx.nodes[2];
    assert_eq!(cons_node.state, FiberState::Active);

    let pend_node = &snap_ctx.nodes[3];
    assert_eq!(pend_node.state, FiberState::Pending);

    // Resolved edges for ApiConsumer (sorted by service name: cache then root_db).
    let cons_edges: Vec<&DependencyGraphEdge> = snap_ctx
        .edges
        .iter()
        .filter(|e| e.from_fiber_id == f_cons.id())
        .collect();
    assert_eq!(cons_edges.len(), 2);
    assert_eq!(cons_edges[0].service, "cache");
    assert_eq!(cons_edges[0].to_fiber_id, Some(f_prov.id()));
    assert!(cons_edges[0].resolved);
    assert_eq!(cons_edges[1].service, "root_db");
    assert_eq!(cons_edges[1].to_fiber_id, Some(0));
    assert!(cons_edges[1].resolved);

    // Unresolved edge for PendingWorker.
    let pend_edges: Vec<&DependencyGraphEdge> = snap_ctx
        .edges
        .iter()
        .filter(|e| e.from_fiber_id == f_pend.id())
        .collect();
    assert_eq!(pend_edges.len(), 1);
    assert_eq!(pend_edges[0].service, "nonexistent_queue");
    assert_eq!(pend_edges[0].to_fiber_id, None);
    assert!(!pend_edges[0].resolved);
}

#[tokio::test]
async fn all_seven_fiber_states_appear_in_dependency_graph_snapshot() {
    struct TokioSpawner;
    impl cordis_core::Spawner for TokioSpawner {
        fn spawn(&self, future: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
            tokio::spawn(future);
        }
    }

    let root = Context::with_spawner(Arc::new(TokioSpawner));
    root.disable_timeouts();

    // 1. Active
    let active_comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("active-fiber");
    let f_active = root.use_component(active_comp).unwrap();
    f_active.await_active().await.unwrap();

    // 2. Pending
    let pending_comp = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("pending-fiber")
        .with_inject(["missing-dep"]);
    let f_pending = root.use_component(pending_comp).unwrap();

    // 3. Failed
    let failed_comp =
        Component::new(|_ctx| Err(CoreError::custom("boom"))).with_name("failed-fiber");
    let f_failed = root.use_component(failed_comp).unwrap();
    let _ = f_failed.await_active().await;

    // 4. Disposed
    let disposed_comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name("disposed-fiber");
    let f_disposed = root.use_component(disposed_comp).unwrap();
    f_disposed.await_active().await.unwrap();
    f_disposed.dispose().await.unwrap();

    // 5. Loading (async component blocked on a Notify gate)
    let load_entered = Arc::new(Notify::new());
    let load_release = Arc::new(Notify::new());
    let le = Arc::clone(&load_entered);
    let lr = Arc::clone(&load_release);
    let loading_comp = Component::new_async(move |_ctx| {
        let le = Arc::clone(&le);
        let lr = Arc::clone(&lr);
        Box::pin(async move {
            le.notify_one();
            lr.notified().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("loading-fiber");
    let f_loading = root.use_component(loading_comp).unwrap();
    load_entered.notified().await;

    // 6. Unloading (active component with async disposer blocked on Notify)
    let unload_entered = Arc::new(Notify::new());
    let unload_release = Arc::new(Notify::new());
    let ue = Arc::clone(&unload_entered);
    let ur = Arc::clone(&unload_release);
    let unloading_comp = Component::new(move |_ctx| {
        let ue = Arc::clone(&ue);
        let ur = Arc::clone(&ur);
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

    // 7. Updating (active component with async update hook blocked on Notify)
    let update_entered = Arc::new(Notify::new());
    let update_release = Arc::new(Notify::new());
    let upe = Arc::clone(&update_entered);
    let upr = Arc::clone(&update_release);
    let updating_comp = Component::with_config::<u32, _>(move |ctx, _cfg| {
        let upe = Arc::clone(&upe);
        let upr = Arc::clone(&upr);
        ctx.fiber().on_update(move |_cfg, _commit| {
            let upe = Arc::clone(&upe);
            let upr = Arc::clone(&upr);
            Box::pin(async move {
                upe.notify_one();
                upr.notified().await;
                Ok(())
            })
        })?;
        Ok(EffectOutput::None)
    })
    .with_name("updating-fiber");
    let f_updating = root
        .use_component_with(updating_comp, Arc::new(1u32), FiberOptions::default())
        .unwrap();
    f_updating.await_active().await.unwrap();
    let f_updating_clone = f_updating.clone();
    let update_task = tokio::spawn(async move { f_updating_clone.update(Arc::new(2u32)).await });
    update_entered.notified().await;

    // Snapshot while all 7 states are simultaneously live!
    let snap = root.dependency_graph();
    let state_of = |id: u64| {
        snap.nodes
            .iter()
            .find(|n| n.fiber_id == id)
            .map(|n| n.state)
            .expect("fiber should be present in snapshot")
    };

    assert_eq!(state_of(f_active.id()), FiberState::Active);
    assert_eq!(state_of(f_pending.id()), FiberState::Pending);
    assert_eq!(state_of(f_failed.id()), FiberState::Failed);
    assert_eq!(state_of(f_disposed.id()), FiberState::Disposed);
    assert_eq!(state_of(f_loading.id()), FiberState::Loading);
    assert_eq!(state_of(f_unloading.id()), FiberState::Unloading);
    assert_eq!(state_of(f_updating.id()), FiberState::Updating);

    // Release all gated tasks cleanly.
    load_release.notify_one();
    unload_release.notify_one();
    update_release.notify_one();

    f_loading.await_active().await.unwrap();
    dispose_task.await.unwrap().unwrap();
    update_task.await.unwrap().unwrap();

    // After unloading completes, f_unloading transitions to Disposed.
    let final_snap = root.dependency_graph();
    let unloaded_node = final_snap
        .nodes
        .iter()
        .find(|n| n.fiber_id == f_unloading.id())
        .expect("unloaded fiber should remain as Disposed");
    assert_eq!(unloaded_node.state, FiberState::Disposed);
}

#[tokio::test]
async fn multiple_isolation_realms_keep_providers_and_edges_isolated() {
    let root = Context::new();
    let realm_a = RealmId::new();
    let realm_b = RealmId::new();

    let ctx_a = root.isolate_named("db", Some(realm_a));
    let ctx_b = root.isolate_named("db", Some(realm_b));

    let prov_a = Component::new(|ctx| {
        ctx.provide_named("db", Arc::new("A"))?;
        Ok(EffectOutput::None)
    })
    .with_name("DbA")
    .with_provide(["db"]);

    let cons_a = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ConsumerA")
        .with_inject(["db"]);

    // Realm B has a consumer for "db" with NO provider in realm B.
    let cons_b = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ConsumerB")
        .with_inject(["db"]);

    let f_prov_a = ctx_a.use_component(prov_a).unwrap();
    let f_cons_a = ctx_a.use_component(cons_a).unwrap();
    let f_cons_b = ctx_b.use_component(cons_b).unwrap();

    f_prov_a.await_active().await.unwrap();
    f_cons_a.await_active().await.unwrap();
    root.flush().await;

    let snap = root.dependency_graph();

    let edge_a = snap
        .edges
        .iter()
        .find(|e| e.from_fiber_id == f_cons_a.id() && e.service == "db")
        .expect("ConsumerA edge");
    assert_eq!(edge_a.realm_id, realm_a);
    assert_eq!(edge_a.to_fiber_id, Some(f_prov_a.id()));
    assert!(edge_a.resolved);

    let edge_b = snap
        .edges
        .iter()
        .find(|e| e.from_fiber_id == f_cons_b.id() && e.service == "db")
        .expect("ConsumerB edge");
    assert_eq!(edge_b.realm_id, realm_b);
    assert_eq!(edge_b.to_fiber_id, None);
    assert!(!edge_b.resolved);

    let node_a = snap
        .nodes
        .iter()
        .find(|n| n.fiber_id == f_prov_a.id())
        .unwrap();
    assert_eq!(node_a.realms, vec![realm_a]);
}

#[tokio::test]
async fn circular_dependencies_and_disposed_providers_are_captured() {
    let root = Context::new();

    // Two components with undeclared provides (so eager validation allows registration)
    // that form a runtime pending dependency cycle.
    let alpha = Component::new(|ctx| {
        ctx.provide_named("alpha_svc", Arc::new(1u8))?;
        Ok(EffectOutput::None)
    })
    .with_name("Alpha")
    .with_inject(["beta_svc"]);

    let beta = Component::new(|ctx| {
        ctx.provide_named("beta_svc", Arc::new(2u8))?;
        Ok(EffectOutput::None)
    })
    .with_name("Beta")
    .with_inject(["alpha_svc"]);

    let f_alpha = root.use_component(alpha).unwrap();
    let f_beta = root.use_component(beta).unwrap();
    root.flush().await;

    let snap = root.dependency_graph();
    assert!(
        snap.nodes
            .iter()
            .any(|n| n.fiber_id == f_alpha.id() && n.state == FiberState::Pending)
    );
    assert!(
        snap.nodes
            .iter()
            .any(|n| n.fiber_id == f_beta.id() && n.state == FiberState::Pending)
    );
    assert!(
        snap.edges
            .iter()
            .any(|e| e.from_fiber_id == f_alpha.id() && e.service == "beta_svc" && !e.resolved)
    );
    assert!(
        snap.edges
            .iter()
            .any(|e| e.from_fiber_id == f_beta.id() && e.service == "alpha_svc" && !e.resolved)
    );

    // Test disposing an active provider clears its live_provides and transitions it to Disposed.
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
    let eph_node = snap_after
        .nodes
        .iter()
        .find(|n| n.fiber_id == f_eph.id())
        .expect("disposed fiber must be present");
    assert_eq!(eph_node.state, FiberState::Disposed);
    assert!(eph_node.live_provides.is_empty());
}

#[test]
fn postcard_round_trip_and_formatter_escaping_work_deterministically() {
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
            DependencyGraphEdge {
                from_fiber_id: 1,
                to_fiber_id: Some(0),
                service: "svc[\"a\"]\nline2".to_string(),
                realm_id: realm,
                resolved: true,
                optional: false,
            },
            DependencyGraphEdge {
                from_fiber_id: 1,
                to_fiber_id: None,
                service: "missing [\"x\"]\nend".to_string(),
                realm_id: realm,
                resolved: false,
                optional: false,
            },
        ],
    };

    // Postcard binary round-trip.
    let encoded = encode_postcard(&snapshot).expect("encode_postcard should succeed");
    let decoded: DependencyGraphSnapshot =
        decode_postcard(&encoded).expect("decode_postcard should succeed");
    assert_eq!(decoded, snapshot);

    // DOT formatting & escaping (no raw unescaped quotes/brackets/newlines inside labels).
    let dot = snapshot.to_dot();
    let mut dot_buf = String::new();
    snapshot.write_dot(&mut dot_buf).unwrap();
    assert_eq!(dot, dot_buf);
    assert!(dot.starts_with("digraph cordis_dependencies {"));
    assert!(dot.contains("plugin \\\"alpha\\\" \\[v1\\]\\nnext (Pending)"));
    assert!(dot.contains("svc\\[\\\"a\\\"\\]\\nline2"));
    assert!(dot.contains("missing \\[\\\"x\\\"\\]\\nend"));
    assert!(dot.contains("style=dashed"));

    // Mermaid formatting & escaping.
    let mermaid = snapshot.to_mermaid();
    let mut mermaid_buf = String::new();
    snapshot.write_mermaid(&mut mermaid_buf).unwrap();
    assert_eq!(mermaid, mermaid_buf);
    assert!(mermaid.starts_with("graph LR\n"));
    assert!(mermaid.contains("plugin &quot;alpha&quot; &#91;v1&#93;<br/>next (Pending)"));
    assert!(mermaid.contains("svc&#91;&quot;a&quot;&#93;<br/>line2"));
    assert!(mermaid.contains("missing &#91;&quot;x&quot;&#93;<br/>end"));
    assert!(mermaid.contains("-.->"));

    // Ensure no raw newline leaked inside any node or edge line.
    for line in mermaid.lines().skip(1) {
        assert!(!line.is_empty());
    }
}

#[tokio::test]
async fn disposed_fibers_are_bounded_with_fifo_eviction_and_emit_zero_edges() {
    const RETENTION_CAP: usize = 256;
    const TOTAL_DISPOSED: usize = RETENTION_CAP + 14;

    let root = Context::new();
    root.provide_named("base_svc", Arc::new(1u32)).unwrap();

    // Keep one active consumer to confirm active edges are still emitted normally.
    let active_consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("ActiveConsumer")
        .with_inject(["base_svc"]);
    let f_active = root.use_component(active_consumer).unwrap();
    f_active.await_active().await.unwrap();

    // Dispose more fibers than the 256 retention cap, each injecting `base_svc`.
    let mut disposed_ids = Vec::with_capacity(TOTAL_DISPOSED);
    for idx in 0..TOTAL_DISPOSED {
        let comp = Component::new(move |ctx| {
            ctx.provide_named("ephemeral_out", Arc::new(idx))?;
            Ok(EffectOutput::None)
        })
        .with_name(format!("Ephemeral-{idx}"))
        .with_inject(["base_svc"])
        .with_provide(["ephemeral_out"]);

        let fiber = root.use_component(comp).unwrap();
        fiber.await_active().await.unwrap();
        let fid = fiber.id();
        fiber.dispose().await.unwrap();
        disposed_ids.push(fid);
    }
    root.flush().await;

    let snap = root.dependency_graph();

    // Root + ActiveConsumer + 256 retained disposed fibers.
    assert_eq!(snap.nodes.len(), 2 + RETENTION_CAP);

    // Oldest 14 disposed fibers were evicted in FIFO order.
    let evicted = &disposed_ids[..TOTAL_DISPOSED - RETENTION_CAP];
    let retained = &disposed_ids[TOTAL_DISPOSED - RETENTION_CAP..];
    for &fid in evicted {
        assert!(
            !snap.nodes.iter().any(|n| n.fiber_id == fid),
            "oldest disposed fiber {fid} should have been evicted"
        );
    }

    // Most recent 256 disposed fibers remain visible with Disposed state and empty live_provides.
    for &fid in retained {
        let node = snap
            .nodes
            .iter()
            .find(|n| n.fiber_id == fid)
            .unwrap_or_else(|| panic!("recently disposed fiber {fid} should be retained"));
        assert_eq!(node.state, FiberState::Disposed);
        assert!(node.live_provides.is_empty());
        assert_eq!(node.declared_provides, vec!["ephemeral_out".to_string()]);
    }

    // Disposed fibers emit zero dependency edges; only ActiveConsumer's edge remains.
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

    // Pending fiber with both a resolved dependency and an unresolved dependency.
    let consumer = Component::new(|_ctx| Ok(EffectOutput::None))
        .with_name("MixedConsumer")
        .with_inject(["ready_svc", "missing_svc"]);
    let fiber = root.use_component(consumer).unwrap();
    let fid = fiber.id();
    root.flush().await;

    // Before disposal, both outgoing edges are present in the snapshot.
    let snap_before = root.dependency_graph();
    let before_edges: Vec<&DependencyGraphEdge> = snap_before
        .edges
        .iter()
        .filter(|e| e.from_fiber_id == fid)
        .collect();
    assert_eq!(before_edges.len(), 2);

    // After disposal, the fiber stays in the snapshot as Disposed with zero outgoing edges.
    fiber.dispose().await.unwrap();
    root.flush().await;

    let snap_after = root.dependency_graph();
    let disposed_node = snap_after
        .nodes
        .iter()
        .find(|n| n.fiber_id == fid)
        .expect("disposed fiber should be retained in snapshot");
    assert_eq!(disposed_node.state, FiberState::Disposed);
    assert!(disposed_node.live_provides.is_empty());
    assert!(
        !snap_after.edges.iter().any(|e| e.from_fiber_id == fid),
        "disposed fiber must emit zero outgoing edges"
    );
}

#[tokio::test]
async fn five_thousand_mount_dispose_cycles_keep_dependency_graph_bounded_with_fifo_eviction() {
    const RETENTION_CAP: usize = 256;
    const TOTAL_CYCLES: usize = 5_000;

    let root = Context::new();
    root.provide_named("shared_dep", Arc::new(1u32)).unwrap();

    let mut disposed_ids = Vec::with_capacity(TOTAL_CYCLES);
    for idx in 0..TOTAL_CYCLES {
        let comp = Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name(format!("Cycle-{idx}"))
            .with_inject(["shared_dep"]);
        let fiber = root.use_component(comp).unwrap();
        fiber.await_active().await.unwrap();
        disposed_ids.push(fiber.id());
        fiber.dispose().await.unwrap();
    }

    let snap = root.dependency_graph();
    // Only root (1 active fiber) + capped 256 most-recently disposed fibers.
    assert_eq!(snap.nodes.len(), 1 + RETENTION_CAP);
    assert!(snap.edges.is_empty());

    // Verify FIFO eviction: oldest (TOTAL_CYCLES - RETENTION_CAP) fibers were evicted,
    // newest RETENTION_CAP fibers are retained in Disposed state.
    let expected_retained_ids: Vec<u64> = std::iter::once(0)
        .chain(disposed_ids[TOTAL_CYCLES - RETENTION_CAP..].iter().copied())
        .collect();
    let actual_ids: Vec<u64> = snap.nodes.iter().map(|n| n.fiber_id).collect();
    assert_eq!(actual_ids, expected_retained_ids);
    assert_eq!(snap.nodes[0].state, FiberState::Active);
    for node in &snap.nodes[1..] {
        assert_eq!(node.state, FiberState::Disposed);
    }
}
