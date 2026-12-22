use cordis_core::component::DependencyGraph;
use cordis_core::fiber::{AtomicFiberState, FiberState};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[test]
fn dispose_fiber_skips_retention_when_cap_is_zero() {
    let mut graph = DependencyGraph::with_max_disposed(0);
    graph.register_fiber(
        1,
        "ephemeral".to_owned(),
        Arc::new(AtomicFiberState::new(FiberState::Active)),
        HashMap::new(),
        HashSet::new(),
    );
    graph.dispose_fiber(1);

    assert_eq!(graph.node_count(), 0);
    assert_eq!(graph.disposed_node_count(), 0);
    assert_eq!(graph.disposed_order_len(), 0);
    assert!(graph.snapshot().nodes.is_empty());
}

#[test]
fn register_fiber_reusing_disposed_id_handles_stale_queue_entries() {
    let mut graph = DependencyGraph::with_max_disposed(2);

    for id in 1..=2 {
        graph.register_fiber(
            id,
            format!("f{id}"),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        graph.dispose_fiber(id);
    }
    assert_eq!(graph.disposed_node_count(), 2);

    // Reuse ID 1: leaves stale ID 1 in disposed_order while ID 2 remains disposed.
    graph.register_fiber(
        1,
        "f1-reused".to_owned(),
        Arc::new(AtomicFiberState::new(FiberState::Active)),
        HashMap::new(),
        HashSet::new(),
    );
    assert_eq!(graph.disposed_node_count(), 1);
    assert!(!graph.contains_disposed_node(1));
    assert!(graph.contains_disposed_node(2));

    // Dispose two more fibers (3 and 4): eviction must skip stale ID 1 and evict ID 2.
    for id in 3..=4 {
        graph.register_fiber(
            id,
            format!("f{id}"),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        graph.dispose_fiber(id);
    }

    assert_eq!(graph.disposed_node_count(), 2);
    assert!(!graph.contains_disposed_node(2));
    assert!(graph.contains_disposed_node(3));
    assert!(graph.contains_disposed_node(4));

    // Reusing all remaining disposed IDs clears the FIFO queue once disposed_nodes is empty.
    graph.register_fiber(
        3,
        "f3-reused".to_owned(),
        Arc::new(AtomicFiberState::new(FiberState::Active)),
        HashMap::new(),
        HashSet::new(),
    );
    graph.register_fiber(
        4,
        "f4-reused".to_owned(),
        Arc::new(AtomicFiberState::new(FiberState::Active)),
        HashMap::new(),
        HashSet::new(),
    );
    assert_eq!(graph.disposed_node_count(), 0);
    assert_eq!(graph.disposed_order_len(), 0);
}
