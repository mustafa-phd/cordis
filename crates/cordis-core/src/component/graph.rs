use crate::context::{BaseContextScope, Context, RealmId, RootState};
use crate::diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
use crate::fiber::FiberState;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

const DEFAULT_MAX_DISPOSED_NODES: usize = 256;

pub(crate) type ServiceKey = (RealmId, String);

struct DisposedDepNode {
    display_name: String,
    state: FiberState,
    realms: Vec<RealmId>,
    declared_provides: Vec<String>,
}

pub(super) struct FiberDepNode {
    pub(super) display_name: String,
    pub(super) state: FiberState,
    pub(super) injects: HashSet<ServiceKey>,
    pub(super) declared_provides: HashSet<ServiceKey>,
    pub(super) live_provides: HashMap<ServiceKey, usize>,
}

pub(super) struct OverlayNode {
    pub(super) display_name: String,
    pub(super) injects: HashSet<ServiceKey>,
    pub(super) provides: HashSet<ServiceKey>,
}

pub(super) struct GraphOverlay {
    pub(super) overrides: HashMap<u64, OverlayNode>,
    pub(super) overlay_providers: HashMap<ServiceKey, BTreeSet<u64>>,
}

impl GraphOverlay {
    pub(super) fn new() -> Self {
        Self {
            overrides: HashMap::new(),
            overlay_providers: HashMap::new(),
        }
    }

    pub(super) fn insert(&mut self, fiber_id: u64, node: OverlayNode) {
        if let Some(prev) = self.overrides.remove(&fiber_id) {
            for key in &prev.provides {
                if let Some(set) = self.overlay_providers.get_mut(key) {
                    set.remove(&fiber_id);
                    if set.is_empty() {
                        self.overlay_providers.remove(key);
                    }
                }
            }
        }
        for key in &node.provides {
            self.overlay_providers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
        self.overrides.insert(fiber_id, node);
    }
}

/// Realm-aware indexed dependency graph mapping `(RealmId, service_name)` to
/// provider and consumer fiber IDs in O(1) amortized time.
pub(crate) struct DependencyGraph {
    pub(super) nodes: HashMap<u64, FiberDepNode>,
    disposed_nodes: HashMap<u64, DisposedDepNode>,
    disposed_order: VecDeque<u64>,
    max_disposed_nodes: usize,
    providers: HashMap<ServiceKey, BTreeSet<u64>>,
    consumers: HashMap<ServiceKey, BTreeSet<u64>>,
}

impl Default for DependencyGraph {
    fn default() -> Self {
        Self {
            nodes: HashMap::new(),
            disposed_nodes: HashMap::new(),
            disposed_order: VecDeque::new(),
            max_disposed_nodes: DEFAULT_MAX_DISPOSED_NODES,
            providers: HashMap::new(),
            consumers: HashMap::new(),
        }
    }
}

impl DependencyGraph {
    fn add_provider_edge(&mut self, key: ServiceKey, fiber_id: u64) {
        self.providers.entry(key).or_default().insert(fiber_id);
    }

    fn remove_provider_edge(&mut self, key: &ServiceKey, fiber_id: u64) {
        if let Some(set) = self.providers.get_mut(key) {
            set.remove(&fiber_id);
            if set.is_empty() {
                self.providers.remove(key);
            }
        }
    }

    fn add_consumer_edge(&mut self, key: ServiceKey, fiber_id: u64) {
        self.consumers.entry(key).or_default().insert(fiber_id);
    }

    fn remove_consumer_edge(&mut self, key: &ServiceKey, fiber_id: u64) {
        if let Some(set) = self.consumers.get_mut(key) {
            set.remove(&fiber_id);
            if set.is_empty() {
                self.consumers.remove(key);
            }
        }
    }

    pub(super) fn register_root_fiber(&mut self, fiber_id: u64, display_name: String) {
        self.nodes.entry(fiber_id).or_insert_with(|| FiberDepNode {
            display_name,
            state: FiberState::Active,
            injects: HashSet::new(),
            declared_provides: HashSet::new(),
            live_provides: HashMap::new(),
        });
    }

    pub(super) fn register_fiber(
        &mut self,
        fiber_id: u64,
        display_name: String,
        state: FiberState,
        injects: HashSet<ServiceKey>,
        declared_provides: HashSet<ServiceKey>,
    ) {
        self.disposed_nodes.remove(&fiber_id);
        if self.disposed_nodes.is_empty() {
            self.disposed_order.clear();
        }
        self.remove_fiber(fiber_id);
        for key in &injects {
            self.add_consumer_edge(key.clone(), fiber_id);
        }
        for key in &declared_provides {
            self.add_provider_edge(key.clone(), fiber_id);
        }
        self.nodes.insert(
            fiber_id,
            FiberDepNode {
                display_name,
                state,
                injects,
                declared_provides,
                live_provides: HashMap::new(),
            },
        );
    }

    fn remove_fiber(&mut self, fiber_id: u64) -> Option<FiberDepNode> {
        let node = self.nodes.remove(&fiber_id)?;
        for key in &node.injects {
            self.remove_consumer_edge(key, fiber_id);
        }
        for key in &node.declared_provides {
            self.remove_provider_edge(key, fiber_id);
        }
        for key in node.live_provides.keys() {
            self.remove_provider_edge(key, fiber_id);
        }
        Some(node)
    }

    pub(super) fn dispose_fiber(&mut self, fiber_id: u64) {
        let Some(node) = self.remove_fiber(fiber_id) else {
            return;
        };
        if self.max_disposed_nodes == 0 {
            return;
        }

        let mut realm_set: BTreeSet<RealmId> = BTreeSet::new();
        let mut declared_set: BTreeSet<String> = BTreeSet::new();
        for (realm, service) in node.declared_provides {
            realm_set.insert(realm);
            declared_set.insert(service);
        }
        for (realm, _) in node.injects {
            realm_set.insert(realm);
        }

        let disposed = DisposedDepNode {
            display_name: node.display_name,
            state: FiberState::Disposed,
            realms: realm_set.into_iter().collect(),
            declared_provides: declared_set.into_iter().collect(),
        };

        self.disposed_nodes.insert(fiber_id, disposed);
        self.disposed_order.push_back(fiber_id);

        while self.disposed_nodes.len() > self.max_disposed_nodes {
            let Some(oldest_id) = self.disposed_order.pop_front() else {
                break;
            };
            self.disposed_nodes.remove(&oldest_id);
        }
        if self.disposed_nodes.is_empty() {
            self.disposed_order.clear();
        }
    }

    pub(super) fn update_fiber_state(&mut self, fiber_id: u64, state: FiberState) {
        if let Some(node) = self.nodes.get_mut(&fiber_id) {
            node.state = state;
        } else if let Some(node) = self.disposed_nodes.get_mut(&fiber_id) {
            node.state = state;
        }
    }

    pub(super) fn snapshot(&self) -> DependencyGraphSnapshot {
        let total_nodes = self.nodes.len() + self.disposed_nodes.len();
        let mut nodes = Vec::with_capacity(total_nodes);
        let mut edges = Vec::new();

        for (&fiber_id, dep_node) in &self.nodes {
            let mut realm_set: BTreeSet<RealmId> = BTreeSet::new();
            let mut declared_set: BTreeSet<String> = BTreeSet::new();
            let mut live_set: BTreeSet<String> = BTreeSet::new();

            for (realm, service) in &dep_node.declared_provides {
                realm_set.insert(*realm);
                declared_set.insert(service.clone());
            }
            for (realm, service) in dep_node.live_provides.keys() {
                realm_set.insert(*realm);
                live_set.insert(service.clone());
            }
            for key in &dep_node.injects {
                let (realm_id, service) = key;
                realm_set.insert(*realm_id);
                if let Some(provider_ids) = self.providers.get(key)
                    && !provider_ids.is_empty()
                {
                    for &provider_id in provider_ids {
                        edges.push(DependencyGraphEdge {
                            from_fiber_id: fiber_id,
                            to_fiber_id: Some(provider_id),
                            service: service.clone(),
                            realm_id: *realm_id,
                            resolved: true,
                        });
                    }
                } else {
                    edges.push(DependencyGraphEdge {
                        from_fiber_id: fiber_id,
                        to_fiber_id: None,
                        service: service.clone(),
                        realm_id: *realm_id,
                        resolved: false,
                    });
                }
            }

            nodes.push(DependencyGraphNode {
                fiber_id,
                name: dep_node.display_name.clone(),
                state: dep_node.state,
                realms: realm_set.into_iter().collect(),
                declared_provides: declared_set.into_iter().collect(),
                live_provides: live_set.into_iter().collect(),
            });
        }

        for (&fiber_id, disposed) in &self.disposed_nodes {
            nodes.push(DependencyGraphNode {
                fiber_id,
                name: disposed.display_name.clone(),
                state: disposed.state,
                realms: disposed.realms.clone(),
                declared_provides: disposed.declared_provides.clone(),
                live_provides: Vec::new(),
            });
        }

        nodes.sort_by_key(|n| n.fiber_id);
        edges.sort_by(|a, b| {
            a.from_fiber_id
                .cmp(&b.from_fiber_id)
                .then_with(|| a.service.cmp(&b.service))
                .then_with(|| a.realm_id.cmp(&b.realm_id))
                .then_with(|| a.to_fiber_id.cmp(&b.to_fiber_id))
        });

        DependencyGraphSnapshot { nodes, edges }
    }

    pub(super) fn set_fiber_injects(&mut self, fiber_id: u64, new_injects: HashSet<ServiceKey>) {
        let prev_injects = match self.nodes.get_mut(&fiber_id) {
            Some(node) => std::mem::replace(&mut node.injects, new_injects.clone()),
            None => return,
        };
        for key in &prev_injects {
            if !new_injects.contains(key) {
                self.remove_consumer_edge(key, fiber_id);
            }
        }
        for key in &new_injects {
            if !prev_injects.contains(key) {
                self.add_consumer_edge(key.clone(), fiber_id);
            }
        }
    }

    pub(super) fn update_fiber_runtime(
        &mut self,
        fiber_id: u64,
        display_name: String,
        new_declared: HashSet<ServiceKey>,
    ) {
        let (prev_declared, live_keys) = match self.nodes.get_mut(&fiber_id) {
            Some(node) => {
                node.display_name = display_name;
                let prev_declared =
                    std::mem::replace(&mut node.declared_provides, new_declared.clone());
                let live_keys: HashSet<ServiceKey> = node.live_provides.keys().cloned().collect();
                (prev_declared, live_keys)
            }
            None => return,
        };
        for key in &prev_declared {
            if !new_declared.contains(key) && !live_keys.contains(key) {
                self.remove_provider_edge(key, fiber_id);
            }
        }
        for key in &new_declared {
            if !prev_declared.contains(key) {
                self.add_provider_edge(key.clone(), fiber_id);
            }
        }
    }

    pub(super) fn add_live_provision(&mut self, fiber_id: u64, key: ServiceKey) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        let count = node.live_provides.entry(key.clone()).or_insert(0);
        *count += 1;
        if *count == 1 {
            self.add_provider_edge(key, fiber_id);
        }
    }

    pub(super) fn remove_live_provision(&mut self, fiber_id: u64, key: &ServiceKey) {
        let should_remove = {
            let Some(node) = self.nodes.get_mut(&fiber_id) else {
                return;
            };
            if let Some(count) = node.live_provides.get_mut(key) {
                if *count > 1 {
                    *count -= 1;
                    false
                } else {
                    node.live_provides.remove(key);
                    !node.declared_provides.contains(key)
                }
            } else {
                false
            }
        };
        if should_remove {
            self.remove_provider_edge(key, fiber_id);
        }
    }

    fn node_display_name<'a>(&'a self, overlay: &'a GraphOverlay, id: u64) -> &'a str {
        if let Some(ov) = overlay.overrides.get(&id) {
            return &ov.display_name;
        }
        self.nodes
            .get(&id)
            .map(|n| n.display_name.as_str())
            .unwrap_or("unknown")
    }

    fn node_injects<'a>(
        &'a self,
        overlay: &'a GraphOverlay,
        id: u64,
    ) -> Option<&'a HashSet<ServiceKey>> {
        if let Some(ov) = overlay.overrides.get(&id) {
            return Some(&ov.injects);
        }
        self.nodes.get(&id).map(|n| &n.injects)
    }

    fn providers_for_key(&self, overlay: &GraphOverlay, key: &ServiceKey) -> Vec<u64> {
        let mut out = BTreeSet::new();
        if let Some(base) = self.providers.get(key) {
            for &id in base {
                if !overlay.overrides.contains_key(&id) {
                    out.insert(id);
                }
            }
        }
        if let Some(ov) = overlay.overlay_providers.get(key) {
            for &id in ov {
                out.insert(id);
            }
        }
        out.into_iter().collect()
    }

    /// Bounded O(V + E) reachability over the indexed subgraph (with virtual overlay)
    /// starting from `start_ids`. Returns `(component_name, cycle_chain)` on the first cycle found.
    pub(super) fn detect_cycle_with_overlay(
        &self,
        overlay: &GraphOverlay,
        start_ids: &[u64],
    ) -> Option<(String, Vec<String>)> {
        let mut visited: HashSet<u64> = HashSet::new();

        #[allow(clippy::too_many_arguments)]
        fn dfs(
            graph: &DependencyGraph,
            overlay: &GraphOverlay,
            current: u64,
            path: &mut Vec<u64>,
            path_index: &mut HashMap<u64, usize>,
            visited: &mut HashSet<u64>,
        ) -> Option<Vec<String>> {
            let injects = graph.node_injects(overlay, current)?;
            if injects.is_empty() {
                visited.insert(current);
                return None;
            }
            let mut sorted_keys: Vec<&ServiceKey> = injects.iter().collect();
            sorted_keys.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

            for key in sorted_keys {
                for provider_id in graph.providers_for_key(overlay, key) {
                    if let Some(&idx) = path_index.get(&provider_id) {
                        let chain = path[idx..]
                            .iter()
                            .copied()
                            .chain(std::iter::once(provider_id))
                            .map(|id| graph.node_display_name(overlay, id).to_owned())
                            .collect();
                        return Some(chain);
                    }
                    if visited.contains(&provider_id) {
                        continue;
                    }
                    path_index.insert(provider_id, path.len());
                    path.push(provider_id);
                    if let Some(chain) = dfs(graph, overlay, provider_id, path, path_index, visited)
                    {
                        return Some(chain);
                    }
                    path.pop();
                    path_index.remove(&provider_id);
                }
            }
            visited.insert(current);
            None
        }

        for &start_id in start_ids {
            if visited.contains(&start_id) {
                continue;
            }
            let mut path = vec![start_id];
            let mut path_index = HashMap::new();
            path_index.insert(start_id, 0);
            if let Some(chain) = dfs(
                self,
                overlay,
                start_id,
                &mut path,
                &mut path_index,
                &mut visited,
            ) {
                let start_name = self.node_display_name(overlay, start_id).to_owned();
                return Some((start_name, chain));
            }
        }
        None
    }
}

pub(super) fn resolve_service_keys<'a, I>(ctx: &Context, names: I) -> HashSet<ServiceKey>
where
    I: IntoIterator<Item = &'a str>,
{
    names
        .into_iter()
        .map(|name| (ctx.realm_of_or_init(name), name.to_owned()))
        .collect()
}

pub(super) fn resolve_service_keys_in_scope<'a, I>(
    scope: &BaseContextScope,
    root: &RootState,
    names: I,
) -> HashSet<ServiceKey>
where
    I: IntoIterator<Item = &'a str>,
{
    names
        .into_iter()
        .map(|name| (scope.realm_of_or_init(root, name), name.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispose_fiber_skips_retention_when_cap_is_zero() {
        let mut graph = DependencyGraph {
            max_disposed_nodes: 0,
            ..DependencyGraph::default()
        };
        graph.register_fiber(
            1,
            "ephemeral".to_owned(),
            FiberState::Active,
            HashSet::new(),
            HashSet::new(),
        );
        graph.dispose_fiber(1);

        assert!(graph.nodes.is_empty());
        assert!(graph.disposed_nodes.is_empty());
        assert!(graph.disposed_order.is_empty());
        assert!(graph.snapshot().nodes.is_empty());
    }

    #[test]
    fn register_fiber_reusing_disposed_id_handles_stale_queue_entries() {
        let mut graph = DependencyGraph {
            max_disposed_nodes: 2,
            ..DependencyGraph::default()
        };

        for id in 1..=2 {
            graph.register_fiber(
                id,
                format!("f{id}"),
                FiberState::Active,
                HashSet::new(),
                HashSet::new(),
            );
            graph.dispose_fiber(id);
        }
        assert_eq!(graph.disposed_nodes.len(), 2);

        // Reuse ID 1: leaves stale ID 1 in disposed_order while ID 2 remains disposed.
        graph.register_fiber(
            1,
            "f1-reused".to_owned(),
            FiberState::Active,
            HashSet::new(),
            HashSet::new(),
        );
        assert_eq!(graph.disposed_nodes.len(), 1);
        assert!(!graph.disposed_nodes.contains_key(&1));
        assert!(graph.disposed_nodes.contains_key(&2));

        // Dispose two more fibers (3 and 4): eviction must skip stale ID 1 and evict ID 2.
        for id in 3..=4 {
            graph.register_fiber(
                id,
                format!("f{id}"),
                FiberState::Active,
                HashSet::new(),
                HashSet::new(),
            );
            graph.dispose_fiber(id);
        }

        assert_eq!(graph.disposed_nodes.len(), 2);
        assert!(!graph.disposed_nodes.contains_key(&2));
        assert!(graph.disposed_nodes.contains_key(&3));
        assert!(graph.disposed_nodes.contains_key(&4));

        // Reusing all remaining disposed IDs clears the FIFO queue once disposed_nodes is empty.
        graph.register_fiber(
            3,
            "f3-reused".to_owned(),
            FiberState::Active,
            HashSet::new(),
            HashSet::new(),
        );
        graph.register_fiber(
            4,
            "f4-reused".to_owned(),
            FiberState::Active,
            HashSet::new(),
            HashSet::new(),
        );
        assert!(graph.disposed_nodes.is_empty());
        assert!(graph.disposed_order.is_empty());
    }
}
