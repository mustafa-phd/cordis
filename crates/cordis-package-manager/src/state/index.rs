use std::collections::HashMap;

use super::types::{InstallGraph, InstallState, PackageState};

/// Immutable, pre-sorted index of installed packages supporting O(1) lookup by package name
/// and adjacency queries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageIndex {
    packages: Vec<PackageState>,
    by_name: HashMap<String, Vec<usize>>,
    dependencies: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
    root_dependencies: Vec<usize>,
}

impl PackageIndex {
    /// Build a deterministic [`PackageIndex`] from an [`InstallState`] with no dependency edges.
    ///
    /// Entries are sorted once by `(name, realpath)`. When multiple installed packages share the
    /// same `name`, [`Self::get_by_name`] resolves to the entry with the lowest `realpath`.
    pub fn from_state(state: InstallState) -> Self {
        Self::from_graph(InstallGraph {
            state,
            root_dependencies: Vec::new(),
            edges: Vec::new(),
        })
    }

    /// Build a deterministic [`PackageIndex`] with forward and reverse dependency edges
    /// from an [`InstallGraph`].
    pub fn from_graph(graph: InstallGraph) -> Self {
        let mut entries: Vec<(String, PackageState)> = graph.state.into_iter().collect();
        entries.sort_by(|(loc_a, a), (loc_b, b)| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.realpath.cmp(&b.realpath))
                .then_with(|| loc_a.cmp(loc_b))
        });

        let count = entries.len();
        let mut packages = Vec::with_capacity(count);
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::with_capacity(count);
        let mut loc_to_id: HashMap<String, usize> = HashMap::with_capacity(count);

        for (idx, (loc, pkg)) in entries.into_iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_default().push(idx);
            loc_to_id.insert(loc, idx);
            packages.push(pkg);
        }

        let mut dependencies = vec![Vec::new(); count];
        let mut dependents = vec![Vec::new(); count];
        let mut is_root = vec![false; count];

        for root_loc in graph.root_dependencies {
            if let Some(&id) = loc_to_id.get(&root_loc) {
                is_root[id] = true;
            }
        }

        for (parent_loc, child_loc) in graph.edges {
            if let (Some(&parent_id), Some(&child_id)) =
                (loc_to_id.get(&parent_loc), loc_to_id.get(&child_loc))
                && parent_id != child_id
            {
                dependencies[parent_id].push(child_id);
                dependents[child_id].push(parent_id);
            }
        }

        for adj in &mut dependencies {
            adj.sort_unstable();
            adj.dedup();
        }
        for adj in &mut dependents {
            adj.sort_unstable();
            adj.dedup();
        }

        let root_dependencies: Vec<usize> = is_root
            .iter()
            .enumerate()
            .filter_map(|(idx, &flag)| flag.then_some(idx))
            .collect();

        Self {
            packages,
            by_name,
            dependencies,
            dependents,
            root_dependencies,
        }
    }

    /// Look up an installed package by `name` in O(1) time.
    pub fn get_by_name(&self, name: &str) -> Option<&PackageState> {
        self.by_name
            .get(name)
            .and_then(|ids| ids.first())
            .map(|&idx| &self.packages[idx])
    }

    /// Return all package indices matching `name` in deterministic `(name, realpath)` order.
    pub fn indices_by_name(&self, name: &str) -> &[usize] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// Return all indexed packages pre-sorted by `(name, realpath)`.
    pub fn packages(&self) -> &[PackageState] {
        &self.packages
    }

    /// Return the sorted package IDs that package `id` directly depends on.
    pub fn dependencies_of(&self, id: usize) -> &[usize] {
        self.dependencies.get(id).map_or(&[], Vec::as_slice)
    }

    /// Return the sorted package IDs that directly depend on package `id`.
    pub fn dependents_of(&self, id: usize) -> &[usize] {
        self.dependents.get(id).map_or(&[], Vec::as_slice)
    }

    /// Return the sorted package IDs directly depended on by the workspace root.
    pub fn root_dependencies(&self) -> &[usize] {
        &self.root_dependencies
    }
}
