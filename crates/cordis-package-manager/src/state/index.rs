use std::collections::{BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::types::{InstallGraph, InstallState, PackageState};

/// A crate name resolved in two or more distinct versions in the dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatePackage {
    pub name: String,
    /// Distinct versions in deterministic sorted order.
    pub versions: Vec<String>,
    /// Package IDs in [`PackageIndex::packages`] matching this crate name, in deterministic order.
    pub package_ids: Vec<usize>,
}

/// A node in a cycle-safe forward dependency tree produced by [`PackageIndex::tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyTreeNode {
    /// Package index in [`PackageIndex::packages`].
    pub package_id: usize,
    pub name: String,
    pub version: Option<String>,
    /// `true` when expansion stopped because `package_id` is already an ancestor on the active path.
    pub cycle: bool,
    /// `true` when expansion stopped because `max_depth` was reached while dependencies exist.
    pub truncated: bool,
    /// Child dependency nodes in deterministic sorted order.
    pub dependencies: Vec<DependencyTreeNode>,
}

/// A compact package reference in a reverse dependency chain produced by [`PackageIndex::why`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRef {
    /// Package index in [`PackageIndex::packages`].
    pub package_id: usize,
    pub name: String,
    pub version: Option<String>,
}

/// A cycle-safe reverse dependency chain from a matching target package back to a package in
/// [`PackageIndex::root_dependencies`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhyChain {
    /// Package ID of the matched target package (`path[0].package_id`).
    pub target_id: usize,
    /// Package ID of the reached root package (`path.last().unwrap().package_id`).
    pub root_id: usize,
    /// Ordered sequence of packages from target (`path[0]`) to workspace root (`path.last()`).
    pub path: Vec<PackageRef>,
}

/// Immutable, pre-sorted index of installed packages supporting O(1) lookup by package name,
/// adjacency queries, pre-indexed duplicate-version reporting, and cycle-safe graph diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIndex {
    packages: Vec<PackageState>,
    by_name: HashMap<String, Vec<usize>>,
    dependencies: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
    root_dependencies: Vec<usize>,
    duplicates: Vec<DuplicatePackage>,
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

    /// Build a deterministic [`PackageIndex`] with forward and reverse dependency edges and a
    /// precomputed duplicate-version index from an [`InstallGraph`].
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

        // Precompute duplicate-version index in a single deterministic pass over sorted `packages`.
        let mut duplicates = Vec::new();
        let mut group_start = 0usize;
        while group_start < packages.len() {
            let name = &packages[group_start].name;
            let mut group_end = group_start + 1;
            while group_end < packages.len() && packages[group_end].name == *name {
                group_end += 1;
            }

            if group_end - group_start >= 2 {
                let mut distinct_versions: BTreeSet<&str> = BTreeSet::new();
                for pkg in &packages[group_start..group_end] {
                    if let Some(ver) = pkg.version.as_deref() {
                        distinct_versions.insert(ver);
                    }
                }
                if distinct_versions.len() >= 2 {
                    duplicates.push(DuplicatePackage {
                        name: name.clone(),
                        versions: distinct_versions.into_iter().map(str::to_owned).collect(),
                        package_ids: (group_start..group_end).collect(),
                    });
                }
            }

            group_start = group_end;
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
            duplicates,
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

    /// Return all crate names resolved in two or more distinct versions in deterministic sorted
    /// order in O(1) time.
    pub fn duplicates(&self) -> &[DuplicatePackage] {
        &self.duplicates
    }

    /// Build a cycle-safe forward dependency tree rooted at `root_id` up to `max_depth` hops.
    ///
    /// Returns `None` if `root_id` is out of bounds.
    pub fn tree(&self, root_id: usize, max_depth: usize) -> Option<DependencyTreeNode> {
        if root_id >= self.packages.len() {
            return None;
        }
        let mut ancestors = vec![false; self.packages.len()];
        Some(self.build_tree_node(root_id, 0, max_depth, &mut ancestors))
    }

    fn build_tree_node(
        &self,
        id: usize,
        depth: usize,
        max_depth: usize,
        ancestors: &mut [bool],
    ) -> DependencyTreeNode {
        let pkg = &self.packages[id];
        if ancestors[id] {
            return DependencyTreeNode {
                package_id: id,
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                cycle: true,
                truncated: false,
                dependencies: Vec::new(),
            };
        }

        let deps = self.dependencies_of(id);
        if depth >= max_depth {
            return DependencyTreeNode {
                package_id: id,
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                cycle: false,
                truncated: !deps.is_empty(),
                dependencies: Vec::new(),
            };
        }

        ancestors[id] = true;
        let children = deps
            .iter()
            .map(|&dep_id| self.build_tree_node(dep_id, depth + 1, max_depth, ancestors))
            .collect();
        ancestors[id] = false;

        DependencyTreeNode {
            package_id: id,
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            cycle: false,
            truncated: false,
            dependencies: children,
        }
    }

    /// Trace cycle-safe shortest reverse dependency chains from every package matching
    /// `target_name` back to [`Self::root_dependencies`] in deterministic order.
    pub fn why(&self, target_name: &str) -> Vec<WhyChain> {
        let target_ids = self.indices_by_name(target_name);
        if target_ids.is_empty() || self.root_dependencies.is_empty() {
            return Vec::new();
        }

        let count = self.packages.len();
        let mut chains = Vec::new();

        for &target_id in target_ids {
            let mut visited = vec![false; count];
            let mut prev: Vec<Option<usize>> = vec![None; count];
            let mut queue = VecDeque::new();

            visited[target_id] = true;
            queue.push_back(target_id);

            while let Some(curr) = queue.pop_front() {
                if self.root_dependencies.binary_search(&curr).is_ok() {
                    let mut rev_ids = Vec::new();
                    let mut cursor = Some(curr);
                    while let Some(node_id) = cursor {
                        rev_ids.push(node_id);
                        cursor = prev[node_id];
                    }
                    rev_ids.reverse();
                    let path = rev_ids.into_iter().map(|id| self.package_ref(id)).collect();
                    chains.push(WhyChain {
                        target_id,
                        root_id: curr,
                        path,
                    });
                }

                for &dependent_id in self.dependents_of(curr) {
                    if !visited[dependent_id] {
                        visited[dependent_id] = true;
                        prev[dependent_id] = Some(curr);
                        queue.push_back(dependent_id);
                    }
                }
            }
        }

        chains
    }

    fn package_ref(&self, id: usize) -> PackageRef {
        let pkg = &self.packages[id];
        PackageRef {
            package_id: id,
            name: pkg.name.clone(),
            version: pkg.version.clone(),
        }
    }
}
