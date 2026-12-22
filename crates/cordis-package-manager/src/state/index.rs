use std::collections::{HashMap, HashSet, VecDeque};

use crate::wire::{
    DuplicateInstance, DuplicatePackage, DuplicatesReport, TreeNode, TreeOptions, TreeReport,
    WhyNode, WhyPath, WhyReport,
};

use super::types::{InstallGraph, InstallState, PackageState};

/// Immutable, pre-sorted index of installed packages supporting O(1) lookup by package name
/// and O(V + E) reverse dependency queries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageIndex {
    packages: Vec<PackageState>,
    by_name: HashMap<String, Vec<usize>>,
    dependencies: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
    root_dependencies: Vec<usize>,
    is_root: Vec<bool>,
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
            is_root,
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

    /// Trace why `name` is installed using reverse breadth-first traversal in O(V + E) time
    /// per matching package instance, terminating cleanly on dependency cycles.
    pub fn why(&self, name: &str) -> WhyReport {
        let Some(all_targets) = self.by_name.get(name) else {
            return WhyReport {
                target: name.to_string(),
                paths: Vec::new(),
            };
        };

        // In isolated layouts, multiple symlink locations can point to the same `realpath`.
        // Prefer connected/root instances for each `realpath` so symlink aliases do not produce
        // duplicate or spurious orphan chains.
        let mut connected_realpaths: HashSet<&str> = HashSet::new();
        for &id in all_targets {
            if self.is_root[id] || !self.dependents[id].is_empty() {
                connected_realpaths.insert(self.packages[id].realpath.as_str());
            }
        }

        let mut seen_orphan_realpaths: HashSet<&str> = HashSet::new();
        let mut target_ids: Vec<usize> = Vec::with_capacity(all_targets.len());
        for &id in all_targets {
            let rp = self.packages[id].realpath.as_str();
            if self.is_root[id]
                || !self.dependents[id].is_empty()
                || (!connected_realpaths.contains(rp) && seen_orphan_realpaths.insert(rp))
            {
                target_ids.push(id);
            }
        }

        let node_count = self.packages.len();
        let mut visited = vec![false; node_count];
        let mut next_toward_target: Vec<Option<usize>> = vec![None; node_count];
        let mut touched: Vec<usize> = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        let mut paths: Vec<WhyPath> = Vec::new();
        let mut seen_paths: HashSet<WhyPath> = HashSet::new();

        for target_id in target_ids {
            for &id in &touched {
                visited[id] = false;
                next_toward_target[id] = None;
            }
            touched.clear();
            queue.clear();

            visited[target_id] = true;
            touched.push(target_id);
            queue.push_back(target_id);

            let mut terminals: Vec<(usize, bool)> = Vec::new();
            let mut last_visited = target_id;

            while let Some(curr) = queue.pop_front() {
                last_visited = curr;
                if self.is_root[curr] {
                    terminals.push((curr, true));
                } else if self.dependents[curr].is_empty() {
                    terminals.push((curr, false));
                }

                for &parent in &self.dependents[curr] {
                    if !visited[parent] {
                        visited[parent] = true;
                        next_toward_target[parent] = Some(curr);
                        touched.push(parent);
                        queue.push_back(parent);
                    }
                }
            }

            // Pure disconnected cycle where every reachable node has an incoming edge and none
            // is a root dependency: emit the cycle-free chain up to the farthest reached node.
            if terminals.is_empty() {
                terminals.push((last_visited, false));
            }

            for (terminal, reaches_root) in terminals {
                let mut chain_ids = Vec::new();
                let mut cursor = Some(terminal);
                while let Some(id) = cursor {
                    chain_ids.push(id);
                    cursor = next_toward_target[id];
                }
                chain_ids.reverse();
                let nodes = chain_ids
                    .into_iter()
                    .map(|id| {
                        let pkg = &self.packages[id];
                        WhyNode {
                            name: pkg.name.clone(),
                            version: pkg.version.clone(),
                            realpath: pkg.realpath.clone(),
                        }
                    })
                    .collect();
                let path = WhyPath {
                    nodes,
                    reaches_root,
                };
                if seen_paths.insert(path.clone()) {
                    paths.push(path);
                }
            }
        }

        WhyReport {
            target: name.to_string(),
            paths,
        }
    }

    /// Build a deterministic, cycle-safe forward dependency tree in O(V + E) time when unbounded.
    ///
    /// Tracks `on_stack` for O(1) cycle detection (`cycle: true`) and `min_expanded_depth` for
    /// Cargo-style `(*)` subtree deduplication (`deduped: true`). When `options.max_depth`
    /// is `Some(0)`, returns root nodes with empty `children`. When `options.root_package`
    /// is specified and not found, returns an empty [`TreeReport`].
    pub fn tree(&self, options: &TreeOptions) -> TreeReport {
        let root_ids: Vec<usize> = match options.root_package.as_deref() {
            Some(name) => {
                let Some(all_matches) = self.by_name.get(name) else {
                    return TreeReport { roots: Vec::new() };
                };
                self.dedup_target_ids(all_matches)
            }
            None => self.root_dependencies.clone(),
        };

        let node_count = self.packages.len();
        let mut on_stack = vec![false; node_count];
        let mut min_expanded_depth = vec![usize::MAX; node_count];
        let mut roots = Vec::with_capacity(root_ids.len());

        for id in root_ids {
            roots.push(self.build_tree_node(
                id,
                0,
                options.max_depth,
                &mut on_stack,
                &mut min_expanded_depth,
            ));
        }

        TreeReport { roots }
    }

    fn dedup_target_ids(&self, all_targets: &[usize]) -> Vec<usize> {
        let mut connected_realpaths: HashSet<&str> = HashSet::new();
        for &id in all_targets {
            if self.is_root[id] || !self.dependents[id].is_empty() {
                connected_realpaths.insert(self.packages[id].realpath.as_str());
            }
        }

        let mut seen_realpaths: HashSet<&str> = HashSet::new();
        let mut selected = Vec::with_capacity(all_targets.len());
        for &id in all_targets {
            let rp = self.packages[id].realpath.as_str();
            let is_connected = self.is_root[id] || !self.dependents[id].is_empty();
            if (is_connected || !connected_realpaths.contains(rp)) && seen_realpaths.insert(rp) {
                selected.push(id);
            }
        }
        selected
    }

    fn build_tree_node(
        &self,
        id: usize,
        depth: usize,
        max_depth: Option<usize>,
        on_stack: &mut [bool],
        min_expanded_depth: &mut [usize],
    ) -> TreeNode {
        let pkg = &self.packages[id];
        if on_stack[id] {
            return TreeNode {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                realpath: pkg.realpath.clone(),
                deduped: false,
                cycle: true,
                children: Vec::new(),
            };
        }

        if let Some(limit) = max_depth
            && depth >= limit
        {
            return TreeNode {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                realpath: pkg.realpath.clone(),
                deduped: false,
                cycle: false,
                children: Vec::new(),
            };
        }

        if min_expanded_depth[id] <= depth {
            return TreeNode {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                realpath: pkg.realpath.clone(),
                deduped: true,
                cycle: false,
                children: Vec::new(),
            };
        }

        on_stack[id] = true;
        let deps = &self.dependencies[id];
        let mut children = Vec::with_capacity(deps.len());
        for &child_id in deps {
            children.push(self.build_tree_node(
                child_id,
                depth + 1,
                max_depth,
                on_stack,
                min_expanded_depth,
            ));
        }
        on_stack[id] = false;
        min_expanded_depth[id] = if max_depth.is_none() {
            0
        } else {
            min_expanded_depth[id].min(depth)
        };

        TreeNode {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            realpath: pkg.realpath.clone(),
            deduped: false,
            cycle: false,
            children,
        }
    }

    /// Report packages installed with two or more distinct versions or physical instances,
    /// deduplicating isolated symlink aliases by `realpath` and sorting results by name.
    pub fn duplicates(&self) -> DuplicatesReport {
        let mut duplicates: Vec<DuplicatePackage> = Vec::new();

        for (name, ids) in &self.by_name {
            if ids.len() < 2 {
                continue;
            }

            let mut instances: Vec<DuplicateInstance> = Vec::with_capacity(ids.len());
            let mut by_realpath: HashMap<&str, usize> = HashMap::with_capacity(ids.len());

            for &id in ids {
                let pkg = &self.packages[id];
                let rp = pkg.realpath.as_str();
                if let Some(&existing_idx) = by_realpath.get(rp) {
                    instances[existing_idx].is_root |= self.is_root[id];
                    if instances[existing_idx].version.is_none() && pkg.version.is_some() {
                        instances[existing_idx].version = pkg.version.clone();
                    }
                } else {
                    by_realpath.insert(rp, instances.len());
                    instances.push(DuplicateInstance {
                        version: pkg.version.clone(),
                        realpath: pkg.realpath.clone(),
                        is_root: self.is_root[id],
                    });
                }
            }

            if instances.len() >= 2 {
                duplicates.push(DuplicatePackage {
                    name: name.clone(),
                    instances,
                });
            }
        }

        duplicates.sort_by(|a, b| a.name.cmp(&b.name));
        DuplicatesReport { duplicates }
    }
}
