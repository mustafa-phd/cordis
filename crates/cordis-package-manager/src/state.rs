//! Package install state, O(1) package index, graph diagnostics, and deterministic state diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Installed packages indexed by workspace-relative location key.
pub type InstallState = BTreeMap<String, PackageState>;

/// Metadata for an installed package at a location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageState {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

/// A package added, removed, or updated at an absolute path below the project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states with resolved absolute paths.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StateDiff {
    pub added: Vec<PackageChange>,
    pub removed: Vec<PackageChange>,
    pub updated: Vec<PackageChange>,
}

/// Install state together with workspace root dependency locations and parent-child edges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallGraph {
    pub state: InstallState,
    pub root_dependencies: Vec<String>,
    pub edges: Vec<(String, String)>,
}

/// A package added, removed, or updated at a relative location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawPackageChange {
    pub location: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states using relative locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStateDiff {
    pub added: Vec<RawPackageChange>,
    pub removed: Vec<RawPackageChange>,
    pub updated: Vec<RawPackageChange>,
}

/// A crate name resolved in two or more distinct versions in the dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatePackage {
    pub name: String,
    pub versions: Vec<String>,
    pub package_ids: Vec<usize>,
}

/// A node in a cycle-safe forward dependency tree produced by [`PackageIndex::tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyTreeNode {
    pub package_id: usize,
    pub name: String,
    pub version: Option<String>,
    pub cycle: bool,
    pub truncated: bool,
    pub dependencies: Vec<DependencyTreeNode>,
}

/// A compact package reference in a reverse dependency chain produced by [`PackageIndex::why`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRef {
    pub package_id: usize,
    pub name: String,
    pub version: Option<String>,
}

/// A cycle-safe reverse dependency chain from a target package back to a root dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhyChain {
    pub target_id: usize,
    pub root_id: usize,
    pub path: Vec<PackageRef>,
}

fn is_updated(before: &PackageState, after: &PackageState) -> bool {
    after.local || before.resolution != after.resolution || before.realpath != after.realpath
}

/// Sort entries by key and deduplicate equal keys keeping the last value (matching `BTreeMap::from_iter`).
pub(crate) fn sort_dedup_last<K: Ord, V>(mut entries: Vec<(K, V)>) -> Vec<(K, V)> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if entries.len() > 1 {
        let mut write = 0;
        for read in 1..entries.len() {
            if entries[read].0 != entries[write].0 {
                write += 1;
            }
            if write != read {
                entries.swap(write, read);
            }
        }
        entries.truncate(write + 1);
    }
    entries
}

/// Single-pass sorted-merge diff over two pre-sorted, key-unique streams.
pub(crate) fn merge_diff<K: Ord, V, C>(
    before: impl IntoIterator<Item = (K, V)>,
    after: impl IntoIterator<Item = (K, V)>,
    updated_fn: impl Fn(&V, &V) -> bool,
    make: impl Fn(K, Option<V>, Option<V>) -> C,
) -> (Vec<C>, Vec<C>, Vec<C>) {
    let (mut b, mut a) = (before.into_iter().peekable(), after.into_iter().peekable());
    let (mut added, mut removed, mut updated) = (Vec::new(), Vec::new(), Vec::new());

    loop {
        match (b.peek(), a.peek()) {
            (Some((bk, _)), Some((ak, _))) => match bk.cmp(ak) {
                Ordering::Less => {
                    let (k, bv) = b.next().unwrap();
                    removed.push(make(k, Some(bv), None));
                }
                Ordering::Greater => {
                    let (k, av) = a.next().unwrap();
                    added.push(make(k, None, Some(av)));
                }
                Ordering::Equal => {
                    let (k, bv) = b.next().unwrap();
                    let (_, av) = a.next().unwrap();
                    if updated_fn(&bv, &av) {
                        updated.push(make(k, Some(bv), Some(av)));
                    }
                }
            },
            (Some(_), None) => {
                removed.extend(b.map(|(k, bv)| make(k, Some(bv), None)));
                break;
            }
            (None, Some(_)) => {
                added.extend(a.map(|(k, av)| make(k, None, Some(av))));
                break;
            }
            (None, None) => break,
        }
    }

    (added, removed, updated)
}

/// Compute the deterministic diff between two install states, resolving each location relative to `root`.
pub fn diff_state_with_root(root: &Path, before: &InstallState, after: &InstallState) -> StateDiff {
    let (added, removed, updated) = merge_diff(
        before.iter(),
        after.iter(),
        |b, a| is_updated(b, a),
        |loc, b, a| PackageChange {
            name: a.or(b).unwrap().name.clone(),
            path: root.join(loc),
            before: b.cloned(),
            after: a.cloned(),
        },
    );
    StateDiff {
        added,
        removed,
        updated,
    }
}

/// Compute the deterministic diff between two install states via a single-pass sorted merge.
pub fn diff_state(
    before: Vec<(String, PackageState)>,
    after: Vec<(String, PackageState)>,
) -> RawStateDiff {
    let (added, removed, updated) = merge_diff(
        sort_dedup_last(before),
        sort_dedup_last(after),
        is_updated,
        |location, before, after| RawPackageChange {
            location,
            name: after.as_ref().or(before.as_ref()).unwrap().name.clone(),
            before,
            after,
        },
    );
    RawStateDiff {
        added,
        removed,
        updated,
    }
}

/// Immutable, pre-sorted index of installed packages supporting O(1) lookup by name,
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
    pub fn from_state(state: InstallState) -> Self {
        Self::from_graph(InstallGraph {
            state,
            ..Default::default()
        })
    }

    /// Build a deterministic [`PackageIndex`] with forward/reverse edges and duplicate-version index.
    pub fn from_graph(graph: InstallGraph) -> Self {
        let mut entries: Vec<_> = graph.state.into_iter().collect();
        entries.sort_by(|(la, a), (lb, b)| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.realpath.cmp(&b.realpath))
                .then_with(|| la.cmp(lb))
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

        let mut duplicates = Vec::new();
        let mut offset = 0usize;
        for group in packages.chunk_by(|a, b| a.name == b.name) {
            let end = offset + group.len();
            if group.len() >= 2 {
                let versions: BTreeSet<&str> =
                    group.iter().filter_map(|p| p.version.as_deref()).collect();
                if versions.len() >= 2 {
                    duplicates.push(DuplicatePackage {
                        name: group[0].name.clone(),
                        versions: versions.into_iter().map(str::to_owned).collect(),
                        package_ids: (offset..end).collect(),
                    });
                }
            }
            offset = end;
        }

        let mut dependencies = vec![Vec::new(); count];
        let mut dependents = vec![Vec::new(); count];
        for (parent_loc, child_loc) in graph.edges {
            if let (Some(&p), Some(&c)) = (loc_to_id.get(&parent_loc), loc_to_id.get(&child_loc))
                && p != c
            {
                dependencies[p].push(c);
                dependents[c].push(p);
            }
        }
        for list in [&mut dependencies, &mut dependents] {
            for adj in list {
                adj.sort_unstable();
                adj.dedup();
            }
        }

        let mut root_dependencies: Vec<usize> = graph
            .root_dependencies
            .iter()
            .filter_map(|loc| loc_to_id.get(loc).copied())
            .collect();
        root_dependencies.sort_unstable();
        root_dependencies.dedup();

        Self {
            packages,
            by_name,
            dependencies,
            dependents,
            root_dependencies,
            duplicates,
        }
    }

    pub fn get_by_name(&self, name: &str) -> Option<&PackageState> {
        self.indices_by_name(name)
            .first()
            .map(|&idx| &self.packages[idx])
    }

    pub fn indices_by_name(&self, name: &str) -> &[usize] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn packages(&self) -> &[PackageState] {
        &self.packages
    }

    pub fn dependencies_of(&self, id: usize) -> &[usize] {
        self.dependencies.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn dependents_of(&self, id: usize) -> &[usize] {
        self.dependents.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn root_dependencies(&self) -> &[usize] {
        &self.root_dependencies
    }

    pub fn duplicates(&self) -> &[DuplicatePackage] {
        &self.duplicates
    }

    /// Build a cycle-safe forward dependency tree rooted at `root_id` up to `max_depth` hops.
    pub fn tree(&self, root_id: usize, max_depth: usize) -> Option<DependencyTreeNode> {
        (root_id < self.packages.len()).then(|| {
            let mut ancestors = vec![false; self.packages.len()];
            self.build_tree_node(root_id, 0, max_depth, &mut ancestors)
        })
    }

    fn build_tree_node(
        &self,
        id: usize,
        depth: usize,
        max_depth: usize,
        ancestors: &mut [bool],
    ) -> DependencyTreeNode {
        let pkg = &self.packages[id];
        let deps = self.dependencies_of(id);
        let cycle = ancestors[id];
        let truncated = !cycle && depth >= max_depth && !deps.is_empty();
        let dependencies = if cycle || depth >= max_depth {
            Vec::new()
        } else {
            ancestors[id] = true;
            let children = deps
                .iter()
                .map(|&d| self.build_tree_node(d, depth + 1, max_depth, ancestors))
                .collect();
            ancestors[id] = false;
            children
        };
        DependencyTreeNode {
            package_id: id,
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            cycle,
            truncated,
            dependencies,
        }
    }

    /// Trace cycle-safe shortest reverse dependency chains from `target_name` back to roots.
    pub fn why(&self, target_name: &str) -> Vec<WhyChain> {
        let target_ids = self.indices_by_name(target_name);
        if target_ids.is_empty() || self.root_dependencies.is_empty() {
            return Vec::new();
        }

        let count = self.packages.len();
        let mut chains = Vec::new();

        for &target_id in target_ids {
            let mut visited = vec![false; count];
            let mut prev = vec![None; count];
            let mut queue = VecDeque::from([target_id]);
            visited[target_id] = true;

            while let Some(curr) = queue.pop_front() {
                if self.root_dependencies.binary_search(&curr).is_ok() {
                    let mut path = Vec::new();
                    let mut cur = Some(curr);
                    while let Some(id) = cur {
                        let pkg = &self.packages[id];
                        path.push(PackageRef {
                            package_id: id,
                            name: pkg.name.clone(),
                            version: pkg.version.clone(),
                        });
                        cur = prev[id];
                    }
                    path.reverse();
                    chains.push(WhyChain {
                        target_id,
                        root_id: curr,
                        path,
                    });
                }

                for &dep in self.dependents_of(curr) {
                    if !visited[dep] {
                        visited[dep] = true;
                        prev[dep] = Some(curr);
                        queue.push_back(dep);
                    }
                }
            }
        }

        chains
    }
}
