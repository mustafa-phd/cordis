use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

pub type InstallState = BTreeMap<String, PackageState>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageState {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallGraph {
    pub state: InstallState,
    pub root_dependencies: Vec<String>,
    pub edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIndex {
    packages: Vec<PackageState>,
    by_name: HashMap<String, Vec<usize>>,
    dependencies: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
    root_dependencies: Vec<usize>,
}

impl PackageIndex {
    pub fn from_state(state: InstallState) -> Self {
        Self::from_graph(InstallGraph {
            state,
            ..Default::default()
        })
    }

    pub fn from_graph(graph: InstallGraph) -> Self {
        let mut entries: Vec<_> = graph.state.into_iter().collect();
        entries.sort_by(|(la, a), (lb, b)| {
            (&a.name, &a.realpath, la).cmp(&(&b.name, &b.realpath, lb))
        });

        let n = entries.len();
        let mut packages = Vec::with_capacity(n);
        let (mut by_name, mut loc_to_id) = (
            HashMap::<String, Vec<usize>>::with_capacity(n),
            HashMap::with_capacity(n),
        );
        for (idx, (loc, pkg)) in entries.into_iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_default().push(idx);
            loc_to_id.insert(loc, idx);
            packages.push(pkg);
        }

        let (mut dependencies, mut dependents) = (vec![Vec::new(); n], vec![Vec::new(); n]);
        for (p_loc, c_loc) in graph.edges {
            if let (Some(&p), Some(&c)) = (loc_to_id.get(&p_loc), loc_to_id.get(&c_loc))
                && p != c
            {
                dependencies[p].push(c);
                dependents[c].push(p);
            }
        }
        for adj in dependencies.iter_mut().chain(dependents.iter_mut()) {
            adj.sort_unstable();
            adj.dedup();
        }
        let mut root_dependencies: Vec<_> = graph
            .root_dependencies
            .iter()
            .filter_map(|l| loc_to_id.get(l).copied())
            .collect();
        root_dependencies.sort_unstable();
        root_dependencies.dedup();
        Self {
            packages,
            by_name,
            dependencies,
            dependents,
            root_dependencies,
        }
    }

    pub fn get_by_name(&self, name: &str) -> Option<&PackageState> {
        self.indices_by_name(name)
            .first()
            .map(|&i| &self.packages[i])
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
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        let (val, rest) = postcard::take_from_bytes(bytes)?;
        if !rest.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok(val)
    }
}
