//! Dependency graph snapshots and closest-service name suggestions.

use crate::context::RealmId;
use crate::fiber::FiberState;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphNode {
    pub fiber_id: u64,
    pub name: String,
    pub state: FiberState,
    pub realms: Vec<RealmId>,
    pub declared_provides: Vec<String>,
    pub live_provides: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphEdge {
    pub from_fiber_id: u64,
    pub to_fiber_id: Option<u64>,
    pub service: String,
    pub realm_id: RealmId,
    pub resolved: bool,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphSnapshot {
    pub nodes: Vec<DependencyGraphNode>,
    pub edges: Vec<DependencyGraphEdge>,
}

pub fn find_closest_services<I: IntoIterator<Item = S>, S: AsRef<str>>(
    missing: &str,
    candidates: I,
    max_distance: usize,
) -> Vec<String> {
    let target: Vec<char> = missing.chars().collect();
    let (mut seen, mut matches) = (HashSet::new(), Vec::new());
    for item in candidates {
        let c = item.as_ref();
        if c == missing || !seen.insert(c.to_owned()) || max_distance == 0 {
            continue;
        }
        let b: Vec<char> = c.chars().collect();
        if target.len().abs_diff(b.len()) > max_distance {
            continue;
        }
        let (mut prev, mut curr): (Vec<usize>, Vec<usize>) =
            ((0..=b.len()).collect(), vec![0; b.len() + 1]);
        let mut exceeded = false;
        for (i, ca) in target.iter().enumerate() {
            curr[0] = i + 1;
            let mut row_min = curr[0];
            for (j, cb) in b.iter().enumerate() {
                curr[j + 1] = (prev[j + 1] + 1)
                    .min(curr[j] + 1)
                    .min(prev[j] + usize::from(ca != cb));
                row_min = row_min.min(curr[j + 1]);
            }
            if row_min > max_distance {
                exceeded = true;
                break;
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        if !exceeded && prev[b.len()] <= max_distance {
            matches.push((c.to_owned(), prev[b.len()]));
        }
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    matches.into_iter().map(|(n, _)| n).collect()
}
