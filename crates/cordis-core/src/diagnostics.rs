//! Dependency graph snapshots, Levenshtein service suggestions, and pending diagnostics.

use crate::component::ComponentRegistryInner;
use crate::context::RealmId;
use crate::fiber::{Fiber, FiberState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const DEFAULT_MAX_SUGGESTION_DISTANCE: usize = 2;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDiagnostic {
    pub fiber_id: u64,
    pub name: String,
    pub missing: Vec<String>,
    pub suggestions: BTreeMap<String, Vec<String>>,
    pub cycle: Option<Vec<String>>,
}

pub fn format_utc(unix_millis: u64) -> String {
    let z = (unix_millis / 86_400_000) as i64 + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        (doy - (153 * mp + 2) / 5 + 1) as u32,
        (if mp < 10 { mp + 3 } else { mp - 9 }) as u32,
    );
    let (y, rem) = (
        yoe + era * 400 + i64::from(m <= 2),
        unix_millis % 86_400_000,
    );
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        (rem / 60_000) % 60,
        (rem / 1_000) % 60,
        rem % 1_000
    )
}

pub fn levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    if max_distance == 0 {
        return 1;
    }
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > max_distance {
        return max_distance.saturating_add(1);
    }
    let (mut prev, mut curr): (Vec<usize>, Vec<usize>) =
        ((0..=b.len()).collect(), vec![0; b.len() + 1]);
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, cb) in b.iter().enumerate() {
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + usize::from(ca != cb));
            row_min = row_min.min(curr[j + 1]);
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

pub fn find_closest_services<I: IntoIterator<Item = S>, S: AsRef<str>>(
    missing: &str,
    candidates: I,
    max_distance: usize,
) -> Vec<String> {
    let (mut seen, mut matches) = (HashSet::new(), Vec::new());
    for item in candidates {
        let c = item.as_ref();
        if c != missing && seen.insert(c.to_owned()) {
            let d = levenshtein(missing, c, max_distance);
            if d <= max_distance {
                matches.push((c.to_owned(), d));
            }
        }
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    matches.into_iter().map(|(n, _)| n).collect()
}

pub fn format_pending_details(
    missing: &[String],
    suggestions: Option<&BTreeMap<String, Vec<String>>>,
    cycle: Option<&[String]>,
) -> String {
    let missing_part = missing
        .iter()
        .map(|tok| match suggestions.and_then(|m| m.get(tok)) {
            Some(h) if !h.is_empty() => format!(
                "{tok} (did you mean {}?)",
                h.iter()
                    .map(|n| format!("\"{n}\""))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
            _ => tok.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    match cycle {
        Some(c) if !c.is_empty() => format!(
            "missing {missing_part}; dependency cycle: {}",
            c.join(" -> ")
        ),
        _ => format!("missing {missing_part}"),
    }
}

type CycleIdx<'a> = (
    &'a [(Fiber, Vec<String>)],
    &'a [String],
    &'a HashMap<(Option<RealmId>, String), Vec<usize>>,
    &'a HashMap<String, Vec<usize>>,
);

fn find_cycle(
    cur: usize,
    ctx: CycleIdx<'_>,
    path: &mut Vec<usize>,
    visited: &mut HashSet<usize>,
) -> Option<Vec<String>> {
    let (pending, names, by_realm, by_name) = ctx;
    let base = pending[cur].0.base_scope();
    for svc in &pending[cur].1 {
        let realm = base.realm_of(svc);
        let mut cands = by_realm
            .get(&(realm, svc.clone()))
            .cloned()
            .unwrap_or_default();
        if let Some(named) = by_name.get(&svc.to_lowercase()) {
            for &b in named {
                if pending[b].0.base_scope().realm_of(svc) == realm && !cands.contains(&b) {
                    cands.push(b);
                }
            }
        }
        for cand in cands {
            if let Some(pos) = path.iter().position(|&x| x == cand) {
                return Some(
                    path[pos..]
                        .iter()
                        .copied()
                        .chain([cand])
                        .map(|i| names[i].clone())
                        .collect(),
                );
            }
            if visited.insert(cand) {
                path.push(cand);
                if let Some(c) = find_cycle(cand, ctx, path, visited) {
                    return Some(c);
                }
                path.pop();
            }
        }
    }
    None
}

fn build_diagnostics(
    pending: Vec<(Fiber, Vec<String>)>,
    target: Option<usize>,
) -> Vec<PendingDiagnostic> {
    if pending.is_empty() {
        return Vec::new();
    }
    let snapshot = pending[0].0.registered_services_snapshot();
    let names: Vec<String> = pending.iter().map(|(f, _)| f.name()).collect();
    let (mut by_realm, mut by_name): (HashMap<_, Vec<usize>>, HashMap<_, Vec<usize>>) =
        (HashMap::new(), HashMap::new());
    for (idx, (fiber, _)) in pending.iter().enumerate() {
        let base = fiber.base_scope();
        for (svc, realm) in fiber.live_provisions() {
            by_realm.entry((Some(realm), svc)).or_default().push(idx);
        }
        if let Some(rt) = fiber.runtime() {
            for svc in rt.provide() {
                by_realm
                    .entry((base.realm_of(svc), svc.clone()))
                    .or_default()
                    .push(idx);
            }
            if let Some(n) = rt.name() {
                by_name.entry(n.to_lowercase()).or_default().push(idx);
            }
        }
    }
    let build_one = |idx: usize| {
        let (fiber, missing) = &pending[idx];
        let base = fiber.base_scope();
        let visible: BTreeSet<&str> = snapshot
            .iter()
            .filter(|(n, r)| base.realm_of(n) == Some(*r))
            .map(|(n, _)| n.as_str())
            .collect();
        let mut suggestions = BTreeMap::new();
        for tok in missing {
            let hints = find_closest_services(
                tok,
                visible.iter().copied(),
                DEFAULT_MAX_SUGGESTION_DISTANCE,
            );
            if !hints.is_empty() {
                suggestions.insert(tok.clone(), hints);
            }
        }
        let (mut path, mut visited) = (vec![idx], HashSet::from([idx]));
        PendingDiagnostic {
            fiber_id: fiber.id(),
            name: names[idx].clone(),
            missing: missing.clone(),
            suggestions,
            cycle: find_cycle(
                idx,
                (&pending, &names, &by_realm, &by_name),
                &mut path,
                &mut visited,
            ),
        }
    };
    match target {
        Some(idx) => vec![build_one(idx)],
        None => (0..pending.len()).map(build_one).collect(),
    }
}

fn collect_pending_state(registry: &ComponentRegistryInner) -> Vec<(Fiber, Vec<String>)> {
    let mut pending: Vec<_> = registry
        .runtimes_snapshot()
        .into_iter()
        .flat_map(|rt| rt.fibers())
        .filter_map(|f| f.pending_missing().map(|m| (f, m)))
        .collect();
    pending.sort_by_key(|(f, _)| f.id());
    pending
}

methods! {
    pub(crate) fn collect_pending_diagnostics(registry: &ComponentRegistryInner) -> Vec<PendingDiagnostic> => build_diagnostics(collect_pending_state(registry), None);
}

pub(crate) fn collect_pending_diagnostic(
    registry: &ComponentRegistryInner,
    fiber: &Fiber,
) -> Option<PendingDiagnostic> {
    let missing = fiber.pending_missing()?;
    let mut pending = collect_pending_state(registry);
    let idx = match pending.binary_search_by_key(&fiber.id(), |(f, _)| f.id()) {
        Ok(i) => i,
        Err(pos) => {
            pending.insert(pos, (fiber.clone(), missing));
            pos
        }
    };
    build_diagnostics(pending, Some(idx)).into_iter().next()
}
