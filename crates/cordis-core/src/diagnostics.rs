use crate::component::ComponentRegistryInner;
use crate::fiber::Fiber;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Default maximum Levenshtein edit distance for service typo suggestions.
pub const DEFAULT_MAX_SUGGESTION_DISTANCE: usize = 2;

/// Structured diagnostic record for a fiber currently in [`crate::FiberState::Pending`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDiagnostic {
    /// Unique identifier of the pending fiber (`fiber.id()`).
    pub fiber_id: u64,
    /// Display name of the component (`fiber.name()`).
    pub name: String,
    /// Required service tokens currently unavailable in the fiber's isolation realm.
    pub missing: Vec<String>,
    /// Closest registered service names (within edit distance 2) for each missing token with matches.
    pub suggestions: BTreeMap<String, Vec<String>>,
    /// Detected circular dependency chain across blocked components, if any.
    pub cycle: Option<Vec<String>>,
}

/// Compute the Levenshtein edit distance between `a` and `b`, stopping early
/// and returning `max_distance.saturating_add(1)` once the distance is guaranteed
/// to exceed `max_distance`.
pub fn levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m.abs_diff(n) > max_distance {
        return max_distance.saturating_add(1);
    }
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr: Vec<usize> = vec![0; n + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let val = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            curr[j + 1] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

/// Find candidate service names within `max_distance` edits of `missing`,
/// excluding exact self-matches and sorted by ascending edit distance then lexicographically.
pub fn find_closest_services<I, S>(missing: &str, candidates: I, max_distance: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let unique_candidates: BTreeSet<String> = candidates
        .into_iter()
        .map(|s| s.as_ref().to_owned())
        .collect();
    let mut matches: Vec<(String, usize)> = Vec::new();
    for candidate in unique_candidates {
        if candidate == missing {
            continue;
        }
        let distance = levenshtein(missing, &candidate, max_distance);
        if distance <= max_distance {
            matches.push((candidate, distance));
        }
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    matches.into_iter().map(|(name, _)| name).collect()
}

/// Format missing service tokens along with inline typo suggestions and an optional cycle chain.
pub fn format_pending_details(
    missing: &[String],
    suggestions: Option<&BTreeMap<String, Vec<String>>>,
    cycle: Option<&[String]>,
) -> String {
    let missing_part = missing
        .iter()
        .map(|token| {
            let hints = suggestions.and_then(|map| map.get(token));
            match hints {
                Some(hints) if !hints.is_empty() => {
                    let formatted = hints
                        .iter()
                        .map(|name| format!("\"{name}\""))
                        .collect::<Vec<_>>()
                        .join(" or ");
                    format!("{token} (did you mean {formatted}?)")
                }
                _ => token.clone(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ");

    match cycle {
        Some(chain) if !chain.is_empty() => {
            format!(
                "missing {missing_part}; dependency cycle: {}",
                chain.join(" -> ")
            )
        }
        _ => format!("missing {missing_part}"),
    }
}

/// Determine whether `provider` can provide `service_name` in `consumer`'s isolation realm.
/// Checks live fiber provisions first, then explicit `runtime.provide()`, then `runtime.name()`
/// (exact or case-insensitive, matching Cordis service naming conventions).
fn can_provide_in_realm(consumer: &Fiber, provider: &Fiber, service_name: &str) -> bool {
    let consumer_realm = consumer.ctx().realm_of(service_name);

    // 1. Live provisions already registered by the provider fiber.
    if provider.has_provision_in_realm(service_name, consumer_realm) {
        return true;
    }

    // 2. Declared provisions or component name on the provider's runtime.
    let Some(runtime) = provider.runtime() else {
        return false;
    };

    let provider_realm = provider.ctx().realm_of(service_name);
    if consumer_realm != provider_realm {
        return false;
    }

    if runtime.provide().iter().any(|p| p == service_name) {
        return true;
    }

    if let Some(name) = runtime.name() {
        if name == service_name
            || name.eq_ignore_ascii_case(service_name)
            || name.to_lowercase() == service_name.to_lowercase()
        {
            return true;
        }
    }

    false
}

/// Detect a circular dependency chain reachable from `start` among pending fibers
/// within matching isolation realms, without mutating any fiber state.
fn detect_dependency_cycle(
    start: &Fiber,
    pending_fibers: &[Fiber],
    missing_by_fiber: &HashMap<u64, Vec<String>>,
) -> Option<Vec<String>> {
    let mut path: Vec<Fiber> = vec![start.clone()];
    let mut path_index: HashMap<u64, usize> = HashMap::new();
    path_index.insert(start.id(), 0);
    let mut visited: HashSet<u64> = HashSet::new();

    fn dfs(
        current: &Fiber,
        pending_fibers: &[Fiber],
        missing_by_fiber: &HashMap<u64, Vec<String>>,
        path: &mut Vec<Fiber>,
        path_index: &mut HashMap<u64, usize>,
        visited: &mut HashSet<u64>,
    ) -> Option<Vec<String>> {
        let missing = missing_by_fiber.get(&current.id())?;
        if missing.is_empty() {
            return None;
        }

        for service_name in missing {
            for candidate in pending_fibers {
                if !can_provide_in_realm(current, candidate, service_name) {
                    continue;
                }
                if let Some(&existing_index) = path_index.get(&candidate.id()) {
                    let chain = path[existing_index..]
                        .iter()
                        .chain(std::iter::once(candidate))
                        .map(Fiber::name)
                        .collect();
                    return Some(chain);
                }
                if visited.contains(&candidate.id()) {
                    continue;
                }
                path_index.insert(candidate.id(), path.len());
                path.push(candidate.clone());
                if let Some(found) = dfs(
                    candidate,
                    pending_fibers,
                    missing_by_fiber,
                    path,
                    path_index,
                    visited,
                ) {
                    return Some(found);
                }
                path.pop();
                path_index.remove(&candidate.id());
            }
        }

        visited.insert(current.id());
        None
    }

    dfs(
        start,
        pending_fibers,
        missing_by_fiber,
        &mut path,
        &mut path_index,
        &mut visited,
    )
}

fn collect_pending_state(
    registry: &ComponentRegistryInner,
) -> (Vec<Fiber>, HashMap<u64, Vec<String>>) {
    let mut pending_fibers = Vec::new();
    let mut missing_by_fiber = HashMap::new();
    for runtime in registry.runtimes_snapshot() {
        for fiber in runtime.fibers() {
            if let Some(missing) = fiber.pending_missing() {
                missing_by_fiber.insert(fiber.id(), missing);
                pending_fibers.push(fiber);
            }
        }
    }
    pending_fibers.sort_by_key(Fiber::id);
    (pending_fibers, missing_by_fiber)
}

fn build_diagnostic(
    fiber: &Fiber,
    missing: Vec<String>,
    pending_fibers: &[Fiber],
    missing_by_fiber: &HashMap<u64, Vec<String>>,
) -> PendingDiagnostic {
    let registered = fiber.registered_services_in_realm();
    let mut suggestions = BTreeMap::new();
    for token in &missing {
        let matches = find_closest_services(token, &registered, DEFAULT_MAX_SUGGESTION_DISTANCE);
        if !matches.is_empty() {
            suggestions.insert(token.clone(), matches);
        }
    }
    let cycle = detect_dependency_cycle(fiber, pending_fibers, missing_by_fiber);
    PendingDiagnostic {
        fiber_id: fiber.id(),
        name: fiber.name(),
        missing,
        suggestions,
        cycle,
    }
}

/// Collect structured diagnostics for every fiber currently in [`crate::FiberState::Pending`]
/// across `registry`. Purely read-only.
pub(crate) fn collect_pending_diagnostics(
    registry: &ComponentRegistryInner,
) -> Vec<PendingDiagnostic> {
    let (pending_fibers, missing_by_fiber) = collect_pending_state(registry);
    pending_fibers
        .iter()
        .map(|fiber| {
            let missing = missing_by_fiber
                .get(&fiber.id())
                .cloned()
                .unwrap_or_default();
            build_diagnostic(fiber, missing, &pending_fibers, &missing_by_fiber)
        })
        .collect()
}

/// Collect a structured diagnostic for a single fiber if it is currently in
/// [`crate::FiberState::Pending`]. Purely read-only.
pub(crate) fn collect_pending_diagnostic(
    registry: &ComponentRegistryInner,
    fiber: &Fiber,
) -> Option<PendingDiagnostic> {
    let missing = fiber.pending_missing()?;
    let (mut pending_fibers, mut missing_by_fiber) = collect_pending_state(registry);
    if let std::collections::hash_map::Entry::Vacant(entry) = missing_by_fiber.entry(fiber.id()) {
        entry.insert(missing.clone());
        pending_fibers.push(fiber.clone());
        pending_fibers.sort_by_key(Fiber::id);
    }
    let effective_missing = missing_by_fiber
        .get(&fiber.id())
        .cloned()
        .unwrap_or(missing);
    Some(build_diagnostic(
        fiber,
        effective_missing,
        &pending_fibers,
        &missing_by_fiber,
    ))
}
