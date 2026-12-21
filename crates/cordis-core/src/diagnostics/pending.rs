use super::suggestions::{
    DEFAULT_MAX_SUGGESTION_DISTANCE, LevenshteinBufs, PendingDiagnostic,
    find_closest_services_with_bufs,
};
use crate::component::ComponentRegistryInner;
use crate::context::RealmId;
use crate::fiber::Fiber;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Precomputed per-batch index over pending fibers for O(1) provider lookups during cycle detection.
struct PendingProviderIndex {
    fibers: Vec<Fiber>,
    names: Vec<String>,
    missing_by_idx: Vec<Vec<String>>,
    /// Maps `(Option<RealmId>, service_name)` to sorted pending fiber indices (ascending `Fiber::id`).
    by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>>,
    /// Maps lowercased `runtime.name()` to sorted pending fiber indices (ascending `Fiber::id`).
    by_lower_name: HashMap<String, Vec<usize>>,
}

impl PendingProviderIndex {
    fn build(pending: Vec<(Fiber, Vec<String>)>) -> Self {
        let count = pending.len();
        let mut fibers = Vec::with_capacity(count);
        let mut names = Vec::with_capacity(count);
        let mut missing_by_idx = Vec::with_capacity(count);
        let mut by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>> =
            HashMap::new();
        let mut by_lower_name: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, (fiber, missing)) in pending.into_iter().enumerate() {
            let base_scope = fiber.base_scope();
            let root = fiber.root_state();

            // Index live provisions under a single read lock.
            for (svc_name, realm) in fiber.live_provisions() {
                let list = by_realm_service
                    .entry(Some(realm))
                    .or_default()
                    .entry(svc_name)
                    .or_default();
                if list.last() != Some(&idx) {
                    list.push(idx);
                }
            }

            // Index declared `runtime.provide()` entries and lowercased `runtime.name()`.
            if let Some(runtime) = fiber.runtime() {
                for svc_name in runtime.provide() {
                    let realm = base_scope.realm_of(root, svc_name);
                    let list = by_realm_service
                        .entry(realm)
                        .or_default()
                        .entry(svc_name.clone())
                        .or_default();
                    if list.last() != Some(&idx) {
                        list.push(idx);
                    }
                }
                if let Some(rt_name) = runtime.name() {
                    let lower = rt_name.to_lowercase();
                    let list = by_lower_name.entry(lower).or_default();
                    if list.last() != Some(&idx) {
                        list.push(idx);
                    }
                }
            }

            names.push(fiber.name());
            fibers.push(fiber);
            missing_by_idx.push(missing);
        }

        Self {
            fibers,
            names,
            missing_by_idx,
            by_realm_service,
            by_lower_name,
        }
    }

    /// Returns candidate pending fiber indices in deterministic ascending `Fiber::id` order
    /// for `service_name` visible in `consumer_idx`'s isolation realm.
    fn candidates_for(&self, consumer_idx: usize, service_name: &str, out: &mut Vec<usize>) {
        out.clear();
        let consumer = &self.fibers[consumer_idx];
        let consumer_realm = consumer
            .base_scope()
            .realm_of(consumer.root_state(), service_name);
        let exact: &[usize] = self
            .by_realm_service
            .get(&consumer_realm)
            .and_then(|map| map.get(service_name))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let lower = service_name.to_lowercase();
        let by_name: &[usize] = self
            .by_lower_name
            .get(&lower)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if by_name.is_empty() {
            out.extend_from_slice(exact);
            return;
        }

        // Merge two sorted slices while filtering `by_name` by matching isolation realm.
        let mut i = 0;
        let mut j = 0;
        while i < exact.len() && j < by_name.len() {
            let a = exact[i];
            let b = by_name[j];
            if a < b {
                out.push(a);
                i += 1;
            } else if b < a {
                let candidate = &self.fibers[b];
                if candidate
                    .base_scope()
                    .realm_of(candidate.root_state(), service_name)
                    == consumer_realm
                {
                    out.push(b);
                }
                j += 1;
            } else {
                out.push(a);
                i += 1;
                j += 1;
            }
        }
        if i < exact.len() {
            out.extend_from_slice(&exact[i..]);
        }
        while j < by_name.len() {
            let b = by_name[j];
            let candidate = &self.fibers[b];
            if candidate
                .base_scope()
                .realm_of(candidate.root_state(), service_name)
                == consumer_realm
            {
                out.push(b);
            }
            j += 1;
        }
    }
}

struct CycleMemo {
    known_acyclic: Vec<bool>,
    /// Memoized cycle chain ONLY for nodes strictly outside the cycle they lead into
    /// (never for nodes sitting on the cycle itself, so each cycle node reports its own
    /// rotated chain).
    external_cycle: Vec<Option<Vec<String>>>,
}

impl CycleMemo {
    fn new(len: usize) -> Self {
        Self {
            known_acyclic: vec![false; len],
            external_cycle: vec![None; len],
        }
    }
}

/// Detect a circular dependency chain reachable from `start_idx` among pending fibers
/// within matching isolation realms using `PendingProviderIndex` and shared memoization,
/// without mutating any fiber state.
fn detect_dependency_cycle(
    start_idx: usize,
    index: &PendingProviderIndex,
    memo: &mut CycleMemo,
) -> Option<Vec<String>> {
    if memo.known_acyclic[start_idx] {
        return None;
    }
    if let Some(cached) = &memo.external_cycle[start_idx] {
        return Some(cached.clone());
    }

    let mut path: Vec<usize> = vec![start_idx];
    let mut path_index: HashMap<usize, usize> = HashMap::new();
    path_index.insert(start_idx, 0);

    // Returns `Some((cycle_start_depth, chain))` where `cycle_start_depth` is the depth in `path`
    // at which the cycle begins (or `usize::MAX` if found via an external memoized cycle).
    fn dfs(
        current: usize,
        depth: usize,
        index: &PendingProviderIndex,
        path: &mut Vec<usize>,
        path_index: &mut HashMap<usize, usize>,
        memo: &mut CycleMemo,
    ) -> Option<(usize, Vec<String>)> {
        let missing = &index.missing_by_idx[current];
        if missing.is_empty() {
            memo.known_acyclic[current] = true;
            return None;
        }

        let mut candidates = Vec::new();
        for service_name in missing {
            index.candidates_for(current, service_name, &mut candidates);
            for &cand in &candidates {
                if let Some(&existing_depth) = path_index.get(&cand) {
                    let chain: Vec<String> = path[existing_depth..]
                        .iter()
                        .copied()
                        .chain(std::iter::once(cand))
                        .map(|i| index.names[i].clone())
                        .collect();
                    return Some((existing_depth, chain));
                }
                if memo.known_acyclic[cand] {
                    continue;
                }
                if let Some(cached) = &memo.external_cycle[cand] {
                    return Some((usize::MAX, cached.clone()));
                }

                let next_depth = path.len();
                path_index.insert(cand, next_depth);
                path.push(cand);
                if let Some((cycle_start_depth, chain)) =
                    dfs(cand, next_depth, index, path, path_index, memo)
                {
                    path.pop();
                    path_index.remove(&cand);
                    // Only memoize `current` if it sits strictly outside the cycle itself.
                    if depth < cycle_start_depth {
                        memo.external_cycle[current] = Some(chain.clone());
                    }
                    return Some((cycle_start_depth, chain));
                }
                path.pop();
                path_index.remove(&cand);
            }
        }

        memo.known_acyclic[current] = true;
        None
    }

    let found = dfs(start_idx, 0, index, &mut path, &mut path_index, memo);
    found.map(|(cycle_start_depth, chain)| {
        if 0 < cycle_start_depth {
            memo.external_cycle[start_idx] = Some(chain.clone());
        }
        chain
    })
}

fn collect_pending_state(registry: &ComponentRegistryInner) -> Vec<(Fiber, Vec<String>)> {
    let mut pending = Vec::new();
    for runtime in registry.runtimes_snapshot() {
        for fiber in runtime.fibers() {
            if let Some(missing) = fiber.pending_missing() {
                pending.push((fiber, missing));
            }
        }
    }
    pending.sort_by_key(|(fiber, _)| fiber.id());
    pending
}

#[inline]
fn realm_cache_key(fiber: &Fiber) -> usize {
    let isolate_named = fiber.base_scope().isolate_named();
    if isolate_named.is_empty() {
        0
    } else {
        std::sync::Arc::as_ptr(isolate_named) as usize
    }
}

struct SuggestionBatchCache<'a> {
    snapshot: &'a [(String, RealmId)],
    realm_services: HashMap<usize, Vec<&'a str>>,
    suggestions: HashMap<(usize, String), Vec<String>>,
    bufs: LevenshteinBufs,
}

impl<'a> SuggestionBatchCache<'a> {
    fn new(snapshot: &'a [(String, RealmId)]) -> Self {
        Self {
            snapshot,
            realm_services: HashMap::new(),
            suggestions: HashMap::new(),
            bufs: LevenshteinBufs::default(),
        }
    }

    fn suggestions_for(
        &mut self,
        fiber: &Fiber,
        missing: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        if missing.is_empty() || self.snapshot.is_empty() {
            return BTreeMap::new();
        }
        let key = realm_cache_key(fiber);
        if !self.realm_services.contains_key(&key) {
            let base_scope = fiber.base_scope();
            let root = fiber.root_state();
            let mut names: BTreeSet<&'a str> = BTreeSet::new();
            for (name, isolate) in self.snapshot {
                if base_scope.realm_of(root, name) == Some(*isolate) {
                    names.insert(name.as_str());
                }
            }
            self.realm_services.insert(key, names.into_iter().collect());
        }

        let mut out = BTreeMap::new();
        for token in missing {
            let cache_key = (key, token.clone());
            let matches = if let Some(cached) = self.suggestions.get(&cache_key) {
                cached.clone()
            } else {
                let candidates = self
                    .realm_services
                    .get(&key)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let computed = find_closest_services_with_bufs(
                    token,
                    candidates.iter().copied(),
                    DEFAULT_MAX_SUGGESTION_DISTANCE,
                    &mut self.bufs,
                );
                self.suggestions.insert(cache_key, computed.clone());
                computed
            };
            if !matches.is_empty() {
                out.insert(token.clone(), matches);
            }
        }
        out
    }
}

/// Collect structured diagnostics for every fiber currently in [`crate::FiberState::Pending`]
/// across `registry`. Purely read-only.
pub(crate) fn collect_pending_diagnostics(
    registry: &ComponentRegistryInner,
) -> Vec<PendingDiagnostic> {
    let pending = collect_pending_state(registry);
    if pending.is_empty() {
        return Vec::new();
    }
    let snapshot = pending[0].0.registered_services_snapshot();
    let index = PendingProviderIndex::build(pending);
    let mut memo = CycleMemo::new(index.fibers.len());
    let mut suggestion_cache = SuggestionBatchCache::new(&snapshot);

    (0..index.fibers.len())
        .map(|idx| {
            let fiber = &index.fibers[idx];
            let missing = index.missing_by_idx[idx].clone();
            let suggestions = suggestion_cache.suggestions_for(fiber, &missing);
            let cycle = detect_dependency_cycle(idx, &index, &mut memo);
            PendingDiagnostic {
                fiber_id: fiber.id(),
                name: index.names[idx].clone(),
                missing,
                suggestions,
                cycle,
            }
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
    let mut pending = collect_pending_state(registry);
    let target_id = fiber.id();
    let start_idx = match pending.binary_search_by_key(&target_id, |(f, _)| f.id()) {
        Ok(idx) => idx,
        Err(pos) => {
            pending.insert(pos, (fiber.clone(), missing));
            pos
        }
    };
    let snapshot = fiber.registered_services_snapshot();
    let index = PendingProviderIndex::build(pending);
    let mut memo = CycleMemo::new(index.fibers.len());
    let mut suggestion_cache = SuggestionBatchCache::new(&snapshot);

    let effective_missing = index.missing_by_idx[start_idx].clone();
    let suggestions =
        suggestion_cache.suggestions_for(&index.fibers[start_idx], &effective_missing);
    let cycle = detect_dependency_cycle(start_idx, &index, &mut memo);
    Some(PendingDiagnostic {
        fiber_id: target_id,
        name: index.names[start_idx].clone(),
        missing: effective_missing,
        suggestions,
        cycle,
    })
}
