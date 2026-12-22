//! Source locations, monotonic timestamps, dependency graph snapshots, and pending diagnostics.

use crate::component::ComponentRegistryInner;
use crate::context::RealmId;
use crate::fiber::{Fiber, FiberState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TIMESTAMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static CLOCK_ANCHOR: std::sync::OnceLock<(std::time::Instant, std::time::Duration)> =
    std::sync::OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place(&'static std::panic::Location<'static>);

impl Place {
    #[track_caller]
    #[inline]
    pub fn caller() -> Self {
        Self(std::panic::Location::caller())
    }

    #[inline]
    pub fn file(self) -> &'static str {
        self.0.file()
    }

    #[inline]
    pub fn line(self) -> u32 {
        self.0.line()
    }

    #[inline]
    pub fn column(self) -> u32 {
        self.0.column()
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.0.file(), self.0.line(), self.0.column())
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Timestamp {
    pub seq: u64,
    pub uptime_nanos: u64,
    pub unix_secs: u64,
    pub unix_nanos: u32,
}

impl Timestamp {
    pub fn now() -> Self {
        let seq = NEXT_TIMESTAMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let &(start, unix_base) = CLOCK_ANCHOR.get_or_init(|| {
                (
                    std::time::Instant::now(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default(),
                )
            });
            let elapsed = start.elapsed();
            let unix = unix_base.saturating_add(elapsed);
            Self {
                seq,
                uptime_nanos: u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
                unix_secs: unix.as_secs(),
                unix_nanos: unix.subsec_nanos(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        Self {
            seq,
            uptime_nanos: 0,
            unix_secs: 0,
            unix_nanos: 0,
        }
    }

    pub const fn from_unix(unix_secs: u64, unix_nanos: u32) -> Self {
        Self {
            seq: 0,
            uptime_nanos: 0,
            unix_secs,
            unix_nanos,
        }
    }

    #[inline]
    pub const fn unix_millis(self) -> u64 {
        self.unix_secs
            .saturating_mul(1_000)
            .saturating_add((self.unix_nanos / 1_000_000) as u64)
    }

    pub fn to_rfc3339(self) -> String {
        self.to_string()
    }
}

#[inline]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

pub fn format_utc(unix_millis: u64) -> String {
    let (year, month, day) = civil_from_days((unix_millis / 86_400_000) as i64);
    let rem = unix_millis % 86_400_000;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        (rem / 60_000) % 60,
        (rem / 1_000) % 60,
        rem % 1_000,
    )
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = civil_from_days((self.unix_secs / 86_400) as i64);
        let rem = self.unix_secs % 86_400;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60,
            self.unix_nanos
        )
    }
}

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

pub const DEFAULT_MAX_SUGGESTION_DISTANCE: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDiagnostic {
    pub fiber_id: u64,
    pub name: String,
    pub missing: Vec<String>,
    pub suggestions: BTreeMap<String, Vec<String>>,
    pub cycle: Option<Vec<String>>,
}

#[derive(Default)]
struct LevenshteinBufs {
    prev: Vec<usize>,
    curr: Vec<usize>,
    a_chars: Vec<char>,
    b_chars: Vec<char>,
}

fn levenshtein_slices<T: PartialEq>(
    a: &[T],
    b: &[T],
    max_distance: usize,
    prev: &mut Vec<usize>,
    curr: &mut Vec<usize>,
) -> usize {
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > max_distance {
        return max_distance.saturating_add(1);
    }
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    prev.clear();
    prev.extend(0..=n);
    curr.resize(n + 1, 0);
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, cb) in b.iter().enumerate() {
            let val = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + usize::from(ca != cb));
            curr[j + 1] = val;
            row_min = row_min.min(val);
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(prev, curr);
    }
    prev[n]
}

fn levenshtein_with_bufs(
    a: &str,
    b: &str,
    max_distance: usize,
    bufs: &mut LevenshteinBufs,
) -> usize {
    if a == b {
        return 0;
    }
    if max_distance == 0 {
        return 1;
    }
    if a.len().abs_diff(b.len()) > max_distance.saturating_mul(4) {
        return max_distance.saturating_add(1);
    }
    if a.is_ascii() && b.is_ascii() {
        return levenshtein_slices(
            a.as_bytes(),
            b.as_bytes(),
            max_distance,
            &mut bufs.prev,
            &mut bufs.curr,
        );
    }
    bufs.a_chars.clear();
    bufs.a_chars.extend(a.chars());
    bufs.b_chars.clear();
    bufs.b_chars.extend(b.chars());
    levenshtein_slices(
        &bufs.a_chars,
        &bufs.b_chars,
        max_distance,
        &mut bufs.prev,
        &mut bufs.curr,
    )
}

pub fn levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    levenshtein_with_bufs(a, b, max_distance, &mut LevenshteinBufs::default())
}

pub fn find_closest_services<I, S>(missing: &str, candidates: I, max_distance: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<S> = candidates.into_iter().collect();
    find_closest_services_with_bufs(
        missing,
        items.iter().map(AsRef::as_ref),
        max_distance,
        &mut LevenshteinBufs::default(),
    )
}

fn find_closest_services_with_bufs<'a>(
    missing: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    max_distance: usize,
    bufs: &mut LevenshteinBufs,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut matches = Vec::new();
    let missing_ascii = missing.is_ascii();
    for c in candidates {
        if c == missing || !seen.insert(c) {
            continue;
        }
        if missing_ascii && c.is_ascii() && missing.len().abs_diff(c.len()) > max_distance {
            continue;
        }
        let d = levenshtein_with_bufs(missing, c, max_distance, bufs);
        if d <= max_distance {
            matches.push((c, d));
        }
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
    matches.into_iter().map(|(n, _)| n.to_owned()).collect()
}

pub fn format_pending_details(
    missing: &[String],
    suggestions: Option<&BTreeMap<String, Vec<String>>>,
    cycle: Option<&[String]>,
) -> String {
    let missing_part = missing
        .iter()
        .map(|token| match suggestions.and_then(|m| m.get(token)) {
            Some(hints) if !hints.is_empty() => {
                let fmt = hints
                    .iter()
                    .map(|n| format!("\"{n}\""))
                    .collect::<Vec<_>>()
                    .join(" or ");
                format!("{token} (did you mean {fmt}?)")
            }
            _ => token.clone(),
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

struct PendingProviderIndex {
    fibers: Vec<Fiber>,
    names: Vec<String>,
    missing_by_idx: Vec<Vec<String>>,
    by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>>,
    by_lower_name: HashMap<String, Vec<usize>>,
}

impl PendingProviderIndex {
    fn push_unique(list: &mut Vec<usize>, idx: usize) {
        if list.last() != Some(&idx) {
            list.push(idx);
        }
    }

    fn build(pending: Vec<(Fiber, Vec<String>)>) -> Self {
        let count = pending.len();
        let (mut fibers, mut names, mut missing_by_idx) = (
            Vec::with_capacity(count),
            Vec::with_capacity(count),
            Vec::with_capacity(count),
        );
        let mut by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>> =
            HashMap::new();
        let mut by_lower_name: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, (fiber, missing)) in pending.into_iter().enumerate() {
            let base_scope = fiber.base_scope();
            let root = fiber.root_state();
            for (svc_name, realm) in fiber.live_provisions() {
                Self::push_unique(
                    by_realm_service
                        .entry(Some(realm))
                        .or_default()
                        .entry(svc_name)
                        .or_default(),
                    idx,
                );
            }
            if let Some(runtime) = fiber.runtime() {
                for svc_name in runtime.provide() {
                    let realm = base_scope.realm_of(root, svc_name);
                    Self::push_unique(
                        by_realm_service
                            .entry(realm)
                            .or_default()
                            .entry(svc_name.clone())
                            .or_default(),
                        idx,
                    );
                }
                if let Some(rt_name) = runtime.name() {
                    Self::push_unique(
                        by_lower_name.entry(rt_name.to_lowercase()).or_default(),
                        idx,
                    );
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

    fn candidates_for(&self, consumer_idx: usize, service_name: &str, out: &mut Vec<usize>) {
        out.clear();
        let consumer = &self.fibers[consumer_idx];
        let consumer_realm = consumer
            .base_scope()
            .realm_of(consumer.root_state(), service_name);
        let exact = self
            .by_realm_service
            .get(&consumer_realm)
            .and_then(|m| m.get(service_name))
            .map_or(&[][..], Vec::as_slice);
        let by_name = self
            .by_lower_name
            .get(&service_name.to_lowercase())
            .map_or(&[][..], Vec::as_slice);
        if by_name.is_empty() {
            out.extend_from_slice(exact);
            return;
        }
        let realm_matches = |b: usize| {
            let c = &self.fibers[b];
            c.base_scope().realm_of(c.root_state(), service_name) == consumer_realm
        };
        let (mut i, mut j) = (0, 0);
        while i < exact.len() && j < by_name.len() {
            let (a, b) = (exact[i], by_name[j]);
            if a <= b {
                out.push(a);
                i += 1;
                if a == b {
                    j += 1;
                }
            } else {
                if realm_matches(b) {
                    out.push(b);
                }
                j += 1;
            }
        }
        out.extend_from_slice(&exact[i..]);
        for &b in &by_name[j..] {
            if realm_matches(b) {
                out.push(b);
            }
        }
    }
}

struct CycleMemo {
    known_acyclic: Vec<bool>,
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
    let mut path = vec![start_idx];
    let mut path_index = HashMap::from([(start_idx, 0)]);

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
                    let chain = path[existing_depth..]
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
                let res = dfs(cand, next_depth, index, path, path_index, memo);
                path.pop();
                path_index.remove(&cand);
                if let Some((cycle_start_depth, chain)) = res {
                    if depth < cycle_start_depth {
                        memo.external_cycle[current] = Some(chain.clone());
                    }
                    return Some((cycle_start_depth, chain));
                }
            }
        }
        memo.known_acyclic[current] = true;
        None
    }

    dfs(start_idx, 0, index, &mut path, &mut path_index, memo).map(|(cycle_start_depth, chain)| {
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
    pending.sort_by_key(|(f, _)| f.id());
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
        self.realm_services.entry(key).or_insert_with(|| {
            let base = fiber.base_scope();
            let root = fiber.root_state();
            let mut names = BTreeSet::new();
            for (name, isolate) in self.snapshot {
                if base.realm_of(root, name) == Some(*isolate) {
                    names.insert(name.as_str());
                }
            }
            names.into_iter().collect()
        });
        let mut out = BTreeMap::new();
        for token in missing {
            let cache_key = (key, token.clone());
            let matches = if let Some(cached) = self.suggestions.get(&cache_key) {
                cached.clone()
            } else {
                let candidates = self.realm_services.get(&key).map_or(&[][..], Vec::as_slice);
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

fn build_diagnostic(
    idx: usize,
    index: &PendingProviderIndex,
    memo: &mut CycleMemo,
    cache: &mut SuggestionBatchCache<'_>,
) -> PendingDiagnostic {
    let fiber = &index.fibers[idx];
    let missing = index.missing_by_idx[idx].clone();
    let suggestions = cache.suggestions_for(fiber, &missing);
    let cycle = detect_dependency_cycle(idx, index, memo);
    PendingDiagnostic {
        fiber_id: fiber.id(),
        name: index.names[idx].clone(),
        missing,
        suggestions,
        cycle,
    }
}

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
    let mut cache = SuggestionBatchCache::new(&snapshot);
    (0..index.fibers.len())
        .map(|idx| build_diagnostic(idx, &index, &mut memo, &mut cache))
        .collect()
}

pub(crate) fn collect_pending_diagnostic(
    registry: &ComponentRegistryInner,
    fiber: &Fiber,
) -> Option<PendingDiagnostic> {
    let missing = fiber.pending_missing()?;
    let mut pending = collect_pending_state(registry);
    let start_idx = match pending.binary_search_by_key(&fiber.id(), |(f, _)| f.id()) {
        Ok(idx) => idx,
        Err(pos) => {
            pending.insert(pos, (fiber.clone(), missing));
            pos
        }
    };
    let snapshot = fiber.registered_services_snapshot();
    let index = PendingProviderIndex::build(pending);
    let mut memo = CycleMemo::new(index.fibers.len());
    let mut cache = SuggestionBatchCache::new(&snapshot);
    Some(build_diagnostic(start_idx, &index, &mut memo, &mut cache))
}
