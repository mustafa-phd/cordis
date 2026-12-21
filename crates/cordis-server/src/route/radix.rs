use std::collections::{BTreeMap, HashMap};

use super::matcher::match_complex_tokens;
use super::types::{
    CompiledBranch, CompiledRoute, FlatToken, RadixSegment, RouteMatch, RouteParams,
    ascii_lowercase_cow, decode_uri_component,
};

#[derive(Debug, Clone)]
struct StaticEntry<T> {
    route: T,
    seq: usize,
    branch: usize,
    prefix: Option<String>,
}

#[derive(Debug, Clone)]
struct RadixLeaf<T> {
    route: T,
    seq: usize,
    branch: usize,
    param_names: Vec<String>,
    prefix: Option<String>,
}

#[derive(Debug, Clone)]
struct RadixNode<T> {
    statics: Option<HashMap<String, RadixNode<T>>>,
    param: Option<Box<RadixNode<T>>>,
    wildcards: Vec<RadixLeaf<T>>,
    leaves: Vec<RadixLeaf<T>>,
}

impl<T> Default for RadixNode<T> {
    fn default() -> Self {
        Self {
            statics: None,
            param: None,
            wildcards: Vec::new(),
            leaves: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct ComplexEntry<T> {
    route: T,
    seq: usize,
    branch: usize,
    prefix: String,
    tokens: Vec<FlatToken>,
}

struct InternalMatch<T> {
    route: T,
    params: RouteParams,
    seq: usize,
    branch: usize,
}

#[derive(Debug, Clone)]
enum RadixStep {
    Static(String),
    Param,
}

#[derive(Debug, Clone)]
enum RouteLocation {
    Static(String),
    RadixLeaf(Vec<RadixStep>),
    RadixWildcard(Vec<RadixStep>),
    Fallback(usize),
}

/// Zero-regex route index combining an O(1) static `HashMap`, an O(segments) segment radix trie,
/// and a compact intra-segment token-slice fallback while preserving registration sequence order.
#[derive(Debug, Clone)]
pub struct RouteIndex<T> {
    static_map: HashMap<String, Vec<StaticEntry<T>>>,
    radix_root: Option<RadixNode<T>>,
    fallbacks: Vec<ComplexEntry<T>>,
    locations: HashMap<usize, Vec<RouteLocation>>,
}

impl<T> Default for RouteIndex<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RouteIndex<T> {
    /// Creates an empty [`RouteIndex`].
    pub fn new() -> Self {
        Self {
            static_map: HashMap::new(),
            radix_root: None,
            fallbacks: Vec::new(),
            locations: HashMap::new(),
        }
    }

    /// Inserts a compiled route with its registration sequence number `seq`.
    pub fn add(&mut self, route: T, compiled: &CompiledRoute, seq: usize)
    where
        T: Clone,
    {
        let mut locs = Vec::with_capacity(compiled.branches.len());
        for (branch_idx, branch) in compiled.branches.iter().enumerate() {
            match branch {
                CompiledBranch::Static { lower_path, prefix } => {
                    self.static_map
                        .entry(lower_path.clone())
                        .or_default()
                        .push(StaticEntry {
                            route: route.clone(),
                            seq,
                            branch: branch_idx,
                            prefix: prefix.clone(),
                        });
                    locs.push(RouteLocation::Static(lower_path.clone()));
                }
                CompiledBranch::Radix { segments, prefix } => {
                    let loc =
                        self.insert_radix(route.clone(), seq, branch_idx, segments, prefix.clone());
                    locs.push(loc);
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    let idx = self.fallbacks.len();
                    self.fallbacks.push(ComplexEntry {
                        route: route.clone(),
                        seq,
                        branch: branch_idx,
                        prefix: prefix.clone(),
                        tokens: tokens.clone(),
                    });
                    locs.push(RouteLocation::Fallback(idx));
                }
            }
        }
        self.locations.entry(seq).or_default().extend(locs);
    }

    /// Removes all indexed branches associated with sequence number `seq` in O(branches) time.
    ///
    /// Returns `true` if `seq` was present in the index.
    pub fn remove(&mut self, seq: usize) -> bool {
        let Some(locs) = self.locations.remove(&seq) else {
            return false;
        };
        let mut fallback_indices = Vec::new();
        for loc in locs {
            match loc {
                RouteLocation::Static(key) => {
                    if let Some(entries) = self.static_map.get_mut(&key) {
                        entries.retain(|e| e.seq != seq);
                        if entries.is_empty() {
                            self.static_map.remove(&key);
                        }
                    }
                }
                RouteLocation::RadixLeaf(steps) => {
                    if let Some(ref mut root) = self.radix_root {
                        remove_radix_entry(root, &steps, seq, false);
                        if root.is_empty() {
                            self.radix_root = None;
                        }
                    }
                }
                RouteLocation::RadixWildcard(steps) => {
                    if let Some(ref mut root) = self.radix_root {
                        remove_radix_entry(root, &steps, seq, true);
                        if root.is_empty() {
                            self.radix_root = None;
                        }
                    }
                }
                RouteLocation::Fallback(idx) => {
                    fallback_indices.push(idx);
                }
            }
        }
        if !fallback_indices.is_empty() {
            fallback_indices.sort_unstable_by(|a, b| b.cmp(a));
            fallback_indices.dedup();
            for idx in fallback_indices {
                if idx >= self.fallbacks.len() {
                    continue;
                }
                let last_idx = self.fallbacks.len() - 1;
                self.fallbacks.swap_remove(idx);
                if idx < self.fallbacks.len() {
                    let moved_seq = self.fallbacks[idx].seq;
                    if let Some(moved_locs) = self.locations.get_mut(&moved_seq) {
                        for l in moved_locs.iter_mut() {
                            if let RouteLocation::Fallback(slot) = l
                                && *slot == last_idx
                            {
                                *slot = idx;
                                break;
                            }
                        }
                    }
                }
            }
        }
        true
    }

    fn insert_radix(
        &mut self,
        route: T,
        seq: usize,
        branch: usize,
        segments: &[RadixSegment],
        prefix: Option<String>,
    ) -> RouteLocation {
        let mut node = self.radix_root.get_or_insert_with(RadixNode::default);
        let mut param_names = Vec::new();
        let mut steps = Vec::with_capacity(segments.len());
        for seg in segments {
            match seg {
                RadixSegment::Static(val) => {
                    steps.push(RadixStep::Static(val.clone()));
                    let map = node.statics.get_or_insert_with(HashMap::new);
                    node = map.entry(val.clone()).or_default();
                }
                RadixSegment::Param(name) => {
                    steps.push(RadixStep::Param);
                    param_names.push(name.clone());
                    node = node
                        .param
                        .get_or_insert_with(|| Box::new(RadixNode::default()));
                }
                RadixSegment::Wildcard(name) => {
                    param_names.push(name.clone());
                    node.wildcards.push(RadixLeaf {
                        route,
                        seq,
                        branch,
                        param_names,
                        prefix,
                    });
                    return RouteLocation::RadixWildcard(steps);
                }
            }
        }
        node.leaves.push(RadixLeaf {
            route,
            seq,
            branch,
            param_names,
            prefix,
        });
        RouteLocation::RadixLeaf(steps)
    }

    /// Matches `pathname` against all indexed routes, returning deduplicated matches
    /// in strict registration sequence order (`seq`).
    pub fn match_path(&self, pathname: &str) -> Vec<RouteMatch<T>>
    where
        T: Clone,
    {
        let lower_path = ascii_lowercase_cow(pathname);
        let lower_ref = lower_path.as_ref();
        let mut matches: Vec<InternalMatch<T>> = Vec::new();

        // 1. O(1) static HashMap lookup (exact + optional trailing '/')
        if let Some(entries) = self.static_map.get(lower_ref) {
            for entry in entries {
                if let Some(pref) = &entry.prefix
                    && !pathname.starts_with(pref.as_str())
                {
                    continue;
                }
                matches.push(InternalMatch {
                    route: entry.route.clone(),
                    params: RouteParams::default(),
                    seq: entry.seq,
                    branch: entry.branch,
                });
            }
        }
        if let Some(trimmed) = strip_optional_trailing_slash(lower_ref)
            && let Some(entries) = self.static_map.get(trimmed)
        {
            for entry in entries {
                if let Some(pref) = &entry.prefix
                    && !pathname.starts_with(pref.as_str())
                {
                    continue;
                }
                matches.push(InternalMatch {
                    route: entry.route.clone(),
                    params: RouteParams::default(),
                    seq: entry.seq,
                    branch: entry.branch,
                });
            }
        }

        // 2. O(segments) segment radix trie lookup
        if let Some(root) = &self.radix_root
            && pathname.starts_with('/')
        {
            let mut captured: Vec<&str> = Vec::new();
            walk_radix(
                root,
                pathname,
                lower_ref,
                1,
                false,
                false,
                &mut captured,
                &mut matches,
            );
        }

        // 3. Compact zero-regex fallback list (intra-segment params & mid-path wildcards)
        for fb in &self.fallbacks {
            if let Some(params) = match_complex_tokens(pathname, &fb.prefix, &fb.tokens) {
                matches.push(InternalMatch {
                    route: fb.route.clone(),
                    params,
                    seq: fb.seq,
                    branch: fb.branch,
                });
            }
        }

        if matches.len() <= 1 {
            return matches
                .into_iter()
                .map(|m| RouteMatch {
                    route: m.route,
                    params: m.params,
                })
                .collect();
        }

        matches.sort_unstable_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.branch.cmp(&b.branch)));

        // Deduplicate multi-branch matches for the same route sequence number.
        let mut out = Vec::with_capacity(matches.len());
        let mut last_seq: Option<usize> = None;
        for m in matches {
            if last_seq == Some(m.seq) {
                continue;
            }
            last_seq = Some(m.seq);
            out.push(RouteMatch {
                route: m.route,
                params: m.params,
            });
        }
        out
    }
}

impl<T> RadixNode<T> {
    fn is_empty(&self) -> bool {
        self.leaves.is_empty()
            && self.wildcards.is_empty()
            && self.param.is_none()
            && self.statics.as_ref().is_none_or(HashMap::is_empty)
    }
}

fn remove_radix_entry<T>(
    node: &mut RadixNode<T>,
    steps: &[RadixStep],
    seq: usize,
    is_wildcard: bool,
) {
    let Some((first, rest)) = steps.split_first() else {
        if is_wildcard {
            node.wildcards.retain(|w| w.seq != seq);
        } else {
            node.leaves.retain(|l| l.seq != seq);
        }
        return;
    };

    match first {
        RadixStep::Static(key) => {
            if let Some(statics) = &mut node.statics {
                let mut prune = false;
                if let Some(child) = statics.get_mut(key) {
                    remove_radix_entry(child, rest, seq, is_wildcard);
                    prune = child.is_empty();
                }
                if prune {
                    statics.remove(key);
                }
                if statics.is_empty() {
                    node.statics = None;
                }
            }
        }
        RadixStep::Param => {
            let mut prune = false;
            if let Some(child) = &mut node.param {
                remove_radix_entry(child, rest, seq, is_wildcard);
                prune = child.is_empty();
            }
            if prune {
                node.param = None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_radix<'a, T: Clone>(
    node: &RadixNode<T>,
    pathname: &'a str,
    lower_path: &str,
    pos: usize,
    at_end: bool,
    last_was_empty: bool,
    captured: &mut Vec<&'a str>,
    matches: &mut Vec<InternalMatch<T>>,
) {
    if at_end {
        collect_radix_leaves(&node.leaves, pathname, captured, matches);
        return;
    }

    let len = pathname.len();

    // Trailing wildcard matches any non-empty remainder starting at `pos`.
    if !node.wildcards.is_empty() && pos < len {
        captured.push(&pathname[pos..]);
        collect_radix_leaves(&node.wildcards, pathname, captured, matches);
        captured.pop();
    }

    if pos == len {
        // Arrived right after a trailing '/':
        // matches leaves at this node (optional trailing slash, unless preceded by an empty segment)
        // AND static "" child (explicit trailing '/').
        if !last_was_empty {
            collect_radix_leaves(&node.leaves, pathname, captured, matches);
        }
        if let Some(empty_child) = node.statics.as_ref().and_then(|m| m.get("")) {
            collect_radix_leaves(&empty_child.leaves, pathname, captured, matches);
        }
        return;
    }

    let slash = pathname[pos..].find('/').map(|rel| pos + rel);
    let end = slash.unwrap_or(len);
    let next_at_end = slash.is_none();
    let next_pos = if next_at_end { len } else { end + 1 };
    let seg_is_empty = end == pos;

    if let Some(statics) = &node.statics
        && let Some(child) = statics.get(&lower_path[pos..end])
    {
        walk_radix(
            child,
            pathname,
            lower_path,
            next_pos,
            next_at_end,
            seg_is_empty,
            captured,
            matches,
        );
    }

    if let Some(param_child) = &node.param
        && end > pos
    {
        captured.push(&pathname[pos..end]);
        walk_radix(
            param_child,
            pathname,
            lower_path,
            next_pos,
            next_at_end,
            false,
            captured,
            matches,
        );
        captured.pop();
    }
}

fn collect_radix_leaves<T: Clone>(
    leaves: &[RadixLeaf<T>],
    pathname: &str,
    captured: &[&str],
    matches: &mut Vec<InternalMatch<T>>,
) {
    for leaf in leaves {
        if let Some(pref) = &leaf.prefix
            && !pathname.starts_with(pref.as_str())
        {
            continue;
        }
        let mut named = BTreeMap::new();
        let mut ok = true;
        for (idx, name) in leaf.param_names.iter().enumerate() {
            let Some(raw) = captured.get(idx) else {
                ok = false;
                break;
            };
            let Some(decoded) = decode_uri_component(raw) else {
                ok = false;
                break;
            };
            named.insert(name.clone(), decoded);
        }
        if ok {
            matches.push(InternalMatch {
                route: leaf.route.clone(),
                params: RouteParams { named },
                seq: leaf.seq,
                branch: leaf.branch,
            });
        }
    }
}

pub(super) fn strip_optional_trailing_slash(path: &str) -> Option<&str> {
    let trimmed = path.strip_suffix('/')?;
    if trimmed.ends_with('/') {
        None
    } else {
        Some(trimmed)
    }
}

pub(super) fn match_radix_branch(
    pathname: &str,
    lower_path: &str,
    segments: &[RadixSegment],
    prefix: Option<&str>,
) -> Option<RouteParams> {
    if let Some(pref) = prefix
        && !pathname.starts_with(pref)
    {
        return None;
    }
    if !pathname.starts_with('/') {
        return None;
    }

    let len = pathname.len();
    let mut pos = 1;
    let mut named = BTreeMap::new();

    for (i, seg) in segments.iter().enumerate() {
        match seg {
            RadixSegment::Wildcard(name) => {
                if pos >= len {
                    return None;
                }
                let decoded = decode_uri_component(&pathname[pos..])?;
                named.insert(name.clone(), decoded);
                return Some(RouteParams { named });
            }
            RadixSegment::Static(expected) => {
                if pos > len {
                    return None;
                }
                let slash = pathname[pos..].find('/').map(|rel| pos + rel);
                let end = slash.unwrap_or(len);
                if end - pos != expected.len() || &lower_path[pos..end] != expected.as_str() {
                    return None;
                }
                if slash.is_none() {
                    return (i + 1 == segments.len()).then_some(RouteParams { named });
                }
                pos = end + 1;
            }
            RadixSegment::Param(name) => {
                if pos > len {
                    return None;
                }
                let slash = pathname[pos..].find('/').map(|rel| pos + rel);
                let end = slash.unwrap_or(len);
                if end == pos {
                    return None;
                }
                let decoded = decode_uri_component(&pathname[pos..end])?;
                named.insert(name.clone(), decoded);
                if slash.is_none() {
                    return (i + 1 == segments.len()).then_some(RouteParams { named });
                }
                pos = end + 1;
            }
        }
    }

    // All segments matched and there was a trailing '/'.
    // Reject if the final segment was already an explicit empty segment (`Static("")`).
    let ended_with_empty = matches!(segments.last(), Some(RadixSegment::Static(s)) if s.is_empty());
    if pos == len && !ended_with_empty {
        Some(RouteParams { named })
    } else {
        None
    }
}
