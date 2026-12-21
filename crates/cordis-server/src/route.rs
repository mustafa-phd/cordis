//! Native zero-dependency, zero-regex route pattern compilation and indexing for `cordis-server`.
//!
//! Supports portable `path-to-regexp` v8 semantics:
//! - Literal text and backslash escapes (`\x`)
//! - Named parameters (`:param`, `:"param"`)
//! - Wildcard parameters (`*wildcard`, `*"wildcard"`)
//! - Nested optional groups (`{...}`) with bounded branch expansion (`MAX_COMBINATIONS = 256`)
//! - Optional trailing slashes and case-sensitive intercept prefix stripping
//! - Case-insensitive route path matching
//! - `decode_uri_component` parameter decoding and `is_encoded` path validation
//! - O(1) static `HashMap` + O(segments) segment radix trie + zero-regex intra-segment fallback via [`RouteIndex`]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::ServerError;
use crate::protocol::RoutePatternDescriptor;

/// Maximum nesting depth allowed for `{...}` optional groups in a route pattern.
const MAX_GROUP_DEPTH: usize = 32;

/// Maximum number of expanded optional-group branches allowed per route pattern.
pub const MAX_COMBINATIONS: usize = 256;

/// Maximum matcher state transitions per complex-branch match to bound backtracking.
const MAX_MATCH_STEPS: usize = 16_384;

/// Extracted route parameters from a matched HTTP or WebSocket route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    /// Named parameters extracted from a matched portable route pattern.
    pub named: BTreeMap<String, String>,
}

impl RouteParams {
    /// Looks up a named parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }
}

/// Validates that a URL pathname contains only well-formed `%XX` percent-escapes
/// encoding valid UTF-8, matching JavaScript `decodeURI(path)`.
pub fn is_encoded(path: &str) -> bool {
    decode_uri_component(path).is_some()
}

/// Decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// matching JavaScript `decodeURIComponent`.
///
/// Returns `None` if a `%` escape is truncated, contains non-hex digits,
/// or produces invalid UTF-8 bytes (for example when a route literal splits
/// a multi-byte UTF-8 percent-escape sequence at a capture boundary).
pub fn decode_uri_component(input: &str) -> Option<String> {
    crate::http_util::decode_percent_strict(input)
}

/// Route path specification accepted by route registration methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePath {
    /// Portable `path-to-regexp` string pattern (e.g. `"/users/:id"`, `"{/*path}"`).
    String(String),
}

impl RoutePath {
    /// Returns the raw string pattern.
    pub fn as_str(&self) -> &str {
        match self {
            Self::String(s) => s,
        }
    }
}

impl From<&str> for RoutePath {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for RoutePath {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawToken {
    Text(String),
    Param(String),
    Wildcard(String),
    Group(Vec<RawToken>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlatToken {
    Text { lower: String },
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RadixSegment {
    Static(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
enum CompiledBranch {
    Static {
        lower_path: String,
        prefix: Option<String>,
    },
    Radix {
        segments: Vec<RadixSegment>,
        prefix: Option<String>,
    },
    Complex {
        tokens: Vec<FlatToken>,
        prefix: String,
    },
}

#[inline]
fn ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// Compiled zero-regex representation of a portable string route pattern.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    branches: Vec<CompiledBranch>,
}

impl CompiledRoute {
    /// Compiles a portable string route path with an optional case-sensitive intercept prefix.
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        match path {
            RoutePath::String(pattern) => compile_string_route(prefix, pattern),
        }
    }

    /// Returns the serializable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    /// Matches `pathname` against this route's compiled branches,
    /// decoding captured parameters with `decodeURIComponent`.
    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        let lower_path = ascii_lowercase_cow(pathname);
        let trimmed_lower = strip_optional_trailing_slash(lower_path.as_ref());

        for branch in &self.branches {
            match branch {
                CompiledBranch::Static {
                    lower_path: target,
                    prefix,
                } => {
                    if target == lower_path.as_ref() || trimmed_lower.is_some_and(|t| t == target) {
                        if let Some(pref) = prefix
                            && !pathname.starts_with(pref.as_str())
                        {
                            continue;
                        }
                        return Some(RouteParams::default());
                    }
                }
                CompiledBranch::Radix { segments, prefix } => {
                    if let Some(params) = match_radix_branch(
                        pathname,
                        lower_path.as_ref(),
                        segments,
                        prefix.as_deref(),
                    ) {
                        return Some(params);
                    }
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    if let Some(params) = match_complex_tokens(pathname, prefix, tokens) {
                        return Some(params);
                    }
                }
            }
        }
        None
    }
}

/// A matched route entry returned by [`RouteIndex::match_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<T> {
    pub route: T,
    pub params: RouteParams,
}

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

fn strip_optional_trailing_slash(path: &str) -> Option<&str> {
    let trimmed = path.strip_suffix('/')?;
    if trimmed.ends_with('/') {
        None
    } else {
        Some(trimmed)
    }
}

fn match_radix_branch(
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

struct ComplexMatcher<'a> {
    tokens: &'a [FlatToken],
    rest: &'a str,
    lower: String,
    captures: Vec<Option<String>>,
    failed: BTreeSet<(usize, usize)>,
    steps: usize,
}

impl<'a> ComplexMatcher<'a> {
    fn step(&mut self, ti: usize, pos: usize) -> bool {
        if self.steps >= MAX_MATCH_STEPS {
            return false;
        }
        self.steps += 1;

        if !self.failed.is_empty() && self.failed.contains(&(ti, pos)) {
            return false;
        }

        let rest_len = self.rest.len();
        if ti == self.tokens.len() {
            return matches_end(self.rest, pos);
        }

        match &self.tokens[ti] {
            FlatToken::Text { lower } => {
                if self.lower[pos..].starts_with(lower.as_str())
                    && self.step(ti + 1, pos + lower.len())
                {
                    return true;
                }
            }
            FlatToken::Param(_) => {
                let seg_end = pos + self.rest[pos..].find('/').unwrap_or(rest_len - pos);
                if seg_end > pos {
                    match self.tokens.get(ti + 1) {
                        None => {
                            if matches_end(self.rest, seg_end)
                                && let Some(decoded) =
                                    decode_uri_component(&self.rest[pos..seg_end])
                            {
                                self.captures[ti] = Some(decoded);
                                return true;
                            }
                        }
                        Some(FlatToken::Text { lower: needle }) => {
                            if needle.contains('/') {
                                if seg_end < rest_len
                                    && let Some(decoded) =
                                        decode_uri_component(&self.rest[pos..seg_end])
                                {
                                    self.captures[ti] = Some(decoded);
                                    if self.step(ti + 1, seg_end) {
                                        return true;
                                    }
                                    self.captures[ti] = None;
                                }
                            } else if self.search_needle_rtl(ti, pos, seg_end, needle.as_str()) {
                                return true;
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
            FlatToken::Wildcard(_) => {
                if pos < rest_len {
                    match self.tokens.get(ti + 1) {
                        None => {
                            if let Some(decoded) = decode_uri_component(&self.rest[pos..]) {
                                self.captures[ti] = Some(decoded);
                                return true;
                            }
                        }
                        Some(FlatToken::Text { lower: needle }) => {
                            if self.search_needle_rtl(ti, pos, rest_len, needle.as_str()) {
                                return true;
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
        }

        self.failed.insert((ti, pos));
        false
    }

    fn search_needle_rtl(&mut self, ti: usize, pos: usize, max_end: usize, needle: &str) -> bool {
        let needle_len = needle.len();
        if max_end <= pos + needle_len {
            // Even if needle_len == 0, capture must be non-empty (`hit > pos`).
            if needle_len == 0 && max_end > pos {
                // Fall through to loop.
            } else if max_end < pos + needle_len {
                return false;
            }
        }

        let mut search_end = max_end;
        while search_end > pos {
            let slice = &self.lower[pos..search_end];
            let Some(rel_hit) = slice.rfind(needle) else {
                break;
            };
            let hit = pos + rel_hit;
            if hit <= pos {
                break;
            }
            if (self.failed.is_empty() || !self.failed.contains(&(ti + 1, hit)))
                && let Some(decoded) = decode_uri_component(&self.rest[pos..hit])
            {
                self.captures[ti] = Some(decoded);
                if self.step(ti + 1, hit) {
                    return true;
                }
                self.captures[ti] = None;
            }
            // Move search_end before the end of this match so rfind finds earlier occurrences.
            let next_limit = hit + needle_len;
            if next_limit <= pos + 1 {
                break;
            }
            search_end = prev_char_boundary(&self.lower, next_limit);
        }
        false
    }
}

fn match_complex_tokens(pathname: &str, prefix: &str, tokens: &[FlatToken]) -> Option<RouteParams> {
    let rest = strip_prefix(pathname, prefix)?;
    let lower = rest.to_ascii_lowercase();
    let mut matcher = ComplexMatcher {
        tokens,
        rest,
        lower,
        captures: vec![None; tokens.len()],
        failed: BTreeSet::new(),
        steps: 0,
    };
    if !matcher.step(0, 0) {
        return None;
    }
    let mut named = BTreeMap::new();
    for (i, tok) in tokens.iter().enumerate() {
        match tok {
            FlatToken::Param(name) | FlatToken::Wildcard(name) => {
                if let Some(val) = matcher.captures[i].take() {
                    named.insert(name.clone(), val);
                }
            }
            FlatToken::Text { .. } => {}
        }
    }
    Some(RouteParams { named })
}

fn matches_end(target: &str, pos: usize) -> bool {
    pos == target.len()
        || (pos + 1 == target.len()
            && target.as_bytes()[pos] == b'/'
            && (pos == 0 || target.as_bytes()[pos - 1] != b'/'))
}

fn prev_char_boundary(s: &str, mut idx: usize) -> usize {
    idx -= 1;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn strip_prefix<'a>(pathname: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(pathname)
    } else {
        pathname.strip_prefix(prefix)
    }
}

fn compile_string_route(prefix: &str, pattern: &str) -> Result<CompiledRoute, ServerError> {
    let raw_tokens = parse_pattern(pattern)?;
    let flat_branches = flatten_tokens(&raw_tokens, pattern)?;
    let branches = flat_branches
        .into_iter()
        .map(|tokens| classify_branch(prefix, tokens))
        .collect();
    let descriptor = RoutePatternDescriptor::Pattern {
        prefix: prefix.to_owned(),
        pattern: pattern.to_owned(),
        full_pattern: format!("{prefix}{pattern}"),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        branches,
    })
}

fn parse_pattern(pattern: &str) -> Result<Vec<RawToken>, ServerError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut idx = 0;
    parse_tokens(&chars, &mut idx, 0)
}

fn parse_tokens(
    chars: &[char],
    idx: &mut usize,
    depth: usize,
) -> Result<Vec<RawToken>, ServerError> {
    let mut out = Vec::new();
    let mut literal = String::new();

    while *idx < chars.len() {
        match chars[*idx] {
            '}' => {
                if depth == 0 {
                    return Err(ServerError::internal("unexpected `}` in route pattern"));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                return Ok(out);
            }
            '{' => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(ServerError::internal(
                        "optional group nesting too deep in route pattern",
                    ));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let inner = parse_tokens(chars, idx, depth + 1)?;
                if !inner.is_empty() {
                    out.push(RawToken::Group(inner));
                }
            }
            ':' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Param(name));
            }
            '*' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Wildcard(name));
            }
            '\\' => {
                *idx += 1;
                if *idx >= chars.len() {
                    return Err(ServerError::internal(
                        "unexpected trailing backslash in route pattern",
                    ));
                }
                literal.push(chars[*idx]);
                *idx += 1;
            }
            ch => {
                literal.push(ch);
                *idx += 1;
            }
        }
    }

    if depth > 0 {
        return Err(ServerError::internal("unclosed `{` in route pattern"));
    }
    flush_raw_text(&mut literal, &mut out);
    Ok(out)
}

fn flush_raw_text(literal: &mut String, out: &mut Vec<RawToken>) {
    if !literal.is_empty() {
        out.push(RawToken::Text(std::mem::take(literal)));
    }
}

fn parse_param_name(chars: &[char], idx: &mut usize) -> Result<String, ServerError> {
    if *idx < chars.len() && chars[*idx] == '"' {
        *idx += 1;
        let mut name = String::new();
        while *idx < chars.len() {
            let ch = chars[*idx];
            *idx += 1;
            if ch == '\\' {
                if *idx >= chars.len() {
                    return Err(ServerError::internal("unterminated quoted parameter name"));
                }
                name.push(chars[*idx]);
                *idx += 1;
            } else if ch == '"' {
                if name.is_empty() {
                    return Err(ServerError::internal(
                        "missing parameter name in route pattern",
                    ));
                }
                return Ok(name);
            } else {
                name.push(ch);
            }
        }
        return Err(ServerError::internal("unterminated quoted parameter name"));
    }

    let mut name = String::new();
    while *idx < chars.len() {
        let ch = chars[*idx];
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            name.push(ch);
            *idx += 1;
        } else {
            break;
        }
    }
    if name.is_empty() {
        return Err(ServerError::internal(
            "missing parameter name in route pattern",
        ));
    }
    Ok(name)
}

fn flatten_tokens(
    tokens: &[RawToken],
    original_pattern: &str,
) -> Result<Vec<Vec<FlatToken>>, ServerError> {
    let mut branches: Vec<Vec<FlatToken>> = Vec::new();
    let mut acc: Vec<FlatToken> = Vec::new();
    expand_slice(tokens, 0, &mut acc, &mut branches, original_pattern)?;
    Ok(branches)
}

fn expand_slice(
    list: &[RawToken],
    mut idx: usize,
    acc: &mut Vec<FlatToken>,
    branches: &mut Vec<Vec<FlatToken>>,
    original_pattern: &str,
) -> Result<(), ServerError> {
    let entry_len = acc.len();
    let entry_last_text = match acc.last() {
        Some(FlatToken::Text { lower }) => Some(lower.clone()),
        _ => None,
    };

    while idx < list.len() {
        match &list[idx] {
            RawToken::Group(group_tokens) => {
                let next_idx = idx + 1;
                let saved_len = acc.len();
                let saved_text = match acc.last() {
                    Some(FlatToken::Text { lower }) => Some(lower.clone()),
                    _ => None,
                };

                // Branch 1: include optional group (greedy priority, matching path-to-regexp).
                let mut combined = Vec::with_capacity(group_tokens.len() + list.len() - next_idx);
                combined.extend_from_slice(group_tokens);
                combined.extend_from_slice(&list[next_idx..]);
                expand_slice(&combined, 0, acc, branches, original_pattern)?;

                // Restore accumulator and take Branch 2: omit optional group.
                acc.truncate(saved_len);
                if let Some(prev) = saved_text {
                    acc[saved_len - 1] = FlatToken::Text { lower: prev };
                }
                idx = next_idx;
            }
            RawToken::Text(text) => {
                let lower = text.to_ascii_lowercase();
                if let Some(FlatToken::Text { lower: existing }) = acc.last_mut() {
                    existing.push_str(&lower);
                } else {
                    acc.push(FlatToken::Text { lower });
                }
                idx += 1;
            }
            RawToken::Param(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before parameter `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Param(name.clone()));
                idx += 1;
            }
            RawToken::Wildcard(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before wildcard `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Wildcard(name.clone()));
                idx += 1;
            }
        }
    }

    if branches.len() >= MAX_COMBINATIONS {
        return Err(ServerError::internal(format!(
            "too many optional group combinations (exceeds {MAX_COMBINATIONS}) in route pattern `{original_pattern}`"
        )));
    }
    branches.push(acc.clone());

    acc.truncate(entry_len);
    if let Some(prev) = entry_last_text {
        acc[entry_len - 1] = FlatToken::Text { lower: prev };
    }
    Ok(())
}

fn classify_branch(prefix: &str, tokens: Vec<FlatToken>) -> CompiledBranch {
    let prefix_opt = (!prefix.is_empty()).then(|| prefix.to_owned());
    let prefix_lower = prefix.to_ascii_lowercase();

    // Purely static branch.
    if tokens.is_empty() {
        return CompiledBranch::Static {
            lower_path: prefix_lower,
            prefix: prefix_opt,
        };
    }
    if tokens.len() == 1
        && let FlatToken::Text { lower } = &tokens[0]
    {
        return CompiledBranch::Static {
            lower_path: format!("{prefix_lower}{lower}"),
            prefix: prefix_opt,
        };
    }

    // Build full token list with prefix prepended for radix classification.
    let full: Vec<FlatToken> = if prefix.is_empty() {
        tokens.clone()
    } else if let Some(FlatToken::Text { lower }) = tokens.first() {
        let mut v = Vec::with_capacity(tokens.len());
        v.push(FlatToken::Text {
            lower: format!("{prefix_lower}{lower}"),
        });
        v.extend_from_slice(&tokens[1..]);
        v
    } else {
        let mut v = Vec::with_capacity(tokens.len() + 1);
        v.push(FlatToken::Text {
            lower: prefix_lower,
        });
        v.extend_from_slice(&tokens);
        v
    };

    // Check if the branch fits cleanly into the segment radix trie:
    // - Must start with '/'
    // - Every param must occupy an entire segment (preceded by '/' and followed by '/' or end)
    // - Any wildcard must be the final token and immediately preceded by '/'
    if let Some(FlatToken::Text { lower: first_text }) = full.first()
        && first_text.starts_with('/')
    {
        let mut segments = Vec::new();
        let mut valid = true;

        for (i, tok) in full.iter().enumerate() {
            match tok {
                FlatToken::Text { lower: text } => {
                    let is_first = i == 0;
                    let is_last = i + 1 == full.len();
                    if !is_first && !text.starts_with('/') {
                        valid = false;
                        break;
                    }
                    if !is_last && !text.ends_with('/') {
                        valid = false;
                        break;
                    }
                    let start = 1;
                    let end = if is_last { text.len() } else { text.len() - 1 };
                    if start <= end {
                        if is_last && !is_first && start == end {
                            // Pattern ended with '/' right after a capture (e.g. `/users/:id/`).
                            segments.push(RadixSegment::Static(String::new()));
                        } else if start < end || (is_last && start == end) {
                            for part in text[start..end].split('/') {
                                segments.push(RadixSegment::Static(part.to_owned()));
                            }
                        }
                    }
                }
                FlatToken::Param(name) => {
                    segments.push(RadixSegment::Param(name.clone()));
                }
                FlatToken::Wildcard(name) => {
                    if i + 1 != full.len() {
                        valid = false;
                        break;
                    }
                    segments.push(RadixSegment::Wildcard(name.clone()));
                }
            }
        }

        if valid {
            return CompiledBranch::Radix {
                segments,
                prefix: prefix_opt,
            };
        }
    }

    CompiledBranch::Complex {
        tokens,
        prefix: prefix.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(pattern: &str) -> CompiledRoute {
        CompiledRoute::compile(&RoutePath::from(pattern), "").expect("valid route pattern")
    }

    fn compile_with_prefix(prefix: &str, pattern: &str) -> CompiledRoute {
        CompiledRoute::compile(&RoutePath::from(pattern), prefix).expect("valid route pattern")
    }

    #[test]
    fn static_paths_and_trailing_slashes() {
        let route = compile("/hello/world");
        assert_eq!(
            route.match_path("/hello/world"),
            Some(RouteParams::default())
        );
        assert_eq!(
            route.match_path("/hello/world/"),
            Some(RouteParams::default())
        );
        assert_eq!(
            route.match_path("/HELLO/World"),
            Some(RouteParams::default())
        );
        assert_eq!(route.match_path("/hello/world//"), None);
        assert_eq!(route.match_path("/hello"), None);

        let root = compile("/");
        assert_eq!(root.match_path("/"), Some(RouteParams::default()));
        assert_eq!(root.match_path("//"), None);
        assert_eq!(root.match_path(""), None);
    }

    #[test]
    fn named_and_quoted_params() {
        let route = compile("/users/:id/posts/:\"post-id\"");
        let params = route.match_path("/users/42/posts/hello%20world").unwrap();
        assert_eq!(params.get("id"), Some("42"));
        assert_eq!(params.get("post-id"), Some("hello world"));
        assert_eq!(route.match_path("/users//posts/1"), None);
        assert_eq!(route.match_path("/users/42/posts/1/extra"), None);

        // Quoted param adjacent to literal suffix
        let suffix = compile("/files/:\"name\"9.txt");
        let m = suffix.match_path("/files/report9.txt").unwrap();
        assert_eq!(m.get("name"), Some("report"));
        assert_eq!(suffix.match_path("/files/9.txt"), None);
    }

    #[test]
    fn wildcard_and_quoted_wildcard() {
        let route = compile("{/*path}");
        assert_eq!(route.match_path("/"), Some(RouteParams::default()));
        assert_eq!(
            route.match_path("/a/b/c").unwrap().get("path"),
            Some("a/b/c")
        );

        let quoted = compile("/assets/*\"file path\"");
        assert_eq!(
            quoted
                .match_path("/assets/img/logo%202.png")
                .unwrap()
                .get("file path"),
            Some("img/logo 2.png")
        );
        assert_eq!(quoted.match_path("/assets/"), None);

        let mid = compile("/v1/*dir/file.txt");
        assert_eq!(
            mid.match_path("/v1/a/b/c/file.txt").unwrap().get("dir"),
            Some("a/b/c")
        );
    }

    #[test]
    fn nested_optional_groups_and_backtracking_rollback() {
        let route = compile("/users{/:id{/:action}}");
        assert_eq!(route.match_path("/users"), Some(RouteParams::default()));
        assert_eq!(route.match_path("/users/"), Some(RouteParams::default()));

        let one = route.match_path("/users/42").unwrap();
        assert_eq!(one.get("id"), Some("42"));
        assert_eq!(one.get("action"), None);

        let two = route.match_path("/users/42/edit/").unwrap();
        assert_eq!(two.get("id"), Some("42"));
        assert_eq!(two.get("action"), Some("edit"));

        // Ensure captures from a failed optional branch are rolled back
        let rollback = compile("{/:prefix/foo}/:name");
        let matched = rollback.match_path("/baz").unwrap();
        assert_eq!(matched.get("prefix"), None);
        assert_eq!(matched.get("name"), Some("baz"));
        let matched2 = rollback.match_path("/x/foo/baz").unwrap();
        assert_eq!(matched2.get("prefix"), Some("x"));
        assert_eq!(matched2.get("name"), Some("baz"));
        assert_eq!(rollback.match_path("/x/bar/baz"), None);
    }

    #[test]
    fn escaped_characters_and_special_literals() {
        let route = compile(r"/v1.0/\:literal/\*star/\{brace\}/a+b(c)[d]?e");
        assert_eq!(
            route.match_path("/v1.0/:literal/*star/{brace}/a+b(c)[d]?e"),
            Some(RouteParams::default())
        );
        assert_eq!(
            route.match_path("/v1.0/other/*star/{brace}/a+b(c)[d]?e"),
            None
        );
    }

    #[test]
    fn prefix_stripping_case_sensitive_and_path_case_insensitive() {
        let route = compile_with_prefix("/Api", "/Items/:id");
        assert_eq!(
            route.pattern(),
            &RoutePatternDescriptor::Pattern {
                prefix: "/Api".to_owned(),
                pattern: "/Items/:id".to_owned(),
                full_pattern: "/Api/Items/:id".to_owned(),
            }
        );
        // Exact prefix + case-insensitive route path matches.
        assert_eq!(
            route.match_path("/Api/items/99").unwrap().get("id"),
            Some("99")
        );
        // Wrong-case prefix does NOT match.
        assert_eq!(route.match_path("/api/items/99"), None);
        assert_eq!(route.match_path("/items/99"), None);

        // Lowercase prefix is also case-sensitive.
        let lower_pref = compile_with_prefix("/api", "/status");
        assert_eq!(
            lower_pref.match_path("/api/STATUS"),
            Some(RouteParams::default())
        );
        assert_eq!(lower_pref.match_path("/API/status"), None);

        let bytes = route.pattern().to_postcard().unwrap();
        let decoded = RoutePatternDescriptor::from_postcard(&bytes).unwrap();
        assert_eq!(&decoded, route.pattern());
    }

    #[test]
    fn split_percent_escape_fails_and_falls_through() {
        let first = compile("/files/:\"name\"9.txt");
        let second = compile("/files/:name");

        // é is %C3%A9 -> splitting before `9.txt` yields `caf%C3%A` (invalid UTF-8)
        assert_eq!(first.match_path("/files/caf%C3%A9.txt"), None);
        assert_eq!(
            second
                .match_path("/files/caf%C3%A9.txt")
                .unwrap()
                .get("name"),
            Some("café.txt")
        );

        // Plus sign preserved literally
        assert_eq!(
            second.match_path("/files/a+b").unwrap().get("name"),
            Some("a+b")
        );
    }

    #[test]
    fn utf8_char_boundaries_do_not_panic() {
        let route = compile("/items/:name.json");
        assert_eq!(
            route.match_path("/items/日本語.json").unwrap().get("name"),
            Some("日本語")
        );
        assert_eq!(route.match_path("/items/日本語.txt"), None);
    }

    #[test]
    fn optional_group_max_combinations_rejection_and_bounded_wildcards() {
        // 8 optional groups -> 2^8 = 256 combinations (exact boundary succeeds).
        let ok_pattern = format!("/{}b", "{a}".repeat(8));
        assert!(CompiledRoute::compile(&RoutePath::from(ok_pattern), "").is_ok());

        // 9 optional groups -> 2^9 = 512 combinations (exceeds MAX_COMBINATIONS = 256).
        let too_many = format!("/{}b", "{a}".repeat(9));
        assert!(CompiledRoute::compile(&RoutePath::from(too_many), "").is_err());

        // 24 optional groups rejected immediately at compile time.
        let pathological = format!("/{}b", "{a}".repeat(24));
        assert!(CompiledRoute::compile(&RoutePath::from(pathological), "").is_err());

        // Multiple wildcards against a long non-matching path terminate quickly.
        let multi_wc = compile("/*a/*b/*c/*d/end");
        let long_path = "/x".repeat(40);
        assert_eq!(multi_wc.match_path(&long_path), None);
    }

    #[test]
    fn invalid_patterns_return_errors() {
        assert!(CompiledRoute::compile(&RoutePath::from("/users/{"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/}"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/*"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"unterminated"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"\""), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/\\"), "").is_err());
        let deep = format!(
            "{}{}",
            "{".repeat(MAX_GROUP_DEPTH + 1),
            "}".repeat(MAX_GROUP_DEPTH + 1)
        );
        assert!(CompiledRoute::compile(&RoutePath::from(deep), "").is_err());
    }

    #[test]
    fn route_index_preserves_registration_order_and_deduplicates_branches() {
        let mut index = RouteIndex::new();
        // seq 0: wildcard (radix)
        index.add("wildcard", &compile("{/*path}"), 0);
        // seq 1: complex intra-segment
        index.add("complex", &compile("/files/:name.json"), 1);
        // seq 2: radix param
        index.add("param", &compile("/files/:file"), 2);
        // seq 3: static exact
        index.add("static", &compile("/files/config.json"), 3);
        // seq 4: multi-branch optional route that could match via 2 branches
        index.add("optional", &compile("/files/{config.json}{/:extra}"), 4);

        let matched = index.match_path("/files/config.json");
        let names: Vec<&str> = matched.iter().map(|m| m.route).collect();
        assert_eq!(
            names,
            vec!["wildcard", "complex", "param", "static", "optional"]
        );
        assert_eq!(matched[0].params.get("path"), Some("files/config.json"));
        assert_eq!(matched[1].params.get("name"), Some("config"));
        assert_eq!(matched[2].params.get("file"), Some("config.json"));
        assert_eq!(matched[3].params, RouteParams::default());
    }

    #[test]
    fn route_index_handles_500_static_and_radix_routes() {
        let mut index = RouteIndex::new();
        for i in 0..400 {
            let pat = format!("/static/route-{i}");
            index.add(format!("s-{i}"), &compile(&pat), i);
        }
        for i in 0..100 {
            let pat = format!("/dyn/group-{i}/:id");
            index.add(format!("d-{i}"), &compile(&pat), 400 + i);
        }

        let m_static = index.match_path("/static/route-399");
        assert_eq!(m_static.len(), 1);
        assert_eq!(m_static[0].route, "s-399");

        let m_dyn = index.match_path("/dyn/group-99/abc%20123");
        assert_eq!(m_dyn.len(), 1);
        assert_eq!(m_dyn[0].route, "d-99");
        assert_eq!(m_dyn[0].params.get("id"), Some("abc 123"));

        assert!(index.match_path("/missing/path").is_empty());
    }

    #[test]
    fn route_index_incremental_remove_preserves_order_and_case_insensitive_match() {
        let mut index = RouteIndex::new();
        index.add("wildcard", &compile("{/*path}"), 0);
        index.add("complex-a", &compile("/files/:name.json"), 1);
        index.add("param", &compile("/files/:file"), 2);
        index.add("static", &compile("/files/config.json"), 3);
        index.add("complex-b", &compile("/files/:prefix-config.json"), 4);
        index.add("optional", &compile("/files/{config.json}{/:extra}"), 5);

        // Mixed-case path matches identically to lowercase path.
        let mixed: Vec<&str> = index
            .match_path("/FILES/CONFIG.JSON")
            .iter()
            .map(|m| m.route)
            .collect();
        assert_eq!(
            mixed,
            vec!["wildcard", "complex-a", "param", "static", "optional"]
        );

        // Remove static, complex-a (triggers fallback swap-remove), and wildcard.
        assert!(index.remove(3));
        assert!(index.remove(1));
        assert!(index.remove(0));
        assert!(!index.remove(3)); // already removed
        assert!(!index.remove(999)); // never existed

        let after: Vec<&str> = index
            .match_path("/files/config.json")
            .iter()
            .map(|m| m.route)
            .collect();
        assert_eq!(after, vec!["param", "optional"]);

        // Ensure complex-b (swapped inside fallback) is still intact and removable.
        let b_match: Vec<&str> = index
            .match_path("/files/app-config.json")
            .iter()
            .map(|m| m.route)
            .collect();
        assert_eq!(b_match, vec!["param", "complex-b"]);
        assert!(index.remove(4));
        let b_after: Vec<&str> = index
            .match_path("/files/app-config.json")
            .iter()
            .map(|m| m.route)
            .collect();
        assert_eq!(b_after, vec!["param"]);
    }
}
