use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{FsError, FsErrorCode, FsResult};
use crate::glob::GlobPattern;

/// Filter predicate deciding whether a relative path (separated by `/`) below a watched directory is kept.
pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;

/// Watch filter configuration matching `WatchFilter` in `packages/fs/core/src/watcher.ts`.
#[derive(Clone)]
pub enum WatchFilter {
    /// Glob patterns matched against paths relative to the watched directory.
    /// The last pattern matching an entry or one of its ancestors decides; leading `!` negates.
    Patterns(Vec<String>),
    /// Custom predicate `(relative_path, is_directory) -> bool`.
    Predicate(FilterPredicate),
}

/// Compiled watch filter shared across [`crate::local`] and [`crate::memory`] watchers.
///
/// Evaluates glob patterns via [`create_filter`] directly, and for custom predicates
/// additionally prunes any path whose ancestor directory is excluded.
pub enum CompiledWatchFilter {
    Patterns(FilterPredicate),
    Predicate(FilterPredicate),
}

impl CompiledWatchFilter {
    /// Compiles a [`WatchFilter`] into a reusable [`CompiledWatchFilter`].
    pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
        let pred = create_filter(filter)?;
        Ok(match filter {
            WatchFilter::Patterns(_) => Self::Patterns(pred),
            WatchFilter::Predicate(_) => Self::Predicate(pred),
        })
    }

    /// Returns `true` if `rel` (slash-separated relative path) passes the filter.
    pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
        match self {
            Self::Patterns(pred) => pred(rel, is_dir),
            Self::Predicate(pred) => {
                for (pos, _) in rel.match_indices('/') {
                    if !pred(&rel[..pos], true) {
                        return false;
                    }
                }
                pred(rel, is_dir)
            }
        }
    }
}

impl std::fmt::Debug for WatchFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(),
            Self::Predicate(_) => f.debug_tuple("Predicate").field(&"<fn>").finish(),
        }
    }
}

fn matches_upward(pattern: &GlobPattern, path: &str, min_len: usize) -> bool {
    let mut end = path.len();
    if end < min_len {
        return false;
    }
    loop {
        if pattern.matches(&path[..end]) {
            return true;
        }
        match path[..end].rfind('/') {
            Some(pos) if pos > 0 && pos >= min_len => end = pos,
            _ => return false,
        }
    }
}

#[doc(hidden)]
pub fn normalize(pattern: &str) -> Option<String> {
    if pattern.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in pattern.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment != ".." {
            segments.push(segment);
        } else {
            segments.pop()?;
        }
    }
    if segments.is_empty() {
        Some(".".to_owned())
    } else {
        Some(segments.join("/"))
    }
}

/// Extract static directory prefix before the first glob metacharacter segment,
/// along with whether the entire pattern is a pure literal without dangling backslashes.
#[doc(hidden)]
pub fn scan_base_and_literal(pattern: &str) -> (String, bool) {
    if pattern == "." {
        return (String::new(), true);
    }
    let mut base_segments: Vec<String> = Vec::new();
    let mut is_pure_literal = true;
    for seg in pattern.split('/') {
        let (has_meta, has_dangling_backslash) = inspect_segment(seg);
        if has_dangling_backslash {
            is_pure_literal = false;
        }
        if has_meta {
            is_pure_literal = false;
            break;
        }
        base_segments.push(unescape_glob(seg));
    }
    (base_segments.join("/"), is_pure_literal)
}

fn inspect_segment(segment: &str) -> (bool, bool) {
    let mut chars = segment.chars();
    let mut has_meta = false;
    let mut has_dangling_backslash = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            if chars.next().is_none() {
                has_dangling_backslash = true;
            }
            continue;
        }
        if matches!(c, '*' | '?' | '[') {
            has_meta = true;
        }
    }
    (has_meta, has_dangling_backslash)
}

fn unescape_glob(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

struct Rule {
    negated: bool,
    /// `None` represents normalized `"."` (at the trie root) or a pure literal rule without
    /// dangling backslashes (at its `base` node), both of which match in O(1) once reached.
    pattern: Option<GlobPattern>,
    base_len: usize,
}

#[derive(Default)]
struct RuleTrieNode {
    /// Rule indices in strictly descending order so scans can early-exit on `rule_idx <= best_match`.
    rules: Vec<usize>,
    /// Highest index of a positive (non-negated) rule stored directly on this node.
    max_positive_index: Option<usize>,
    /// Highest index of a positive (non-negated) rule stored on this node or any descendant.
    subtree_max_positive_index: Option<usize>,
    children: HashMap<String, RuleTrieNode>,
}

impl RuleTrieNode {
    fn finalize(&mut self) -> Option<usize> {
        self.rules.reverse();
        let mut subtree_max = self.max_positive_index;
        for child in self.children.values_mut() {
            if let Some(child_max) = child.finalize() {
                subtree_max = Some(subtree_max.map_or(child_max, |cur| cur.max(child_max)));
            }
        }
        self.subtree_max_positive_index = subtree_max;
        subtree_max
    }
}

/// Compiled zero-regex segment prefix trie for O(depth) watch filter matching and O(1)
/// post-walk directory descent checks with zero per-event heap allocations.
struct PatternTrie {
    rules: Vec<Rule>,
    root: RuleTrieNode,
}

impl PatternTrie {
    fn compile(entries: &[String]) -> FsResult<Self> {
        let mut rules: Vec<Rule> = Vec::with_capacity(entries.len());
        let mut root = RuleTrieNode::default();

        for (idx, entry) in entries.iter().enumerate() {
            let (negated, raw) = match entry.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, entry.as_str()),
            };
            let Some(pattern) = normalize(raw) else {
                return Err(FsError::new(
                    FsErrorCode::InvalidPath,
                    None,
                    format!("filter entry {entry:?} leads outside the watched directory"),
                ));
            };
            let (base, is_pure_literal) = scan_base_and_literal(&pattern);
            let base_len = base.len();
            let compiled = if pattern == "." || is_pure_literal {
                None
            } else {
                Some(GlobPattern::compile(&pattern))
            };
            rules.push(Rule {
                negated,
                pattern: compiled,
                base_len,
            });

            let mut node = &mut root;
            if !base.is_empty() {
                for seg in base.split('/') {
                    node = node.children.entry(seg.to_owned()).or_default();
                }
            }
            node.rules.push(idx);
            if !negated {
                node.max_positive_index = Some(idx);
            }
        }

        root.finalize();
        Ok(Self { rules, root })
    }

    #[inline]
    fn visit_node(
        &self,
        node: &RuleTrieNode,
        path: &str,
        best_match: &mut Option<usize>,
        ancestor_max_positive: &mut Option<usize>,
    ) {
        if let Some(pos) = node.max_positive_index {
            *ancestor_max_positive = Some(ancestor_max_positive.map_or(pos, |cur| cur.max(pos)));
        }
        for &rule_idx in &node.rules {
            if let Some(best) = *best_match
                && rule_idx <= best
            {
                break;
            }
            let rule = &self.rules[rule_idx];
            let matched = match &rule.pattern {
                None => true,
                Some(glob) => matches_upward(glob, path, rule.base_len),
            };
            if matched {
                *best_match = Some(rule_idx);
                break;
            }
        }
    }

    fn matches(&self, path: &str, is_directory: bool) -> bool {
        let mut best_match: Option<usize> = None;
        let mut ancestor_max_positive: Option<usize> = None;
        let mut node = &self.root;
        let mut reached_exact = true;

        self.visit_node(node, path, &mut best_match, &mut ancestor_max_positive);

        if !path.is_empty() {
            for seg in path.split('/') {
                let Some(child) = node.children.get(seg) else {
                    reached_exact = false;
                    break;
                };
                node = child;
                self.visit_node(node, path, &mut best_match, &mut ancestor_max_positive);
            }
        }

        if let Some(idx) = best_match
            && !self.rules[idx].negated
        {
            return true;
        }
        if !is_directory {
            return false;
        }

        let after = best_match.map_or(0, |i| i + 1);
        let descendant_max_positive = if reached_exact {
            node.subtree_max_positive_index
        } else {
            None
        };
        let max_positive = match (ancestor_max_positive, descendant_max_positive) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        max_positive.is_some_and(|idx| idx >= after)
    }
}

/// Convert a [`WatchFilter`] into a predicate on paths relative to the watched directory.
///
/// Matches `createFilter()` in `packages/fs/core/src/filter.ts`.
pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
    match filter {
        WatchFilter::Predicate(pred) => Ok(Arc::clone(pred)),
        WatchFilter::Patterns(entries) => {
            let trie = PatternTrie::compile(entries)?;
            Ok(Arc::new(move |path: &str, is_directory: bool| {
                trie.matches(path, is_directory)
            }))
        }
    }
}
