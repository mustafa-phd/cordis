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

fn normalize(pattern: &str) -> Option<String> {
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
fn scan_base_and_literal(pattern: &str) -> (String, bool) {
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn posix_glob_semantics_and_utf8() {
        // Basic wildcards
        assert!(GlobPattern::compile("*.ts").matches("index.ts"));
        assert!(!GlobPattern::compile("*.ts").matches("index.js"));
        assert!(GlobPattern::compile("a?c").matches("abc"));
        assert!(!GlobPattern::compile("a?c").matches("ac"));
        assert!(GlobPattern::compile("***").matches(""));
        assert!(GlobPattern::compile(".").matches("."));
        assert!(!GlobPattern::compile(".").matches("any/nested/path.txt"));
        let dot_filter = create_filter(&WatchFilter::Patterns(vec![".".to_owned()])).unwrap();
        assert!(dot_filter("any/nested/path.txt", false));

        // Globstar zero, one, and many segments
        let gs = GlobPattern::compile("src/**/index.ts");
        assert!(gs.matches("src/index.ts"));
        assert!(gs.matches("src/a/index.ts"));
        assert!(gs.matches("src/a/b/c/index.ts"));
        assert!(!gs.matches("lib/a/index.ts"));

        // Consecutive and trailing globstars
        assert!(GlobPattern::compile("a/**/**/b").matches("a/b"));
        assert!(GlobPattern::compile("a/**/**/b").matches("a/x/y/b"));
        assert!(GlobPattern::compile("a/**").matches("a"));
        assert!(GlobPattern::compile("a/**").matches("a/b/c"));

        // Backslash escapes and dangling backslash
        assert!(GlobPattern::compile(r"a\*b").matches("a*b"));
        assert!(!GlobPattern::compile(r"a\*b").matches("axxxb"));
        assert!(GlobPattern::compile(r"*\?").matches("foo?"));
        assert!(!GlobPattern::compile(r"*\?").matches("foox"));
        assert!(GlobPattern::compile(r"a\\b").matches(r"a\b"));
        assert!(!GlobPattern::compile(r"a\").matches("a"));
        assert!(!GlobPattern::compile(r"*\").matches("a"));

        // Bracket ranges, negated brackets, literal ], trailing -, unclosed [
        assert!(GlobPattern::compile("[a-z].txt").matches("m.txt"));
        assert!(!GlobPattern::compile("[a-z].txt").matches("M.txt"));
        assert!(GlobPattern::compile("[!a-z].txt").matches("M.txt"));
        assert!(!GlobPattern::compile("[!a-z].txt").matches("m.txt"));
        assert!(GlobPattern::compile("[^0-9].txt").matches("x.txt"));
        assert!(!GlobPattern::compile("[^0-9].txt").matches("5.txt"));
        assert!(GlobPattern::compile("[]a].txt").matches("].txt"));
        assert!(GlobPattern::compile("[]a].txt").matches("a.txt"));
        assert!(GlobPattern::compile("[!]].txt").matches("a.txt"));
        assert!(!GlobPattern::compile("[!]].txt").matches("].txt"));
        assert!(GlobPattern::compile("[a-].txt").matches("-.txt"));
        assert!(GlobPattern::compile("[a-].txt").matches("a.txt"));
        assert!(GlobPattern::compile("[abc").matches("[abc"));
        assert!(!GlobPattern::compile("[abc").matches("a"));
        assert!(GlobPattern::compile("[").matches("["));
        assert!(GlobPattern::compile("[]").matches("[]"));

        // Multi-byte UTF-8
        assert!(GlobPattern::compile("café/?/*.rs").matches("café/🦀/main.rs"));
        assert!(GlobPattern::compile("[α-ω]*").matches("βeta"));
        assert!(!GlobPattern::compile("[!α-ω]*").matches("βeta"));
    }

    #[test]
    fn trailing_negated_rules_exclude_descendants_in_single_pass() {
        let filter = WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned()]);
        let pred = create_filter(&filter).unwrap();
        assert!(!pred("node_modules", true));
        assert!(!pred("node_modules/pkg", true));
        assert!(!pred("node_modules/pkg/index.js", false));
        assert!(pred("src", true));
        assert!(pred("src/index.ts", false));
    }

    #[test]
    fn adversarial_wildcard_and_globstar_patterns_are_fast() {
        let char_pat = GlobPattern::compile("*a*a*a*a*a*a*b");
        let long_a = "a".repeat(32);
        let long_ab = format!("{}b", "a".repeat(31));

        let t0 = Instant::now();
        assert!(!char_pat.matches(&long_a));
        let char_elapsed = t0.elapsed();
        assert!(char_pat.matches(&long_ab));

        let seg_pat = GlobPattern::compile("**/a/**/a/**/a/**/a/**/b");
        let deep_a = vec!["a"; 24].join("/");
        let deep_ab = format!("{deep_a}/b");

        let t1 = Instant::now();
        assert!(!seg_pat.matches(&deep_a));
        let seg_elapsed = t1.elapsed();
        assert!(seg_pat.matches(&deep_ab));

        #[cfg(not(debug_assertions))]
        {
            assert!(
                char_elapsed.as_micros() < 1_000,
                "expected *a*a*a*a*a*a*b on 32-char input < 1ms, took {char_elapsed:?}"
            );
            assert!(
                seg_elapsed.as_micros() < 1_000,
                "expected **/a/**/a/**/a/**/a/**/b at depth 24 < 1ms, took {seg_elapsed:?}"
            );
        }
        #[cfg(debug_assertions)]
        {
            let _ = (char_elapsed, seg_elapsed);
        }
    }

    #[test]
    fn fifty_one_rules_depth_20_is_fast() {
        let mut patterns = vec!["**".to_owned()];
        for i in 0..50 {
            patterns.push(format!("!ignored_{i:02}/**/*.tmp"));
        }
        let pred = create_filter(&WatchFilter::Patterns(patterns)).unwrap();
        let deep_path = (0..20)
            .map(|i| format!("dir_{i:02}"))
            .collect::<Vec<_>>()
            .join("/")
            + "/index.ts";

        let t0 = Instant::now();
        assert!(pred(&deep_path, false));
        let elapsed = t0.elapsed();

        #[cfg(not(debug_assertions))]
        assert!(
            elapsed.as_micros() < 500,
            "expected 51 rules at depth 20 < 0.50ms, took {elapsed:?}"
        );
        #[cfg(debug_assertions)]
        let _ = elapsed;
    }

    fn reference_contains(base: &str, path: &str) -> bool {
        base.is_empty()
            || path == base
            || (path.len() > base.len()
                && path.starts_with(base)
                && path.as_bytes()[base.len()] == b'/')
    }

    fn reference_matches_upward(pattern: Option<&GlobPattern>, path: &str) -> bool {
        let Some(pattern) = pattern else {
            return true;
        };
        let mut end = path.len();
        loop {
            if pattern.matches(&path[..end]) {
                return true;
            }
            match path[..end].rfind('/') {
                Some(pos) if pos > 0 => end = pos,
                _ => return false,
            }
        }
    }

    fn reference_create_filter(entries: &[String]) -> FsResult<FilterPredicate> {
        struct RefRule {
            negated: bool,
            pattern: Option<GlobPattern>,
            base: String,
        }
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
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
            let (base, _) = scan_base_and_literal(&pattern);
            let compiled = if pattern == "." {
                None
            } else {
                Some(GlobPattern::compile(&pattern))
            };
            rules.push(RefRule {
                negated,
                pattern: compiled,
                base,
            });
        }
        Ok(Arc::new(move |path: &str, is_directory: bool| {
            let mut matched_index: Option<usize> = None;
            for (idx, rule) in rules.iter().enumerate().rev() {
                if reference_matches_upward(rule.pattern.as_ref(), path) {
                    matched_index = Some(idx);
                    break;
                }
            }
            if let Some(idx) = matched_index
                && !rules[idx].negated
            {
                return true;
            }
            let after = matched_index.map(|i| i + 1).unwrap_or(0);
            is_directory
                && rules[after..].iter().any(|r| {
                    !r.negated
                        && (reference_contains(&r.base, path) || reference_contains(path, &r.base))
                })
        }))
    }

    fn assert_parity(patterns: &[&str], paths: &[&str]) {
        let owned: Vec<String> = patterns.iter().map(|s| (*s).to_owned()).collect();
        let actual = create_filter(&WatchFilter::Patterns(owned.clone())).unwrap();
        let expected = reference_create_filter(&owned).unwrap();
        let compiled = CompiledWatchFilter::compile(&WatchFilter::Patterns(owned)).unwrap();
        for &path in paths {
            for is_dir in [false, true] {
                let exp = expected(path, is_dir);
                assert_eq!(
                    actual(path, is_dir),
                    exp,
                    "create_filter mismatch for patterns={patterns:?}, path={path:?}, is_dir={is_dir}"
                );
                assert_eq!(
                    compiled.matches(path, is_dir),
                    exp,
                    "CompiledWatchFilter mismatch for patterns={patterns:?}, path={path:?}, is_dir={is_dir}"
                );
            }
        }
    }

    #[test]
    fn nested_negations_and_reinclusions_parity() {
        let patterns = &[
            "**",
            "!dist",
            "dist/keep",
            "!dist/keep/tmp",
            "dist/keep/tmp/important.txt",
            "!dist/keep/tmp/important.txt",
            "dist/keep/tmp/important.txt",
        ];
        let paths = &[
            "",
            "src",
            "src/index.ts",
            "dist",
            "dist/app.js",
            "dist/other",
            "dist/other/file.js",
            "dist/keep",
            "dist/keep/a.js",
            "dist/keep/tmp",
            "dist/keep/tmp/junk.log",
            "dist/keep/tmp/sub",
            "dist/keep/tmp/important.txt",
            "dist/keep/tmp/important.txt/nested",
        ];
        assert_parity(patterns, paths);

        let pred = create_filter(&WatchFilter::Patterns(
            patterns.iter().map(|s| (*s).to_owned()).collect(),
        ))
        .unwrap();
        assert!(pred("dist", true));
        assert!(!pred("dist", false));
        assert!(!pred("dist/other", true));
        assert!(pred("dist/keep", true));
        assert!(pred("dist/keep/a.js", false));
        assert!(pred("dist/keep/tmp", true));
        assert!(!pred("dist/keep/tmp", false));
        assert!(!pred("dist/keep/tmp/sub", true));
        assert!(pred("dist/keep/tmp/important.txt", false));
    }

    #[test]
    fn directory_descent_covers_ancestor_and_descendant_positive_rules() {
        // Ancestor positive wildcard (contains(&r.base, path))
        assert_parity(
            &["**", "!dist", "**/*.keep"],
            &["", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"],
        );
        assert_parity(
            &["**", "!dist", "dist/**/*.keep"],
            &[
                "",
                "src",
                "dist",
                "dist/sub",
                "dist/sub/a.keep",
                "dist/sub/a.tmp",
            ],
        );

        // Descendant positive rule (contains(path, &r.base)) with sibling pruning
        assert_parity(
            &["!a/b", "a/b/d/file.txt"],
            &[
                "",
                "a",
                "a/b",
                "a/b/c",
                "a/b/c/file.txt",
                "a/b/d",
                "a/b/d/file.txt",
                "a/b/",
            ],
        );

        // Positive rule before negation does not re-enable directory descent
        assert_parity(
            &["a/b/d/file.txt", "!a/b"],
            &["", "a", "a/b", "a/b/d", "a/b/d/file.txt"],
        );

        // Empty pattern list matches nothing
        assert_parity(&[], &["", "a", "a/b"]);
    }

    #[test]
    fn escaped_literals_and_dangling_backslashes_parity() {
        let paths = &[
            "",
            "a",
            "a*",
            "a*b",
            "axxxb",
            r"a\b",
            r"a\",
            "a/b",
            "a/b/c",
            "src",
            "src/a[bc",
            "src/a?b",
            "src/a*b/nested.txt",
            "src/a",
            "src/a/nested.txt",
            "foo",
            "foo?",
        ];

        assert_parity(&[r"a\*b", r"src/a\[bc", r"src/a\?b", r"a\\b"], paths);
        assert_parity(&[r"a\", r"a\/b", r"*\", r"\", r"a\\\", r"src/a\"], paths);
        assert_parity(&[".", r"!a\*b", r"!src/a\", r"src/a/nested.txt"], paths);
        assert_parity(&["src/a[bc"], paths);

        // Verify dangling backslash never matches its unescaped literal
        let pred = create_filter(&WatchFilter::Patterns(vec![r"a\".to_owned()])).unwrap();
        assert!(!pred("a", false));
        assert!(!pred(r"a\", false));

        // Verify escaped literal matches exact unescaped path and descendants in O(1)
        let esc = create_filter(&WatchFilter::Patterns(vec![r"src/a\*b".to_owned()])).unwrap();
        assert!(esc("src/a*b", false));
        assert!(esc("src/a*b/child.rs", false));
        assert!(!esc("src/axxxb", false));
    }

    #[test]
    fn empty_path_and_root_rules_parity() {
        let paths = &["", "a", "a/b", ".hidden", "/leading"];
        assert_parity(&["."], paths);
        assert_parity(&["!."], paths);
        assert_parity(&[".", "!src"], paths);
        assert_parity(&["*"], paths);
        assert_parity(&["**"], paths);
        assert_parity(&["*.ts"], paths);
        assert_parity(&["!.", "src/main.rs"], paths);
        assert_parity(&["src/main.rs"], paths);
        assert_parity(&["./src/../src/./main.rs"], paths);
    }

    #[test]
    fn invalid_escaping_paths_return_invalid_path_error() {
        for bad in [
            "/etc/passwd",
            "../outside",
            "a/../../outside",
            "!/abs",
            "!..",
        ] {
            let err = match create_filter(&WatchFilter::Patterns(vec![bad.to_owned()])) {
                Ok(_) => panic!("expected InvalidPath for {bad:?}"),
                Err(err) => err,
            };
            assert_eq!(err.code, FsErrorCode::InvalidPath);
            assert!(
                err.message.contains("leads outside the watched directory"),
                "unexpected message for {bad:?}: {}",
                err.message
            );
        }
    }

    #[test]
    fn compiled_predicate_preserves_ancestor_pruning() {
        let compiled = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(
            |rel: &str, is_dir: bool| !(is_dir && rel == "blocked"),
        )))
        .unwrap();
        assert!(compiled.matches("allowed/sub/file.txt", false));
        assert!(!compiled.matches("blocked", true));
        assert!(!compiled.matches("blocked/sub/file.txt", false));
    }

    #[test]
    fn disjoint_base_scaling_is_independent_of_rule_count() {
        let build_filter = |n: usize| {
            let mut patterns = Vec::with_capacity(n + 1);
            patterns.push(".".to_owned());
            for i in 0..n {
                patterns.push(format!("!disjoint_{i:04}/**/*.tmp"));
            }
            create_filter(&WatchFilter::Patterns(patterns)).unwrap()
        };

        let small = build_filter(10);
        let large = build_filter(800);
        let active_file = "active/sub/dir/deep/file.ts";
        let active_dir = "active/sub/dir/deep";

        // Correctness checks on both disjoint and matching paths
        assert!(small(active_file, false));
        assert!(large(active_file, false));
        assert!(large(active_dir, true));
        assert!(!large("disjoint_0799/a/b/c.tmp", false));
        assert!(large("disjoint_0799/a/b/c.rs", false));

        // Directory descent with 800 negated disjoint bases and no trailing positive rules
        let mut dir_patterns = vec![".".to_owned(), "!excluded".to_owned()];
        for i in 0..800 {
            dir_patterns.push(format!("other_{i:04}/nested/file.txt"));
        }
        let dir_filter = create_filter(&WatchFilter::Patterns(dir_patterns)).unwrap();
        assert!(!dir_filter("excluded", true));
        assert!(!dir_filter("excluded/sub", true));
        assert!(dir_filter("other_0500", true));
        assert!(dir_filter("other_0500/nested", true));

        let iters = 10_000u32;
        let t_small = Instant::now();
        for _ in 0..iters {
            assert!(std::hint::black_box(small(active_file, false)));
        }
        let small_elapsed = t_small.elapsed();

        let t_large = Instant::now();
        for _ in 0..iters {
            assert!(std::hint::black_box(large(active_file, false)));
        }
        let large_elapsed = t_large.elapsed();

        let t_dir = Instant::now();
        for _ in 0..iters {
            assert!(!std::hint::black_box(dir_filter("excluded", true)));
        }
        let dir_elapsed = t_dir.elapsed();

        #[cfg(not(debug_assertions))]
        {
            // With O(D) trie lookup, 800 disjoint rules should stay well within 5x of 10 rules
            // (previously ~4900x slower at 200 rules).
            let max_allowed_ns = small_elapsed.as_nanos().max(100_000) * 5;
            assert!(
                large_elapsed.as_nanos() <= max_allowed_ns,
                "800 disjoint rules regressed vs 10 rules: small={small_elapsed:?}, large={large_elapsed:?}"
            );
            assert!(
                dir_elapsed.as_millis() < 50,
                "800-rule directory descent took too long for {iters} calls: {dir_elapsed:?}"
            );
        }
        #[cfg(debug_assertions)]
        let _ = (small_elapsed, large_elapsed, dir_elapsed);
    }
}
