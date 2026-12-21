use std::sync::Arc;

use crate::error::{FsError, FsErrorCode, FsResult};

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

fn contains(base: &str, path: &str) -> bool {
    base.is_empty()
        || path == base
        || (path.len() > base.len()
            && path.starts_with(base)
            && path.as_bytes()[base.len()] == b'/')
}

fn matches_upward(pattern: &GlobPattern, path: &str) -> bool {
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

/// Extract static directory prefix before the first glob metacharacter segment.
fn scan_base(pattern: &str) -> String {
    if pattern == "." {
        return String::new();
    }
    let mut base_segments: Vec<String> = Vec::new();
    for seg in pattern.split('/') {
        if has_glob_meta(seg) {
            break;
        }
        base_segments.push(unescape_glob(seg));
    }
    base_segments.join("/")
}

fn has_glob_meta(segment: &str) -> bool {
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let _ = chars.next();
            continue;
        }
        if matches!(c, '*' | '?' | '[') {
            return true;
        }
    }
    false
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

fn static_literal(segment: &str) -> Option<String> {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next()?;
                out.push(next);
            }
            '*' | '?' | '[' => return None,
            _ => out.push(c),
        }
    }
    Some(out)
}

#[derive(Clone)]
enum GlobSegment {
    Globstar,
    Literal(String),
    Pattern(String),
}

#[derive(Clone)]
struct GlobPattern {
    match_all: bool,
    segments: Vec<GlobSegment>,
}

impl GlobPattern {
    fn compile(pattern: &str) -> Self {
        if pattern == "." {
            return Self {
                match_all: true,
                segments: Vec::new(),
            };
        }
        let mut segments = Vec::new();
        for seg in pattern.split('/') {
            if seg == "**" {
                if !matches!(segments.last(), Some(GlobSegment::Globstar)) {
                    segments.push(GlobSegment::Globstar);
                }
            } else if let Some(lit) = static_literal(seg) {
                segments.push(GlobSegment::Literal(lit));
            } else {
                segments.push(GlobSegment::Pattern(seg.to_owned()));
            }
        }
        Self {
            match_all: false,
            segments,
        }
    }

    fn matches(&self, path: &str) -> bool {
        if self.match_all {
            return true;
        }
        match_segments(&self.segments, path)
    }
}

#[inline]
fn next_segment(path: &str, pos: usize) -> (&str, Option<usize>) {
    match path[pos..].find('/') {
        Some(rel_slash) => (&path[pos..pos + rel_slash], Some(pos + rel_slash + 1)),
        None => (&path[pos..], None),
    }
}

fn match_segments(pat: &[GlobSegment], path: &str) -> bool {
    let mut pi = 0;
    let mut pos: Option<usize> = Some(0);
    let mut star_pi: Option<usize> = None;
    let mut star_pos: Option<usize> = None;

    while let Some(cur_pos) = pos {
        if pi < pat.len() {
            match &pat[pi] {
                GlobSegment::Globstar => {
                    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
                        pi += 1;
                    }
                    if pi == pat.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_pos = Some(cur_pos);
                    continue;
                }
                GlobSegment::Literal(lit) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if lit == seg {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
                GlobSegment::Pattern(seg_pat) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if match_segment(seg_pat, seg) {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
            }
        }

        if let (Some(sp), Some(spos)) = (star_pi, star_pos) {
            let (_, next_star_pos) = next_segment(path, spos);
            star_pos = next_star_pos;
            pos = next_star_pos;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
        pi += 1;
    }
    pi == pat.len()
}

fn match_segment(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < text.len() {
        if pi < pattern.len() {
            let pc = pattern[pi..].chars().next().expect("valid utf-8 boundary");
            match pc {
                '*' => {
                    while pi < pattern.len() && p_bytes[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == pattern.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    pi += 1;
                    ti += tc.len_utf8();
                    continue;
                }
                '\\' => {
                    let next_pi = pi + 1;
                    if let Some(esc) = pattern[next_pi..].chars().next() {
                        let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                        if esc == tc {
                            pi = next_pi + esc.len_utf8();
                            ti += tc.len_utf8();
                            continue;
                        }
                    }
                }
                '[' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    match match_bracket(&pattern[pi + 1..], tc) {
                        Some((true, consumed)) => {
                            pi = pi + 1 + consumed;
                            ti += tc.len_utf8();
                            continue;
                        }
                        Some((false, _)) => {}
                        None => {
                            if tc == '[' {
                                pi += 1;
                                ti += 1;
                                continue;
                            }
                        }
                    }
                }
                _ => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    if pc == tc {
                        pi += pc.len_utf8();
                        ti += tc.len_utf8();
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            let tc = text[star_ti..]
                .chars()
                .next()
                .expect("valid utf-8 boundary");
            star_ti += tc.len_utf8();
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_bracket(p: &str, ch: char) -> Option<(bool, usize)> {
    let mut chars = p.char_indices().peekable();
    let (_, first) = *chars.peek()?;
    let negated = matches!(first, '!' | '^');
    if negated {
        chars.next();
    }
    let mut matched = false;
    let mut has_item = false;
    while let Some((idx, c)) = chars.next() {
        if c == ']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, idx + 1));
        }
        has_item = true;
        let mut lookahead = chars.clone();
        if let (Some((_, '-')), Some((_, end))) = (lookahead.next(), lookahead.next()) {
            if end != ']' {
                if c <= ch && ch <= end {
                    matched = true;
                }
                chars.next();
                chars.next();
                continue;
            }
        }
        if c == ch {
            matched = true;
        }
    }
    None
}

struct Rule {
    negated: bool,
    pattern: GlobPattern,
    base: String,
}

/// Convert a [`WatchFilter`] into a predicate on paths relative to the watched directory.
///
/// Matches `createFilter()` in `packages/fs/core/src/filter.ts`.
pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
    match filter {
        WatchFilter::Predicate(pred) => Ok(Arc::clone(pred)),
        WatchFilter::Patterns(entries) => {
            let mut rules: Vec<Rule> = Vec::with_capacity(entries.len());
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
                let base = scan_base(&pattern);
                rules.push(Rule {
                    negated,
                    pattern: GlobPattern::compile(&pattern),
                    base,
                });
            }
            Ok(Arc::new(move |path: &str, is_directory: bool| {
                let mut matched_index: Option<usize> = None;
                for (idx, rule) in rules.iter().enumerate().rev() {
                    if matches_upward(&rule.pattern, path) {
                        matched_index = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = matched_index {
                    if !rules[idx].negated {
                        return true;
                    }
                }
                let after = matched_index.map(|i| i + 1).unwrap_or(0);
                is_directory
                    && rules[after..]
                        .iter()
                        .any(|r| !r.negated && (contains(&r.base, path) || contains(path, &r.base)))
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
        assert!(GlobPattern::compile(".").matches("any/nested/path.txt"));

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
}
