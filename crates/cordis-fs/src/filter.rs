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

#[derive(Clone)]
enum GlobSegment {
    Globstar,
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
        let segments = pattern
            .split('/')
            .map(|seg| {
                if seg == "**" {
                    GlobSegment::Globstar
                } else {
                    GlobSegment::Pattern(seg.to_owned())
                }
            })
            .collect();
        Self {
            match_all: false,
            segments,
        }
    }

    fn matches(&self, path: &str) -> bool {
        if self.match_all {
            return true;
        }
        let parts: Vec<&str> = path.split('/').collect();
        match_segments(&self.segments, &parts)
    }
}

fn match_segments(pat: &[GlobSegment], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    match &pat[0] {
        GlobSegment::Globstar => {
            // `**` matches zero or more path segments.
            if match_segments(&pat[1..], path) {
                return true;
            }
            if !path.is_empty() {
                return match_segments(pat, &path[1..]);
            }
            false
        }
        GlobSegment::Pattern(seg_pat) => {
            if path.is_empty() {
                return false;
            }
            match_segment(seg_pat, path[0]) && match_segments(&pat[1..], &path[1..])
        }
    }
}

fn match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    match_chars(&p, &t)
}

fn match_chars(p: &[char], t: &[char]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    while pi < p.len() {
        match p[pi] {
            '*' => {
                while pi < p.len() && p[pi] == '*' {
                    pi += 1;
                }
                if pi == p.len() {
                    return true;
                }
                for next_ti in ti..=t.len() {
                    if match_chars(&p[pi..], &t[next_ti..]) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ti >= t.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '\\' => {
                pi += 1;
                if pi >= p.len() || ti >= t.len() || p[pi] != t[ti] {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '[' => {
                if ti >= t.len() {
                    return false;
                }
                if let Some((matched, next_pi)) = match_bracket(&p[pi + 1..], t[ti]) {
                    if !matched {
                        return false;
                    }
                    pi = pi + 1 + next_pi;
                    ti += 1;
                } else {
                    if p[pi] != t[ti] {
                        return false;
                    }
                    pi += 1;
                    ti += 1;
                }
            }
            ch => {
                if ti >= t.len() || ch != t[ti] {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == t.len()
}

fn match_bracket(p: &[char], ch: char) -> Option<(bool, usize)> {
    if p.is_empty() {
        return None;
    }
    let mut i = 0;
    let negated = matches!(p[0], '!' | '^');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let start = i;
    while i < p.len() {
        if p[i] == ']' && i > start {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        let c = p[i];
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let end = p[i + 2];
            if c <= ch && ch <= end {
                matched = true;
            }
            i += 3;
        } else {
            if c == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

struct Rule {
    negated: bool,
    pattern: GlobPattern,
    base: String,
    upward: bool,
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
                    upward: true,
                });
            }
            for rule in rules.iter_mut().rev() {
                if !rule.negated {
                    break;
                }
                rule.upward = false;
            }
            Ok(Arc::new(move |path: &str, is_directory: bool| {
                let mut matched_index: Option<usize> = None;
                for (idx, rule) in rules.iter().enumerate().rev() {
                    let hit = if rule.upward {
                        matches_upward(&rule.pattern, path)
                    } else {
                        rule.pattern.matches(path)
                    };
                    if hit {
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
