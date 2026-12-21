//! Zero-allocation, zero-regex iterative glob matcher compatible with POSIX globs
//! and `picomatch(..., { dot: true })`.
//!
//! Uses an O(1)-space iterative two-pointer segment matcher for all path depths and
//! an ASCII byte-slice fast path with UTF-8 fallback, supporting `*` (single segment),
//! `?` (single non-`/` char), `**` (zero or more segments), `[...]` character classes
//! (with `!`/`^` negation and ranges), `{a,b}` brace alternations (in [`GlobMatcher`]),
//! and `\` character escapes.

/// Compiled single-pattern glob using O(1)-space iterative two-pointer matching.
#[derive(Debug, Clone)]
pub struct GlobPattern {
    segments: Vec<GlobSegment>,
}

#[derive(Debug, Clone)]
enum GlobSegment {
    Globstar,
    Literal(String),
    Pattern(String),
}

impl GlobPattern {
    /// Compiles a single slash-separated glob pattern.
    ///
    /// Literal `"."` compiles as a literal `"."` segment.
    pub fn compile(pattern: &str) -> Self {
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
        Self { segments }
    }

    /// Returns `true` if `path` (using `/` separators) matches this compiled pattern.
    ///
    /// Performs zero heap allocations per call.
    pub fn matches(&self, path: &str) -> bool {
        match_segments(&self.segments, path)
    }
}

/// Compiled set of glob patterns with `{a,b}` brace expansion and `picomatch` `{ dot: true }` semantics.
#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
    patterns: Vec<GlobPattern>,
}

impl GlobMatcher {
    /// Compiles a list of glob patterns, expanding `{a,b}` brace alternations and trimming leading `/`.
    pub fn new(raw_patterns: &[String]) -> Self {
        let mut patterns = Vec::new();
        for raw in raw_patterns {
            for expanded in expand_braces(raw) {
                let trimmed = expanded.trim_start_matches('/');
                if trimmed.is_empty() {
                    continue;
                }
                patterns.push(GlobPattern::compile(trimmed));
            }
        }
        Self { patterns }
    }

    /// Returns `true` if `path` (relative to root, using `/` separators) matches any pattern.
    ///
    /// Leading `/` characters are trimmed; empty paths never match.
    /// Performs zero heap allocations per call.
    pub fn is_match(&self, path: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return false;
        }
        self.patterns.iter().any(|pat| pat.matches(normalized))
    }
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

fn expand_braces(pattern: &str) -> Vec<String> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            let mut depth = 0usize;
            let mut close = None;
            let mut parts = Vec::new();
            let mut part_start = i + 1;
            let mut j = i;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            parts.push(&pattern[part_start..j]);
                            close = Some(j);
                            break;
                        }
                    }
                    b',' if depth == 1 => {
                        parts.push(&pattern[part_start..j]);
                        part_start = j + 1;
                    }
                    _ => {}
                }
                j += 1;
            }
            if let Some(close_idx) = close {
                let prefix = &pattern[..i];
                let suffix = &pattern[close_idx + 1..];
                let mut results = Vec::new();
                for part in parts {
                    let combined = format!("{prefix}{part}{suffix}");
                    results.extend(expand_braces(&combined));
                }
                return results;
            }
        }
        i += 1;
    }
    vec![pattern.to_owned()]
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

#[inline]
fn match_segment(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        match_segment_ascii(pattern.as_bytes(), text.as_bytes())
    } else {
        match_segment_utf8(pattern, text)
    }
}

fn match_segment_ascii(p: &[u8], t: &[u8]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    while pi < p.len() && p[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == p.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' => {
                    if pi + 1 < p.len() && p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => match match_bracket_ascii(&p[pi + 1..], t[ti]) {
                    Some((true, consumed)) => {
                        pi = pi + 1 + consumed;
                        ti += 1;
                        continue;
                    }
                    Some((false, _)) => {}
                    None => {
                        if t[ti] == b'[' {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                    }
                },
                pc => {
                    if pc == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_bracket_ascii(p: &[u8], ch: u8) -> Option<(bool, usize)> {
    let first = *p.first()?;
    let negated = matches!(first, b'!' | b'^');
    let mut i = usize::from(negated);
    let mut matched = false;
    let mut has_item = false;
    while i < p.len() {
        let c = p[i];
        if c == b']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        has_item = true;
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if c <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
            continue;
        }
        if c == ch {
            matched = true;
        }
        i += 1;
    }
    None
}

fn match_segment_utf8(pattern: &str, text: &str) -> bool {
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
        if let (Some((_, '-')), Some((_, end))) = (lookahead.next(), lookahead.next())
            && end != ']'
        {
            if c <= ch && ch <= end {
                matched = true;
            }
            chars.next();
            chars.next();
            continue;
        }
        if c == ch {
            matched = true;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn glob_pattern_dot_matches_literal_dot_only() {
        let dot = GlobPattern::compile(".");
        assert!(dot.matches("."));
        assert!(!dot.matches("a"));
        assert!(!dot.matches("any/nested/path.txt"));
    }

    #[test]
    fn glob_matcher_supports_picomatch_dot_true_patterns_and_braces() {
        let m = GlobMatcher::new(&[
            "**/.*".to_owned(),
            "sub/**".to_owned(),
            "*.html".to_owned(),
            "private/*".to_owned(),
            "blocked-root.txt".to_owned(),
            "{a,b}.txt".to_owned(),
            "/leading/{x,{y,z}}.md".to_owned(),
        ]);

        assert!(m.is_match(".secret"));
        assert!(m.is_match("nested/.env"));
        assert!(m.is_match("/nested/.env"));
        assert!(m.is_match("sub/index.html"));
        assert!(m.is_match("sub/deep/file.txt"));
        assert!(m.is_match("hello.html"));
        assert!(!m.is_match("dir/hello.html"));
        assert!(m.is_match("private/hidden.txt"));
        assert!(!m.is_match("private/nested/hidden.txt"));
        assert!(m.is_match("blocked-root.txt"));
        assert!(m.is_match("a.txt"));
        assert!(m.is_match("b.txt"));
        assert!(m.is_match("leading/x.md"));
        assert!(m.is_match("leading/y.md"));
        assert!(m.is_match("leading/z.md"));
        assert!(!m.is_match("public.txt"));
        assert!(!m.is_match(""));
        assert!(!m.is_match("/"));
        assert!(!GlobMatcher::default().is_match("a.txt"));
    }

    #[test]
    fn glob_matcher_handles_deep_paths_over_stack_threshold() {
        let deep_segments: Vec<String> = (0..40).map(|i| format!("seg{i}")).collect();
        let deep_path = deep_segments.join("/");
        let matcher = GlobMatcher::new(&["**/*39".to_owned()]);
        assert!(matcher.is_match(&deep_path));

        let exact_deep = GlobMatcher::new(std::slice::from_ref(&deep_path));
        assert!(exact_deep.is_match(&deep_path));
        assert!(!exact_deep.is_match(&format!("{deep_path}/extra")));

        let mid_wildcard = GlobMatcher::new(&["seg0/**/seg20/**/seg39".to_owned()]);
        assert!(mid_wildcard.is_match(&deep_path));
    }

    #[test]
    fn glob_matcher_handles_utf8_and_dotfiles() {
        let utf8_glob = GlobMatcher::new(&["文档/**/报告-?.txt".to_owned()]);
        assert!(utf8_glob.is_match("文档/2026/报告-甲.txt"));
        assert!(!utf8_glob.is_match("文档/2026/报告-甲乙.txt"));

        let bracket_utf8 = GlobMatcher::new(&["caf[éè]/file.txt".to_owned()]);
        assert!(bracket_utf8.is_match("café/file.txt"));
        assert!(bracket_utf8.is_match("cafè/file.txt"));
        assert!(!bracket_utf8.is_match("cafe/file.txt"));

        // Matches picomatch `{ dot: true }` semantics.
        let dot_glob = GlobMatcher::new(&["**/*.env".to_owned()]);
        assert!(dot_glob.is_match(".hidden/app.env"));
        assert!(dot_glob.is_match(".env"));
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
}
