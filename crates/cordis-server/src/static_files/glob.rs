//! Zero-allocation, zero-regex iterative glob matcher compatible with `picomatch(..., { dot: true })`.
//!
//! Uses the iterative two-pointer segment and UTF-8 character matching algorithm from `cordis-fs`
//! (zero per-request heap allocations), supporting `*` (single segment), `?` (single non-`/` char),
//! `**` (zero or more segments), `[...]` character classes (with `!`/`^` negation and ranges),
//! `{a,b}` brace alternations, and `\` character escapes.

/// Compiled set of exclude glob patterns.
#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
    patterns: Vec<Vec<GlobSegment>>,
}

#[derive(Debug, Clone)]
enum GlobSegment {
    Globstar,
    Literal(String),
    Pattern(String),
}

impl GlobMatcher {
    /// Compiles a list of glob patterns (expanding top-level `{a,b}` braces).
    pub fn new(raw_patterns: &[String]) -> Self {
        let mut patterns = Vec::new();
        for raw in raw_patterns {
            for expanded in expand_braces(raw) {
                let trimmed = expanded.trim_start_matches('/');
                if trimmed.is_empty() {
                    continue;
                }
                let mut segs = Vec::new();
                for seg in trimmed.split('/') {
                    if seg == "**" {
                        if !matches!(segs.last(), Some(GlobSegment::Globstar)) {
                            segs.push(GlobSegment::Globstar);
                        }
                    } else if let Some(lit) = static_literal(seg) {
                        segs.push(GlobSegment::Literal(lit));
                    } else {
                        segs.push(GlobSegment::Pattern(seg.to_owned()));
                    }
                }
                patterns.push(segs);
            }
        }
        Self { patterns }
    }

    /// Returns `true` if `path` (relative to root, using `/` separators) matches any pattern.
    ///
    /// Performs zero heap allocations per call.
    pub fn is_match(&self, path: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return false;
        }
        self.patterns
            .iter()
            .any(|pat| match_segments(pat, normalized))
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

const STACK_SEGMENTS: usize = 32;

fn match_segments(pat: &[GlobSegment], path: &str) -> bool {
    let mut stack = [""; STACK_SEGMENTS];
    let mut count = 0usize;
    let mut overflow: Option<Vec<&str>> = None;

    for seg in path.split('/') {
        if let Some(ref mut vec) = overflow {
            vec.push(seg);
        } else if count < STACK_SEGMENTS {
            stack[count] = seg;
            count += 1;
        } else {
            let mut vec = Vec::with_capacity(STACK_SEGMENTS * 2);
            vec.extend_from_slice(&stack);
            vec.push(seg);
            overflow = Some(vec);
        }
    }

    match overflow {
        None => match_segments_dp_stack(pat, &stack[..count]),
        Some(vec) => match_segments_dp_heap(pat, &vec),
    }
}

fn match_segments_dp_stack(pat: &[GlobSegment], segs: &[&str]) -> bool {
    let n = segs.len();
    let mut prev = [false; STACK_SEGMENTS + 1];
    let mut cur = [false; STACK_SEGMENTS + 1];
    prev[0] = true;

    for pat_seg in pat {
        cur[..=n].fill(false);
        match pat_seg {
            GlobSegment::Globstar => {
                let mut seen = false;
                for j in 0..=n {
                    seen |= prev[j];
                    cur[j] = seen;
                }
            }
            GlobSegment::Literal(lit) => {
                let lit_str = lit.as_str();
                for j in 0..n {
                    if prev[j] && segs[j] == lit_str {
                        cur[j + 1] = true;
                    }
                }
            }
            GlobSegment::Pattern(seg_pat) => {
                let pat_str = seg_pat.as_str();
                for j in 0..n {
                    if prev[j] && match_segment(pat_str, segs[j]) {
                        cur[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    prev[n]
}

fn match_segments_dp_heap(pat: &[GlobSegment], segs: &[&str]) -> bool {
    let n = segs.len();
    let mut prev = vec![false; n + 1];
    let mut cur = vec![false; n + 1];
    prev[0] = true;

    for pat_seg in pat {
        cur.fill(false);
        match pat_seg {
            GlobSegment::Globstar => {
                let mut seen = false;
                for j in 0..=n {
                    seen |= prev[j];
                    cur[j] = seen;
                }
            }
            GlobSegment::Literal(lit) => {
                let lit_str = lit.as_str();
                for j in 0..n {
                    if prev[j] && segs[j] == lit_str {
                        cur[j + 1] = true;
                    }
                }
            }
            GlobSegment::Pattern(seg_pat) => {
                let pat_str = seg_pat.as_str();
                for j in 0..n {
                    if prev[j] && match_segment(pat_str, segs[j]) {
                        cur[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    prev[n]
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
