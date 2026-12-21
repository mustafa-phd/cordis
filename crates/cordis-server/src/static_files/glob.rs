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
