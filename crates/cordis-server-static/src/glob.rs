//! Hand-written, zero-regex glob matcher compatible with `picomatch(..., { dot: true })`.
//!
//! Supports `*` (single segment), `?` (single non-`/` char), `**` (zero or more segments),
//! `[...]` character classes (with `!`/`^` negation and ranges), `{a,b}` brace alternations,
//! and `\` character escapes.

/// Compiled set of exclude glob patterns.
#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
    patterns: Vec<Vec<SegmentPattern>>,
}

#[derive(Debug, Clone)]
enum SegmentPattern {
    Globstar,
    Segment(String),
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
                let segs = trimmed
                    .split('/')
                    .map(|seg| {
                        if seg == "**" {
                            SegmentPattern::Globstar
                        } else {
                            SegmentPattern::Segment(seg.to_owned())
                        }
                    })
                    .collect();
                patterns.push(segs);
            }
        }
        Self { patterns }
    }

    /// Returns `true` if `path` (relative to root, using `/` separators) matches any pattern.
    pub fn is_match(&self, path: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return false;
        }
        let path_segs: Vec<&str> = normalized.split('/').collect();
        self.patterns
            .iter()
            .any(|pat| match_segments(pat, &path_segs))
    }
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

fn match_segments(pat: &[SegmentPattern], segs: &[&str]) -> bool {
    let p_len = pat.len();
    let s_len = segs.len();
    // DP table over (pi, si) — tiny since path depth is small, guarantees O(P * S) worst-case.
    let mut dp = vec![vec![false; s_len + 1]; p_len + 1];
    dp[p_len][s_len] = true;

    for pi in (0..p_len).rev() {
        match &pat[pi] {
            SegmentPattern::Globstar => {
                // `**` matches 0 or more segments.
                for si in (0..=s_len).rev() {
                    dp[pi][si] = dp[pi + 1][si] || (si < s_len && dp[pi][si + 1]);
                }
            }
            SegmentPattern::Segment(seg_pat) => {
                for si in 0..s_len {
                    if dp[pi + 1][si + 1] && match_single_segment(seg_pat, segs[si]) {
                        dp[pi][si] = true;
                    }
                }
            }
        }
    }

    dp[0][0]
}

fn match_single_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    match_chars(&p, &t)
}

fn match_chars(p: &[char], t: &[char]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    while pi < p.len() && p[pi] == '*' {
                        pi += 1;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_char_class(p, pi, t[ti]) {
                        if matched {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if p[pi] == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                ch if ch == t[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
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

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = p[i] == '!' || p[i] == '^';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        let c1 = if p[i] == '\\' && i + 1 < p.len() {
            i += 1;
            p[i]
        } else {
            p[i]
        };
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let c2 = if p[i + 2] == '\\' && i + 3 < p.len() {
                i += 1;
                p[i + 2]
            } else {
                p[i + 2]
            };
            if c1 <= ch && ch <= c2 {
                matched = true;
            }
            i += 3;
        } else {
            if c1 == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}
