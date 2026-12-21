use std::collections::{BTreeMap, BTreeSet};

use super::types::{FlatToken, RouteParams, decode_uri_component};

/// Maximum matcher state transitions per complex-branch match to bound backtracking.
const MAX_MATCH_STEPS: usize = 16_384;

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

pub(super) fn match_complex_tokens(
    pathname: &str,
    prefix: &str,
    tokens: &[FlatToken],
) -> Option<RouteParams> {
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

pub(super) fn strip_prefix<'a>(pathname: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(pathname)
    } else {
        pathname.strip_prefix(prefix)
    }
}
