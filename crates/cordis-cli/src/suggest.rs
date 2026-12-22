//! Typo suggestion helpers using restricted Damerau-Levenshtein distance.
//!
//! Mirrors `packages/cli/src/suggest.ts`.

#[derive(Default)]
struct DamerauLevenshteinBufs {
    prev2: Vec<usize>,
    prev: Vec<usize>,
    curr: Vec<usize>,
    a_chars: Vec<char>,
    b_chars: Vec<char>,
    lower_bytes: Vec<u8>,
}

fn damerau_levenshtein_slices<T: PartialEq>(
    a: &[T],
    b: &[T],
    max_distance: usize,
    prev2: &mut Vec<usize>,
    prev1: &mut Vec<usize>,
    curr: &mut Vec<usize>,
) -> usize {
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_distance {
        return max_distance.saturating_add(1);
    }
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    prev2.resize(n + 1, 0);
    prev1.clear();
    prev1.extend(0..=n);
    curr.resize(n + 1, 0);

    for i in 1..=m {
        curr[0] = i;
        let mut row_min = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev1[j] + 1).min(curr[j - 1] + 1).min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
            if best < row_min {
                row_min = best;
            }
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(prev2, prev1);
        std::mem::swap(prev1, curr);
    }

    prev1[n]
}

fn damerau_levenshtein_with_bufs(
    a: &str,
    b: &str,
    max_distance: usize,
    bufs: &mut DamerauLevenshteinBufs,
) -> usize {
    if a == b {
        return 0;
    }
    if max_distance == 0 {
        return 1;
    }
    if a.len().abs_diff(b.len()) > max_distance.saturating_mul(4) {
        return max_distance.saturating_add(1);
    }
    if a.is_ascii() && b.is_ascii() {
        return damerau_levenshtein_slices(
            a.as_bytes(),
            b.as_bytes(),
            max_distance,
            &mut bufs.prev2,
            &mut bufs.prev,
            &mut bufs.curr,
        );
    }
    bufs.a_chars.clear();
    bufs.a_chars.extend(a.chars());
    bufs.b_chars.clear();
    bufs.b_chars.extend(b.chars());
    damerau_levenshtein_slices(
        &bufs.a_chars,
        &bufs.b_chars,
        max_distance,
        &mut bufs.prev2,
        &mut bufs.prev,
        &mut bufs.curr,
    )
}

/// Compute the optimal string alignment (restricted Damerau-Levenshtein) edit distance
/// between `a` and `b`, where single-character adjacent transpositions (e.g. `rnu` -> `run`)
/// count as edit distance 1, stopping early and returning `max_distance.saturating_add(1)`
/// once the distance is guaranteed to exceed `max_distance`.
pub fn damerau_levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    let mut bufs = DamerauLevenshteinBufs::default();
    damerau_levenshtein_with_bufs(a, b, max_distance, &mut bufs)
}

/// Computes optimal string alignment (restricted Damerau-Levenshtein) distance
/// between two strings so single-character transpositions (e.g. `rnu` -> `run`)
/// count as edit distance 1.
pub fn edit_distance(a: &str, b: &str) -> usize {
    damerau_levenshtein(a, b, usize::MAX)
}

/// Find the closest candidate to `input` using case-insensitive restricted Damerau-Levenshtein
/// distance, or `None` if no candidate is within the adaptive threshold
/// `((max_len * 2) / 5).clamp(1, 3)`.
///
/// Ties are broken in favor of the first candidate achieving the lowest distance.
/// Single-character queries only match a case-differing exact candidate.
pub fn find_closest_match<I, S>(input: &str, candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let query = if input.is_ascii() {
        input.to_ascii_lowercase()
    } else {
        input.to_lowercase()
    };
    if query.is_empty() {
        return None;
    }

    let query_is_ascii = query.is_ascii();
    let mut bufs = DamerauLevenshteinBufs::default();
    let query_len = if query_is_ascii {
        query.len()
    } else {
        bufs.a_chars.extend(query.chars());
        bufs.a_chars.len()
    };

    let mut best: Option<String> = None;
    let mut best_distance = usize::MAX;

    for candidate in candidates {
        let candidate_str = candidate.as_ref();
        if candidate_str.is_empty() {
            continue;
        }

        if query_is_ascii && candidate_str.is_ascii() {
            if query_len < 2 {
                if candidate_str.len() == query_len
                    && candidate_str.eq_ignore_ascii_case(&query)
                    && candidate_str != input
                {
                    return Some(candidate_str.to_string());
                }
                continue;
            }
            let max_len = query_len.max(candidate_str.len());
            let max_distance = ((max_len * 2) / 5).clamp(1, 3);
            let bound = max_distance.min(best_distance - 1);
            if query_len.abs_diff(candidate_str.len()) > bound {
                continue;
            }
            bufs.lower_bytes.clear();
            bufs.lower_bytes
                .extend(candidate_str.bytes().map(|b| b.to_ascii_lowercase()));
            let distance = if query.as_bytes() == bufs.lower_bytes.as_slice() {
                0
            } else if bound == 0 {
                1
            } else {
                damerau_levenshtein_slices(
                    query.as_bytes(),
                    &bufs.lower_bytes,
                    bound,
                    &mut bufs.prev2,
                    &mut bufs.prev,
                    &mut bufs.curr,
                )
            };
            if distance <= bound {
                best_distance = distance;
                best = Some(candidate_str.to_string());
                if best_distance == 0 {
                    break;
                }
            }
            continue;
        }

        let normalized = if candidate_str.is_ascii() {
            if query_len < 2 {
                continue;
            }
            let max_len = query_len.max(candidate_str.len());
            let max_distance = ((max_len * 2) / 5).clamp(1, 3);
            let bound = max_distance.min(best_distance - 1);
            if query_len.abs_diff(candidate_str.len()) > bound {
                continue;
            }
            bufs.b_chars.clear();
            bufs.b_chars.extend(
                candidate_str
                    .bytes()
                    .map(|b| char::from(b.to_ascii_lowercase())),
            );
            let distance = if bufs.a_chars == bufs.b_chars {
                0
            } else if bound == 0 {
                1
            } else {
                damerau_levenshtein_slices(
                    &bufs.a_chars,
                    &bufs.b_chars,
                    bound,
                    &mut bufs.prev2,
                    &mut bufs.prev,
                    &mut bufs.curr,
                )
            };
            if distance <= bound {
                best_distance = distance;
                best = Some(candidate_str.to_string());
                if best_distance == 0 {
                    break;
                }
            }
            continue;
        } else {
            candidate_str.to_lowercase()
        };

        if query_len < 2 {
            if normalized == query && candidate_str != input {
                return Some(candidate_str.to_string());
            }
            continue;
        }

        let distance = if query_is_ascii && normalized.is_ascii() {
            let max_len = query_len.max(normalized.len());
            let max_distance = ((max_len * 2) / 5).clamp(1, 3);
            let bound = max_distance.min(best_distance - 1);
            if query_len.abs_diff(normalized.len()) > bound {
                continue;
            }
            let dist = if query == normalized {
                0
            } else if bound == 0 {
                1
            } else {
                damerau_levenshtein_slices(
                    query.as_bytes(),
                    normalized.as_bytes(),
                    bound,
                    &mut bufs.prev2,
                    &mut bufs.prev,
                    &mut bufs.curr,
                )
            };
            if dist > bound {
                continue;
            }
            dist
        } else {
            if bufs.a_chars.is_empty() {
                bufs.a_chars.extend(query.chars());
            }
            bufs.b_chars.clear();
            bufs.b_chars.extend(normalized.chars());
            let max_len = query_len.max(bufs.b_chars.len());
            let max_distance = ((max_len * 2) / 5).clamp(1, 3);
            let bound = max_distance.min(best_distance - 1);
            if query_len.abs_diff(bufs.b_chars.len()) > bound {
                continue;
            }
            let dist = if bufs.a_chars == bufs.b_chars {
                0
            } else if bound == 0 {
                1
            } else {
                damerau_levenshtein_slices(
                    &bufs.a_chars,
                    &bufs.b_chars,
                    bound,
                    &mut bufs.prev2,
                    &mut bufs.prev,
                    &mut bufs.curr,
                )
            };
            if dist > bound {
                continue;
            }
            dist
        };

        best_distance = distance;
        best = Some(candidate_str.to_string());
        if best_distance == 0 {
            break;
        }
    }

    best
}
