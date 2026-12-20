//! Typo suggestion helpers using restricted Damerau-Levenshtein distance.
//!
//! Mirrors `packages/cli/src/suggest.ts`.

/// Computes optimal string alignment (restricted Damerau-Levenshtein) distance
/// between two strings so single-character transpositions (e.g. `rnu` -> `run`)
/// count as edit distance 1.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }

    dp[m][n]
}

/// Finds the closest candidate to `input` using edit distance, or `None`
/// if no candidate is sufficiently close.
pub fn find_closest_match<I, S>(input: &str, candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let query = input.to_lowercase();
    if query.is_empty() {
        return None;
    }
    let query_len = query.chars().count();

    let mut best: Option<String> = None;
    let mut best_distance = usize::MAX;

    for candidate in candidates {
        let candidate_str = candidate.as_ref();
        if candidate_str.is_empty() {
            continue;
        }
        let normalized = candidate_str.to_lowercase();
        if query_len < 2 {
            if normalized == query && candidate_str != input {
                return Some(candidate_str.to_string());
            }
            continue;
        }
        let max_len = query_len.max(normalized.chars().count());
        let max_distance = ((max_len * 2) / 5).clamp(1, 3);
        let distance = edit_distance(&query, &normalized);
        if distance <= max_distance && distance < best_distance {
            best_distance = distance;
            best = Some(candidate_str.to_string());
        }
    }

    best
}
