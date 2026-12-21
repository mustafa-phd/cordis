//! Typo suggestion helpers using restricted Damerau-Levenshtein distance.
//!
//! Mirrors `packages/cli/src/suggest.ts`.

/// Computes optimal string alignment (restricted Damerau-Levenshtein) distance
/// between two strings so single-character transpositions (e.g. `rnu` -> `run`)
/// count as edit distance 1.
pub fn edit_distance(a: &str, b: &str) -> usize {
    cordis_core::diagnostics::damerau_levenshtein(a, b, usize::MAX)
}

/// Finds the closest candidate to `input` using edit distance, or `None`
/// if no candidate is sufficiently close.
pub fn find_closest_match<I, S>(input: &str, candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    cordis_core::diagnostics::find_closest_match(input, candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_distance_handles_transpositions_and_non_ascii() {
        assert_eq!(edit_distance("rnu", "run"), 1);
        assert_eq!(edit_distance("bulid", "build"), 1);
        assert_eq!(edit_distance("caéf", "café"), 1);
        assert_eq!(edit_distance("日語本", "日本語"), 1);
        assert_eq!(edit_distance("café", "cafe"), 1);
    }

    #[test]
    fn find_closest_match_preserves_threshold_tie_breaking_and_non_ascii() {
        // First-best tie-breaking when two candidates have identical distance.
        assert_eq!(
            find_closest_match("cat", ["bat", "car"]),
            Some("bat".to_string())
        );
        assert_eq!(
            find_closest_match("cat", ["car", "bat"]),
            Some("car".to_string())
        );

        // Threshold boundary: max_len = 5 => ((5 * 2) / 5).clamp(1, 3) = 2.
        assert_eq!(
            find_closest_match("abcxy", ["abcde"]),
            Some("abcde".to_string())
        );
        assert_eq!(find_closest_match("abxyz", ["abcde"]), None);

        // Non-ASCII case-insensitive and transposition matches.
        assert_eq!(
            find_closest_match("CAFÉ", ["café", "tea"]),
            Some("café".to_string())
        );
        assert_eq!(
            find_closest_match("caéf", ["café", "tea"]),
            Some("café".to_string())
        );
        assert_eq!(
            find_closest_match("日語本", ["日本語", "英語"]),
            Some("日本語".to_string())
        );

        // Single-character case-only fallback (ASCII and non-ASCII).
        assert_eq!(find_closest_match("a", ["a", "b"]), None);
        assert_eq!(find_closest_match("a", ["a", "A"]), Some("A".to_string()));
        assert_eq!(find_closest_match("ä", ["ä", "Ä"]), Some("Ä".to_string()));
        assert_eq!(find_closest_match("ä", ["ö", "ü"]), None);
    }
}
