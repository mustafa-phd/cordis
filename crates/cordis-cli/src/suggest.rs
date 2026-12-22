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
