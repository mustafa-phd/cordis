use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Default maximum Levenshtein edit distance for service typo suggestions.
pub const DEFAULT_MAX_SUGGESTION_DISTANCE: usize = 2;

/// Structured diagnostic record for a fiber currently in [`crate::FiberState::Pending`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDiagnostic {
    /// Unique identifier of the pending fiber (`fiber.id()`).
    pub fiber_id: u64,
    /// Display name of the component (`fiber.name()`).
    pub name: String,
    /// Required service tokens currently unavailable in the fiber's isolation realm.
    pub missing: Vec<String>,
    /// Closest registered service names (within edit distance 2) for each missing token with matches.
    pub suggestions: BTreeMap<String, Vec<String>>,
    /// Detected circular dependency chain across blocked components, if any.
    pub cycle: Option<Vec<String>>,
}

#[derive(Default)]
pub(super) struct LevenshteinBufs {
    prev: Vec<usize>,
    curr: Vec<usize>,
    a_chars: Vec<char>,
    b_chars: Vec<char>,
}

fn levenshtein_slices<T: PartialEq>(
    a: &[T],
    b: &[T],
    max_distance: usize,
    prev: &mut Vec<usize>,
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

    prev.clear();
    prev.extend(0..=n);
    curr.resize(n + 1, 0);

    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let val = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            curr[j + 1] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > max_distance {
            return max_distance.saturating_add(1);
        }
        std::mem::swap(prev, curr);
    }

    prev[n]
}

fn levenshtein_with_bufs(
    a: &str,
    b: &str,
    max_distance: usize,
    bufs: &mut LevenshteinBufs,
) -> usize {
    if a == b {
        return 0;
    }
    if a.is_ascii() && b.is_ascii() {
        return levenshtein_slices(
            a.as_bytes(),
            b.as_bytes(),
            max_distance,
            &mut bufs.prev,
            &mut bufs.curr,
        );
    }
    bufs.a_chars.clear();
    bufs.a_chars.extend(a.chars());
    bufs.b_chars.clear();
    bufs.b_chars.extend(b.chars());
    levenshtein_slices(
        &bufs.a_chars,
        &bufs.b_chars,
        max_distance,
        &mut bufs.prev,
        &mut bufs.curr,
    )
}

/// Compute the Levenshtein edit distance between `a` and `b`, stopping early
/// and returning `max_distance.saturating_add(1)` once the distance is guaranteed
/// to exceed `max_distance`.
pub fn levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    let mut bufs = LevenshteinBufs::default();
    levenshtein_with_bufs(a, b, max_distance, &mut bufs)
}

/// Find candidate service names within `max_distance` edits of `missing`,
/// excluding exact self-matches and sorted by ascending edit distance then lexicographically.
pub fn find_closest_services<I, S>(missing: &str, candidates: I, max_distance: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<S> = candidates.into_iter().collect();
    let mut bufs = LevenshteinBufs::default();
    find_closest_services_with_bufs(
        missing,
        items.iter().map(AsRef::as_ref),
        max_distance,
        &mut bufs,
    )
}

pub(super) fn find_closest_services_with_bufs<'a, I>(
    missing: &str,
    candidates: I,
    max_distance: usize,
    bufs: &mut LevenshteinBufs,
) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashSet<&'a str> = HashSet::new();
    let mut matches: Vec<(&'a str, usize)> = Vec::new();
    let missing_is_ascii = missing.is_ascii();
    for candidate in candidates {
        if candidate == missing || !seen.insert(candidate) {
            continue;
        }
        if missing_is_ascii
            && candidate.is_ascii()
            && missing.len().abs_diff(candidate.len()) > max_distance
        {
            continue;
        }
        let distance = levenshtein_with_bufs(missing, candidate, max_distance, bufs);
        if distance <= max_distance {
            matches.push((candidate, distance));
        }
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
    matches
        .into_iter()
        .map(|(name, _)| name.to_owned())
        .collect()
}

/// Format missing service tokens along with inline typo suggestions and an optional cycle chain.
pub fn format_pending_details(
    missing: &[String],
    suggestions: Option<&BTreeMap<String, Vec<String>>>,
    cycle: Option<&[String]>,
) -> String {
    let missing_part = missing
        .iter()
        .map(|token| {
            let hints = suggestions.and_then(|map| map.get(token));
            match hints {
                Some(hints) if !hints.is_empty() => {
                    let formatted = hints
                        .iter()
                        .map(|name| format!("\"{name}\""))
                        .collect::<Vec<_>>()
                        .join(" or ");
                    format!("{token} (did you mean {formatted}?)")
                }
                _ => token.clone(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ");

    match cycle {
        Some(chain) if !chain.is_empty() => {
            format!(
                "missing {missing_part}; dependency cycle: {}",
                chain.join(" -> ")
            )
        }
        _ => format!("missing {missing_part}"),
    }
}
