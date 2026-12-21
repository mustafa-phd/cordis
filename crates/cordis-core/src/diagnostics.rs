//! Source locations, monotonic timestamps, dependency graph snapshots, and pending diagnostics.

use crate::component::ComponentRegistryInner;
use crate::context::RealmId;
use crate::fiber::{Fiber, FiberState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TIMESTAMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static CLOCK_ANCHOR: std::sync::OnceLock<(std::time::Instant, std::time::Duration)> =
    std::sync::OnceLock::new();

/// Source code call-site location (`file:line:col`) captured via `#[track_caller]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place(&'static std::panic::Location<'static>);

impl Place {
    /// Captures the source location of the caller of the enclosing `#[track_caller]` function.
    #[track_caller]
    #[inline]
    pub fn caller() -> Self {
        Self(std::panic::Location::caller())
    }

    /// Returns the source file path.
    #[inline]
    pub fn file(self) -> &'static str {
        self.0.file()
    }

    /// Returns the 1-based line number.
    #[inline]
    pub fn line(self) -> u32 {
        self.0.line()
    }

    /// Returns the 1-based column number.
    #[inline]
    pub fn column(self) -> u32 {
        self.0.column()
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.0.file(), self.0.line(), self.0.column())
    }
}

/// Monotonic sequence/uptime and UTC wall-clock timestamp with zero external dependencies.
///
/// On `wasm32` targets where `std::time::SystemTime::now()` is unavailable, wall-clock
/// fields default to zero while `seq` remains strictly monotonic.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Timestamp {
    /// Strictly monotonic sequence number assigned on creation.
    pub seq: u64,
    /// Monotonic nanoseconds elapsed since the first timestamp in this process (`0` on `wasm32`).
    pub uptime_nanos: u64,
    /// Whole seconds since `1970-01-01T00:00:00Z` (`0` on `wasm32`).
    pub unix_secs: u64,
    /// Sub-second nanoseconds (`0..1_000_000_000`, `0` on `wasm32`).
    pub unix_nanos: u32,
}

impl Timestamp {
    /// Captures the current monotonic sequence/uptime and UTC wall-clock instant.
    pub fn now() -> Self {
        let seq = NEXT_TIMESTAMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let &(start, unix_base) = CLOCK_ANCHOR.get_or_init(|| {
                let instant = std::time::Instant::now();
                let unix_base = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                (instant, unix_base)
            });
            let elapsed = start.elapsed();
            let uptime_nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
            let unix = unix_base.saturating_add(elapsed);
            Self {
                seq,
                uptime_nanos,
                unix_secs: unix.as_secs(),
                unix_nanos: unix.subsec_nanos(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                seq,
                uptime_nanos: 0,
                unix_secs: 0,
                unix_nanos: 0,
            }
        }
    }

    /// Constructs a [`Timestamp`] from explicit Unix epoch seconds and sub-second nanoseconds.
    pub const fn from_unix(unix_secs: u64, unix_nanos: u32) -> Self {
        Self {
            seq: 0,
            uptime_nanos: 0,
            unix_secs,
            unix_nanos,
        }
    }

    /// Returns whole milliseconds since `1970-01-01T00:00:00Z`.
    #[inline]
    pub const fn unix_millis(self) -> u64 {
        self.unix_secs
            .saturating_mul(1_000)
            .saturating_add((self.unix_nanos / 1_000_000) as u64)
    }

    /// Formats the UTC wall-clock instant as an RFC 3339 string (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
    pub fn to_rfc3339(self) -> String {
        self.to_string()
    }
}

/// Converts days since `1970-01-01` into proleptic Gregorian `(year, month, day)`.
#[inline]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Formats milliseconds since the Unix epoch as proleptic Gregorian UTC RFC 3339
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_utc(unix_millis: u64) -> String {
    let days = (unix_millis / 86_400_000) as i64;
    let rem = unix_millis % 86_400_000;
    let (year, month, day) = civil_from_days(days);
    let (h, m, s, ms) = (
        rem / 3_600_000,
        (rem / 60_000) % 60,
        (rem / 1_000) % 60,
        rem % 1_000,
    );
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

impl fmt::Display for Timestamp {
    /// Formats as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = (self.unix_secs / 86_400) as i64;
        let rem = self.unix_secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60,
            self.unix_nanos
        )
    }
}

/// Node in a [`DependencyGraphSnapshot`] representing a single fiber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphNode {
    /// Unique identifier of the fiber (`fiber.id()`).
    pub fiber_id: u64,
    /// Display name of the fiber (`fiber.name()`).
    pub name: String,
    /// Current lifecycle state of the fiber.
    pub state: FiberState,
    /// Sorted, deduplicated isolation realm IDs referenced by this fiber's services and dependencies.
    pub realms: Vec<RealmId>,
    /// Sorted, deduplicated service names declared via `Component::with_provide`.
    pub declared_provides: Vec<String>,
    /// Sorted, deduplicated service names currently provided live by this fiber.
    pub live_provides: Vec<String>,
}

/// Directed service dependency edge in a [`DependencyGraphSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphEdge {
    /// Consumer fiber ID that injects `service`.
    pub from_fiber_id: u64,
    /// Provider fiber ID supplying `service` in `realm_id`, or `None` if unresolved.
    pub to_fiber_id: Option<u64>,
    /// Name of the injected service.
    pub service: String,
    /// Isolation realm in which `service` is resolved.
    pub realm_id: RealmId,
    /// Whether `service` resolved to a live/declared provider in `realm_id`.
    pub resolved: bool,
    /// Whether this dependency was declared optional in [`crate::Inject`].
    #[serde(default)]
    pub optional: bool,
}

/// Complete, deterministically sorted read-only snapshot of the dependency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphSnapshot {
    /// All known fibers (sorted by `fiber_id`), including active, pending, loading,
    /// failed, unloading, updating, and disposed fibers.
    pub nodes: Vec<DependencyGraphNode>,
    /// All injected service edges (both resolved and unresolved), sorted deterministically.
    pub edges: Vec<DependencyGraphEdge>,
}

fn fiber_state_label(state: FiberState) -> &'static str {
    match state {
        FiberState::Pending => "Pending",
        FiberState::Loading => "Loading",
        FiberState::Active => "Active",
        FiberState::Failed => "Failed",
        FiberState::Disposed => "Disposed",
        FiberState::Unloading => "Unloading",
        FiberState::Updating => "Updating",
    }
}

/// Linear-time ASCII character escaping for Graphviz DOT double-quoted labels.
///
/// Escapes quotes, brackets, backslashes, and control whitespace without regex
/// or temporary string allocations.
fn write_dot_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '\\' => "\\\\",
            '"' => "\\\"",
            '[' => "\\[",
            ']' => "\\]",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

/// Linear-time ASCII character escaping for Mermaid node and edge labels.
///
/// Escapes quotes, brackets, braces, parentheses, angle brackets, pipes, backslashes,
/// and newlines without regex or temporary string allocations.
fn write_mermaid_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '"' => "&quot;",
            '[' => "&#91;",
            ']' => "&#93;",
            '(' => "&#40;",
            ')' => "&#41;",
            '{' => "&#123;",
            '}' => "&#125;",
            '<' => "&lt;",
            '>' => "&gt;",
            '|' => "&#124;",
            '\\' => "&#92;",
            '\n' => "<br/>",
            '\r' => "",
            '\t' => " ",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

impl DependencyGraphSnapshot {
    /// Writes this dependency graph snapshot in Graphviz DOT format directly into `out`.
    pub fn write_dot(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("digraph cordis_dependencies {\n  rankdir=LR;\n  node [shape=box];\n")?;
        for node in &self.nodes {
            write!(out, "  f{} [label=\"", node.fiber_id)?;
            write_dot_escaped(out, &node.name)?;
            writeln!(out, " ({})\"];", fiber_state_label(node.state))?;
        }
        for (idx, edge) in self.edges.iter().enumerate() {
            if let Some(target) = edge.to_fiber_id {
                write!(out, "  f{} -> f{} [label=\"", edge.from_fiber_id, target)?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"];", edge.realm_id.raw())?;
            } else {
                write!(out, "  missing_{idx} [label=\"")?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(
                    out,
                    " (r{})\", style=dashed, shape=ellipse];",
                    edge.realm_id.raw()
                )?;
                write!(out, "  f{} -> missing_{idx} [label=\"", edge.from_fiber_id)?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\", style=dashed];", edge.realm_id.raw())?;
            }
        }
        out.write_str("}\n")
    }

    /// Writes this dependency graph snapshot in Mermaid flowchart format directly into `out`.
    pub fn write_mermaid(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("graph LR\n")?;
        for node in &self.nodes {
            write!(out, "  f{}[\"", node.fiber_id)?;
            write_mermaid_escaped(out, &node.name)?;
            writeln!(out, " ({})\"]", fiber_state_label(node.state))?;
        }
        for (idx, edge) in self.edges.iter().enumerate() {
            if let Some(target) = edge.to_fiber_id {
                write!(out, "  f{} -->|\"", edge.from_fiber_id)?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"| f{}", edge.realm_id.raw(), target)?;
            } else {
                write!(out, "  missing_{idx}([\"")?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"])", edge.realm_id.raw())?;
                write!(out, "  f{} -.->|\"", edge.from_fiber_id)?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"| missing_{idx}", edge.realm_id.raw())?;
            }
        }
        Ok(())
    }

    /// Renders this dependency graph snapshot as a Graphviz DOT string.
    pub fn to_dot(&self) -> String {
        let cap = 64 + self.nodes.len() * 48 + self.edges.len() * 72;
        let mut out = String::with_capacity(cap);
        let _ = self.write_dot(&mut out);
        out
    }

    /// Renders this dependency graph snapshot as a Mermaid flowchart string.
    pub fn to_mermaid(&self) -> String {
        let cap = 16 + self.nodes.len() * 40 + self.edges.len() * 64;
        let mut out = String::with_capacity(cap);
        let _ = self.write_mermaid(&mut out);
        out
    }
}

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
struct LevenshteinBufs {
    prev2: Vec<usize>,
    prev: Vec<usize>,
    curr: Vec<usize>,
    a_chars: Vec<char>,
    b_chars: Vec<char>,
    lower_bytes: Vec<u8>,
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
    if max_distance == 0 {
        return 1;
    }
    if a.len().abs_diff(b.len()) > max_distance.saturating_mul(4) {
        return max_distance.saturating_add(1);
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
    bufs: &mut LevenshteinBufs,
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

/// Compute the optimal string alignment (restricted Damerau-Levenshtein) edit distance
/// between `a` and `b`, where single-character adjacent transpositions (e.g. `rnu` -> `run`)
/// count as edit distance 1, stopping early and returning `max_distance.saturating_add(1)`
/// once the distance is guaranteed to exceed `max_distance`.
pub fn damerau_levenshtein(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    let mut bufs = LevenshteinBufs::default();
    damerau_levenshtein_with_bufs(a, b, max_distance, &mut bufs)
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
    let mut bufs = LevenshteinBufs::default();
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

fn find_closest_services_with_bufs<'a, I>(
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

/// Precomputed per-batch index over pending fibers for O(1) provider lookups during cycle detection.
struct PendingProviderIndex {
    fibers: Vec<Fiber>,
    names: Vec<String>,
    missing_by_idx: Vec<Vec<String>>,
    /// Maps `(Option<RealmId>, service_name)` to sorted pending fiber indices (ascending `Fiber::id`).
    by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>>,
    /// Maps lowercased `runtime.name()` to sorted pending fiber indices (ascending `Fiber::id`).
    by_lower_name: HashMap<String, Vec<usize>>,
}

impl PendingProviderIndex {
    fn build(pending: Vec<(Fiber, Vec<String>)>) -> Self {
        let count = pending.len();
        let mut fibers = Vec::with_capacity(count);
        let mut names = Vec::with_capacity(count);
        let mut missing_by_idx = Vec::with_capacity(count);
        let mut by_realm_service: HashMap<Option<RealmId>, HashMap<String, Vec<usize>>> =
            HashMap::new();
        let mut by_lower_name: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, (fiber, missing)) in pending.into_iter().enumerate() {
            let base_scope = fiber.base_scope();
            let root = fiber.root_state();

            // Index live provisions under a single read lock.
            for (svc_name, realm) in fiber.live_provisions() {
                let list = by_realm_service
                    .entry(Some(realm))
                    .or_default()
                    .entry(svc_name)
                    .or_default();
                if list.last() != Some(&idx) {
                    list.push(idx);
                }
            }

            // Index declared `runtime.provide()` entries and lowercased `runtime.name()`.
            if let Some(runtime) = fiber.runtime() {
                for svc_name in runtime.provide() {
                    let realm = base_scope.realm_of(root, svc_name);
                    let list = by_realm_service
                        .entry(realm)
                        .or_default()
                        .entry(svc_name.clone())
                        .or_default();
                    if list.last() != Some(&idx) {
                        list.push(idx);
                    }
                }
                if let Some(rt_name) = runtime.name() {
                    let lower = rt_name.to_lowercase();
                    let list = by_lower_name.entry(lower).or_default();
                    if list.last() != Some(&idx) {
                        list.push(idx);
                    }
                }
            }

            names.push(fiber.name());
            fibers.push(fiber);
            missing_by_idx.push(missing);
        }

        Self {
            fibers,
            names,
            missing_by_idx,
            by_realm_service,
            by_lower_name,
        }
    }

    /// Returns candidate pending fiber indices in deterministic ascending `Fiber::id` order
    /// for `service_name` visible in `consumer_idx`'s isolation realm.
    fn candidates_for(&self, consumer_idx: usize, service_name: &str, out: &mut Vec<usize>) {
        out.clear();
        let consumer = &self.fibers[consumer_idx];
        let consumer_realm = consumer
            .base_scope()
            .realm_of(consumer.root_state(), service_name);
        let exact: &[usize] = self
            .by_realm_service
            .get(&consumer_realm)
            .and_then(|map| map.get(service_name))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let lower = service_name.to_lowercase();
        let by_name: &[usize] = self
            .by_lower_name
            .get(&lower)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if by_name.is_empty() {
            out.extend_from_slice(exact);
            return;
        }

        // Merge two sorted slices while filtering `by_name` by matching isolation realm.
        let mut i = 0;
        let mut j = 0;
        while i < exact.len() && j < by_name.len() {
            let a = exact[i];
            let b = by_name[j];
            if a < b {
                out.push(a);
                i += 1;
            } else if b < a {
                let candidate = &self.fibers[b];
                if candidate
                    .base_scope()
                    .realm_of(candidate.root_state(), service_name)
                    == consumer_realm
                {
                    out.push(b);
                }
                j += 1;
            } else {
                out.push(a);
                i += 1;
                j += 1;
            }
        }
        if i < exact.len() {
            out.extend_from_slice(&exact[i..]);
        }
        while j < by_name.len() {
            let b = by_name[j];
            let candidate = &self.fibers[b];
            if candidate
                .base_scope()
                .realm_of(candidate.root_state(), service_name)
                == consumer_realm
            {
                out.push(b);
            }
            j += 1;
        }
    }
}

struct CycleMemo {
    known_acyclic: Vec<bool>,
    /// Memoized cycle chain ONLY for nodes strictly outside the cycle they lead into
    /// (never for nodes sitting on the cycle itself, so each cycle node reports its own
    /// rotated chain).
    external_cycle: Vec<Option<Vec<String>>>,
}

impl CycleMemo {
    fn new(len: usize) -> Self {
        Self {
            known_acyclic: vec![false; len],
            external_cycle: vec![None; len],
        }
    }
}

/// Detect a circular dependency chain reachable from `start_idx` among pending fibers
/// within matching isolation realms using `PendingProviderIndex` and shared memoization,
/// without mutating any fiber state.
fn detect_dependency_cycle(
    start_idx: usize,
    index: &PendingProviderIndex,
    memo: &mut CycleMemo,
) -> Option<Vec<String>> {
    if memo.known_acyclic[start_idx] {
        return None;
    }
    if let Some(cached) = &memo.external_cycle[start_idx] {
        return Some(cached.clone());
    }

    let mut path: Vec<usize> = vec![start_idx];
    let mut path_index: HashMap<usize, usize> = HashMap::new();
    path_index.insert(start_idx, 0);

    // Returns `Some((cycle_start_depth, chain))` where `cycle_start_depth` is the depth in `path`
    // at which the cycle begins (or `usize::MAX` if found via an external memoized cycle).
    fn dfs(
        current: usize,
        depth: usize,
        index: &PendingProviderIndex,
        path: &mut Vec<usize>,
        path_index: &mut HashMap<usize, usize>,
        memo: &mut CycleMemo,
    ) -> Option<(usize, Vec<String>)> {
        let missing = &index.missing_by_idx[current];
        if missing.is_empty() {
            memo.known_acyclic[current] = true;
            return None;
        }

        let mut candidates = Vec::new();
        for service_name in missing {
            index.candidates_for(current, service_name, &mut candidates);
            for &cand in &candidates {
                if let Some(&existing_depth) = path_index.get(&cand) {
                    let chain: Vec<String> = path[existing_depth..]
                        .iter()
                        .copied()
                        .chain(std::iter::once(cand))
                        .map(|i| index.names[i].clone())
                        .collect();
                    return Some((existing_depth, chain));
                }
                if memo.known_acyclic[cand] {
                    continue;
                }
                if let Some(cached) = &memo.external_cycle[cand] {
                    return Some((usize::MAX, cached.clone()));
                }

                let next_depth = path.len();
                path_index.insert(cand, next_depth);
                path.push(cand);
                if let Some((cycle_start_depth, chain)) =
                    dfs(cand, next_depth, index, path, path_index, memo)
                {
                    path.pop();
                    path_index.remove(&cand);
                    // Only memoize `current` if it sits strictly outside the cycle itself.
                    if depth < cycle_start_depth {
                        memo.external_cycle[current] = Some(chain.clone());
                    }
                    return Some((cycle_start_depth, chain));
                }
                path.pop();
                path_index.remove(&cand);
            }
        }

        memo.known_acyclic[current] = true;
        None
    }

    let found = dfs(start_idx, 0, index, &mut path, &mut path_index, memo);
    found.map(|(cycle_start_depth, chain)| {
        if 0 < cycle_start_depth {
            memo.external_cycle[start_idx] = Some(chain.clone());
        }
        chain
    })
}

fn collect_pending_state(registry: &ComponentRegistryInner) -> Vec<(Fiber, Vec<String>)> {
    let mut pending = Vec::new();
    for runtime in registry.runtimes_snapshot() {
        for fiber in runtime.fibers() {
            if let Some(missing) = fiber.pending_missing() {
                pending.push((fiber, missing));
            }
        }
    }
    pending.sort_by_key(|(fiber, _)| fiber.id());
    pending
}

#[inline]
fn realm_cache_key(fiber: &Fiber) -> usize {
    let isolate_named = fiber.base_scope().isolate_named();
    if isolate_named.is_empty() {
        0
    } else {
        std::sync::Arc::as_ptr(isolate_named) as usize
    }
}

struct SuggestionBatchCache<'a> {
    snapshot: &'a [(String, RealmId)],
    realm_services: HashMap<usize, Vec<&'a str>>,
    suggestions: HashMap<(usize, String), Vec<String>>,
    bufs: LevenshteinBufs,
}

impl<'a> SuggestionBatchCache<'a> {
    fn new(snapshot: &'a [(String, RealmId)]) -> Self {
        Self {
            snapshot,
            realm_services: HashMap::new(),
            suggestions: HashMap::new(),
            bufs: LevenshteinBufs::default(),
        }
    }

    fn suggestions_for(
        &mut self,
        fiber: &Fiber,
        missing: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        if missing.is_empty() || self.snapshot.is_empty() {
            return BTreeMap::new();
        }
        let key = realm_cache_key(fiber);
        if !self.realm_services.contains_key(&key) {
            let base_scope = fiber.base_scope();
            let root = fiber.root_state();
            let mut names: BTreeSet<&'a str> = BTreeSet::new();
            for (name, isolate) in self.snapshot {
                if base_scope.realm_of(root, name) == Some(*isolate) {
                    names.insert(name.as_str());
                }
            }
            self.realm_services.insert(key, names.into_iter().collect());
        }

        let mut out = BTreeMap::new();
        for token in missing {
            let cache_key = (key, token.clone());
            let matches = if let Some(cached) = self.suggestions.get(&cache_key) {
                cached.clone()
            } else {
                let candidates = self
                    .realm_services
                    .get(&key)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let computed = find_closest_services_with_bufs(
                    token,
                    candidates.iter().copied(),
                    DEFAULT_MAX_SUGGESTION_DISTANCE,
                    &mut self.bufs,
                );
                self.suggestions.insert(cache_key, computed.clone());
                computed
            };
            if !matches.is_empty() {
                out.insert(token.clone(), matches);
            }
        }
        out
    }
}

/// Collect structured diagnostics for every fiber currently in [`crate::FiberState::Pending`]
/// across `registry`. Purely read-only.
pub(crate) fn collect_pending_diagnostics(
    registry: &ComponentRegistryInner,
) -> Vec<PendingDiagnostic> {
    let pending = collect_pending_state(registry);
    if pending.is_empty() {
        return Vec::new();
    }
    let snapshot = pending[0].0.registered_services_snapshot();
    let index = PendingProviderIndex::build(pending);
    let mut memo = CycleMemo::new(index.fibers.len());
    let mut suggestion_cache = SuggestionBatchCache::new(&snapshot);

    (0..index.fibers.len())
        .map(|idx| {
            let fiber = &index.fibers[idx];
            let missing = index.missing_by_idx[idx].clone();
            let suggestions = suggestion_cache.suggestions_for(fiber, &missing);
            let cycle = detect_dependency_cycle(idx, &index, &mut memo);
            PendingDiagnostic {
                fiber_id: fiber.id(),
                name: index.names[idx].clone(),
                missing,
                suggestions,
                cycle,
            }
        })
        .collect()
}

/// Collect a structured diagnostic for a single fiber if it is currently in
/// [`crate::FiberState::Pending`]. Purely read-only.
pub(crate) fn collect_pending_diagnostic(
    registry: &ComponentRegistryInner,
    fiber: &Fiber,
) -> Option<PendingDiagnostic> {
    let missing = fiber.pending_missing()?;
    let mut pending = collect_pending_state(registry);
    let target_id = fiber.id();
    let start_idx = match pending.binary_search_by_key(&target_id, |(f, _)| f.id()) {
        Ok(idx) => idx,
        Err(pos) => {
            pending.insert(pos, (fiber.clone(), missing));
            pos
        }
    };
    let snapshot = fiber.registered_services_snapshot();
    let index = PendingProviderIndex::build(pending);
    let mut memo = CycleMemo::new(index.fibers.len());
    let mut suggestion_cache = SuggestionBatchCache::new(&snapshot);

    let effective_missing = index.missing_by_idx[start_idx].clone();
    let suggestions =
        suggestion_cache.suggestions_for(&index.fibers[start_idx], &effective_missing);
    let cycle = detect_dependency_cycle(start_idx, &index, &mut memo);
    Some(PendingDiagnostic {
        fiber_id: target_id,
        name: index.names[start_idx].clone(),
        missing: effective_missing,
        suggestions,
        cycle,
    })
}
