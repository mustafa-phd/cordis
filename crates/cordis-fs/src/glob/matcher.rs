use std::collections::HashSet;
use std::fmt;

use super::nfa::{GlobNfa, NfaBuilder, State, compile_pattern_into};
use super::segment::{GlobSegment, match_segments};

/// Maximum byte length allowed for a single glob pattern in [`GlobMatcher`].
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Maximum `{...}` brace nesting depth allowed in [`GlobMatcher`].
pub const MAX_BRACE_DEPTH: usize = 16;
/// Maximum number of compiled NFA states allowed in a [`GlobMatcher`] automaton.
pub const MAX_AUTOMATON_STATES: usize = 4096;

/// Error returned by [`GlobMatcher::try_new`] when a glob pattern exceeds compile-time bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobError {
    /// A single pattern exceeded [`MAX_PATTERN_BYTES`].
    PatternTooLong { len: usize, max: usize },
    /// Brace nesting `{...}` exceeded [`MAX_BRACE_DEPTH`].
    MaxBraceDepthExceeded { depth: usize, max: usize },
    /// The compiled glob automaton exceeded [`MAX_AUTOMATON_STATES`].
    MaxStatesExceeded { states: usize, max: usize },
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PatternTooLong { len, max } => {
                write!(f, "glob pattern length {len} exceeds maximum {max} bytes")
            }
            Self::MaxBraceDepthExceeded { depth, max } => {
                write!(f, "glob brace nesting depth {depth} exceeds maximum {max}")
            }
            Self::MaxStatesExceeded { states, max } => {
                write!(
                    f,
                    "compiled glob automaton size {states} exceeds maximum {max} states"
                )
            }
        }
    }
}

impl std::error::Error for GlobError {}

/// Compiled single-pattern glob using O(1)-space iterative two-pointer matching.
#[derive(Debug, Clone)]
pub struct GlobPattern {
    segments: Vec<GlobSegment>,
}

impl GlobPattern {
    /// Compiles a single slash-separated glob pattern.
    ///
    /// Literal `"."` compiles as a literal `"."` segment.
    pub fn compile(pattern: &str) -> Self {
        let mut segments = Vec::new();
        for seg in pattern.split('/') {
            if seg == "**" {
                if !matches!(segments.last(), Some(GlobSegment::Globstar)) {
                    segments.push(GlobSegment::Globstar);
                }
            } else if let Some(lit) = static_literal(seg) {
                segments.push(GlobSegment::Literal(lit));
            } else {
                segments.push(GlobSegment::Pattern(seg.to_owned()));
            }
        }
        Self { segments }
    }

    /// Returns `true` if `path` (using `/` separators) matches this compiled pattern.
    ///
    /// Performs zero heap allocations per call.
    pub fn matches(&self, path: &str) -> bool {
        match_segments(&self.segments, path)
    }
}

/// Compiled set of glob patterns with bounded `{a,b}` brace automaton and `picomatch` `{ dot: true }` semantics.
///
/// Pure literal patterns are stored in a [`HashSet`] for O(1) exact lookups; wildcard and
/// brace patterns are compiled into a single flat Thompson NFA without Cartesian expansion.
#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
    pub(super) literals: HashSet<String>,
    pub(super) nfa: Option<GlobNfa>,
}

impl GlobMatcher {
    /// Compiles a list of glob patterns with strict compile-time bounds on pattern length,
    /// brace nesting depth, and automaton state count.
    pub fn try_new(raw_patterns: &[String]) -> Result<Self, GlobError> {
        let mut literals = HashSet::new();
        let mut builder = NfaBuilder::new();
        let mut root: Option<usize> = None;

        for raw in raw_patterns {
            if let Some(entry) = compile_pattern_into(raw, &mut literals, &mut builder)? {
                root = Some(match root {
                    None => entry,
                    Some(prev) => builder.add_state(State::Split(prev, entry))?,
                });
            }
        }

        let nfa = builder.finish(root);
        Ok(Self { literals, nfa })
    }

    /// Compiles a list of glob patterns, supporting `{a,b}` brace alternations and trimming leading `/`.
    ///
    /// Enforces the same compile-time bounds as [`GlobMatcher::try_new`]; patterns exceeding
    /// limits are safely skipped without panicking or allocating unbounded memory.
    pub fn new(raw_patterns: &[String]) -> Self {
        let mut literals = HashSet::new();
        let mut builder = NfaBuilder::new();
        let mut root: Option<usize> = None;

        for raw in raw_patterns {
            let saved_states = builder.states.len();
            let saved_classes = builder.classes.len();
            let res = compile_pattern_into(raw, &mut literals, &mut builder).and_then(|entry| {
                if let Some(entry) = entry {
                    let next_root = match root {
                        None => entry,
                        Some(prev) => builder.add_state(State::Split(prev, entry))?,
                    };
                    Ok(Some(next_root))
                } else {
                    Ok(root)
                }
            });
            match res {
                Ok(next_root) => root = next_root,
                Err(_) => {
                    builder.states.truncate(saved_states);
                    builder.classes.truncate(saved_classes);
                }
            }
        }

        let nfa = builder.finish(root);
        Self { literals, nfa }
    }

    /// Returns `true` if `path` (relative to root, using `/` separators) matches any pattern.
    ///
    /// Leading `/` characters are trimmed; empty paths never match.
    /// Performs zero heap allocations per call for normal automaton sizes (`<= 512` states).
    pub fn is_match(&self, path: &str) -> bool {
        if self.literals.is_empty() && self.nfa.is_none() {
            return false;
        }
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return false;
        }
        if self.literals.contains(normalized) {
            return true;
        }
        match &self.nfa {
            Some(nfa) => nfa.is_match(normalized),
            None => false,
        }
    }

    #[doc(hidden)]
    pub fn debug_has_nfa(&self) -> bool {
        self.nfa.is_some()
    }

    #[doc(hidden)]
    pub fn debug_literal_count(&self) -> usize {
        self.literals.len()
    }
}

pub(super) fn static_literal(segment: &str) -> Option<String> {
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
