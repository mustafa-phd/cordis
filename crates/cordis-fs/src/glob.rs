//! Zero-allocation, zero-regex iterative glob matcher compatible with POSIX globs
//! and `picomatch(..., { dot: true })`.
//!
//! [`GlobPattern`] uses an O(1)-space iterative two-pointer segment matcher for all path
//! depths with an ASCII byte-slice fast path and UTF-8 fallback. [`GlobMatcher`] compiles
//! `{a,b}` brace alternations directly into a bounded flat Thompson NFA automaton with an
//! O(1) `HashSet` fast path for pure literal patterns, preventing exponential brace
//! expansion while supporting `*` (single segment), `?` (single non-`/` char), `**` (zero
//! or more segments), `[...]` character classes (with `!`/`^` negation and ranges),
//! `{a,b}` brace alternations, and `\` character escapes.

mod matcher;
mod nfa;
mod parser;
mod segment;

#[cfg(test)]
mod tests;

pub use matcher::{
    GlobError, GlobMatcher, GlobPattern, MAX_AUTOMATON_STATES, MAX_BRACE_DEPTH, MAX_PATTERN_BYTES,
};
