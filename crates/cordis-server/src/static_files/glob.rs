//! Zero-allocation, zero-regex iterative glob matcher compatible with `picomatch(..., { dot: true })`.
//!
//! Delegates directly to [`cordis_fs::glob::GlobMatcher`] so `cordis-fs` and `cordis-server`
//! share a single O(1)-space iterative two-pointer glob engine with an ASCII fast path and
//! UTF-8 fallback.

pub use cordis_fs::glob::GlobMatcher;
