//! Zero-allocation, zero-regex iterative glob matcher compatible with `picomatch(..., { dot: true })`.
//!
//! Delegates directly to [`cordis_fs::glob::GlobMatcher`] so `cordis-fs` and `cordis-server`
//! share a single O(1)-space iterative two-pointer glob engine with an ASCII fast path and
//! UTF-8 fallback.

pub use cordis_fs::glob::GlobMatcher;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matcher_handles_deep_paths_over_stack_threshold() {
        let deep_segments: Vec<String> = (0..40).map(|i| format!("seg{i}")).collect();
        let deep_path = deep_segments.join("/");
        let matcher = GlobMatcher::new(&["**/*39".to_owned()]);
        assert!(matcher.is_match(&deep_path));

        let exact_deep = GlobMatcher::new(std::slice::from_ref(&deep_path));
        assert!(exact_deep.is_match(&deep_path));
        assert!(!exact_deep.is_match(&format!("{deep_path}/extra")));

        let mid_wildcard = GlobMatcher::new(&["seg0/**/seg20/**/seg39".to_owned()]);
        assert!(mid_wildcard.is_match(&deep_path));
    }

    #[test]
    fn glob_matcher_handles_utf8_and_dotfiles() {
        let utf8_glob = GlobMatcher::new(&["文档/**/报告-?.txt".to_owned()]);
        assert!(utf8_glob.is_match("文档/2026/报告-甲.txt"));
        assert!(!utf8_glob.is_match("文档/2026/报告-甲乙.txt"));

        let bracket_utf8 = GlobMatcher::new(&["caf[éè]/file.txt".to_owned()]);
        assert!(bracket_utf8.is_match("café/file.txt"));
        assert!(bracket_utf8.is_match("cafè/file.txt"));
        assert!(!bracket_utf8.is_match("cafe/file.txt"));

        // Matches picomatch `{ dot: true }` semantics.
        let dot_glob = GlobMatcher::new(&["**/*.env".to_owned()]);
        assert!(dot_glob.is_match(".hidden/app.env"));
        assert!(dot_glob.is_match(".env"));
    }
}
