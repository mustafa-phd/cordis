//! Canonical WASM-only plugin policy constants and zero-regex path validators.
//!
//! Shared across `cordis-wasm-host`, `cordis-hmr`, `cordis-include`, and `cordis-cli`
//! so every loader and validator enforces the exact same forbidden native extension set
//! on both native and `wasm32` targets.

/// Forbidden native dynamic library / addon extensions (with leading dot), rejected by
/// the Cordis WASM-only plugin policy.
pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

/// Forbidden native dynamic library / addon extension stems (without leading dot), for
/// callers inspecting [`std::path::Path::extension`].
pub const FORBIDDEN_NATIVE_EXTENSION_STEMS: &[&str] = &["node", "so", "dylib", "dll", "pyd", "sl"];

/// Strips any trailing `#fragment` and `?query` from a path or URL specifier.
#[inline]
pub fn strip_query_and_fragment(path: &str) -> &str {
    let without_frag = path.split('#').next().unwrap_or(path);
    without_frag.split('?').next().unwrap_or(without_frag)
}

/// Returns the matching canonical forbidden native extension (e.g. `".node"`, `".so"`)
/// if `path` ends with one (case-insensitive, ignoring `?query`/`#fragment`, zero regex).
pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
    let clean = strip_query_and_fragment(path).trim();
    let lower = clean.to_ascii_lowercase();
    FORBIDDEN_NATIVE_EXTENSIONS
        .iter()
        .copied()
        .find(|ext| lower.ends_with(ext))
}

/// Returns `true` if `path` ends with a forbidden native dynamic library / addon extension
/// (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) using plain suffix checks (zero regex).
#[inline]
pub fn is_forbidden_native_extension(path: &str) -> bool {
    find_forbidden_native_extension(path).is_some()
}

/// Returns `true` if `path` ends with `.wasm` (case-insensitive, ignoring `?query`/`#fragment`,
/// zero regex).
#[inline]
pub fn is_wasm_path(path: &str) -> bool {
    let clean = strip_query_and_fragment(path).trim();
    clean.len() >= 5 && clean[clean.len() - 5..].eq_ignore_ascii_case(".wasm")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_forbidden_native_extensions() {
        for ext in FORBIDDEN_NATIVE_EXTENSIONS {
            let p = format!("/plugins/bad{ext}");
            assert!(is_forbidden_native_extension(&p));
            assert_eq!(find_forbidden_native_extension(&p), Some(*ext));
            let upper = format!("/plugins/bad{}", ext.to_ascii_uppercase());
            assert!(is_forbidden_native_extension(&upper));
            assert_eq!(find_forbidden_native_extension(&upper), Some(*ext));
            let with_query = format!("/plugins/bad{ext}?v=1#frag");
            assert!(is_forbidden_native_extension(&with_query));
            assert!(!is_wasm_path(&p));
        }
    }

    #[test]
    fn validates_wasm_paths_case_insensitively() {
        assert!(is_wasm_path("/plugins/echo.wasm"));
        assert!(is_wasm_path("/plugins/ECHO.WASM?v=2#main"));
        assert!(!is_wasm_path("/plugins/readme.txt"));
        assert!(!is_wasm_path(""));
        assert!(!is_wasm_path(".was"));
    }
}
