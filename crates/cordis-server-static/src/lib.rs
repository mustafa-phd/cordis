#![forbid(unsafe_code)]

//! Cordis static file server middleware over `std:fs` and `std:server`.
//!
//! Features:
//! - Canonical root caching with symlink containment and retarget refresh
//! - Zero-regex glob exclusions (`picomatch` `dot: true` semantics)
//! - Bounded parallel candidate probing (`MAX_PROBE_CONCURRENCY = 8`) with strict precedence
//! - Single-open MIME sniffing up to `MAX_PROBE_BYTES` (1 MiB) with replay streaming
//! - Weak `ETag`, `Last-Modified`, `Cache-Control`, `304 Not Modified`, `206 Partial Content`,
//!   `416 Range Not Satisfiable`, `HEAD` parity, `301` directory redirects, SPA fallback,
//!   `fallthrough`, and custom `error_pages`
//! - Binary `postcard` serialization for [`StaticConfig`] and [`Disposition`]
//! - Full `wasm32-unknown-unknown` compatibility (pure config, glob, MIME, and HTTP helpers)

pub mod config;
pub mod glob;
pub mod http;
pub mod mime;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use config::{Disposition, StaticConfig};
pub use glob::GlobMatcher;
pub use http::{
    build_cache_control, build_redirect_location, collapse_slashes, compute_etag,
    compute_etag_with_encoding, decode_uri_component, encode_path, encode_uri_component,
    format_http_date, fs_error_status, is_fresh, is_spa_route, normalize_route_prefix, parse_range,
    ParsedRange,
};
pub use mime::{
    content_type, create_replay_stream, probe_stream_mime, sniff_magic_bytes, SniffDecision,
    StreamProbeResult, MAX_PROBE_BYTES,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{register, StaticError, StaticHandle, MAX_PROBE_CONCURRENCY};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn postcard_roundtrip_static_config_and_disposition() {
        for disp in [Disposition::Attachment, Disposition::Inline] {
            let encoded = disp.to_postcard().unwrap();
            let decoded = Disposition::from_postcard(&encoded).unwrap();
            assert_eq!(decoded, disp);
        }

        let mut error_pages = BTreeMap::new();
        error_pages.insert(404, "errors/404.html".to_owned());
        error_pages.insert(500, "errors/500.html".to_owned());

        let cfg = StaticConfig {
            root: "memory:///site/".to_owned(),
            disposition: Some(Disposition::Attachment),
            fallthrough: true,
            exclude: vec!["**/.*".to_owned(), "private/**".to_owned()],
            index: vec!["index.html".to_owned(), "index.htm".to_owned()],
            redirect: true,
            extensions: vec![".html".to_owned(), ".htm".to_owned()],
            error_pages,
            etag: true,
            last_modified: true,
            cache_control: true,
            max_age: 31_536_000,
            immutable: true,
            accept_ranges: true,
            spa_fallback: Some("index.html".to_owned()),
            pre_compressed: true,
        };

        let encoded = cfg.to_postcard().unwrap();
        let decoded = StaticConfig::from_postcard(&encoded).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn glob_matcher_supports_picomatch_dot_true_patterns() {
        let m = GlobMatcher::new(&[
            "**/.*".to_owned(),
            "sub/**".to_owned(),
            "*.html".to_owned(),
            "private/*".to_owned(),
            "blocked-root.txt".to_owned(),
            "{a,b}.txt".to_owned(),
        ]);

        assert!(m.is_match(".secret"));
        assert!(m.is_match("nested/.env"));
        assert!(m.is_match("sub/index.html"));
        assert!(m.is_match("sub/deep/file.txt"));
        assert!(m.is_match("hello.html"));
        assert!(!m.is_match("dir/hello.html"));
        assert!(m.is_match("private/hidden.txt"));
        assert!(!m.is_match("private/nested/hidden.txt"));
        assert!(m.is_match("blocked-root.txt"));
        assert!(m.is_match("a.txt"));
        assert!(m.is_match("b.txt"));
        assert!(!m.is_match("public.txt"));
    }

    #[test]
    fn http_helpers_redirect_ranges_and_etag() {
        assert_eq!(build_redirect_location("", "sub"), "/sub/");
        assert_eq!(build_redirect_location("/prefix", "sub"), "/prefix/sub/");
        assert_eq!(build_redirect_location("//prefix/", "sub"), "/prefix/sub/");
        assert_eq!(build_redirect_location("", "my%20dir"), "/my%20dir/");
        assert_eq!(
            parse_range("bytes=2-5", 16),
            ParsedRange::Range { start: 2, end: 5 }
        );
        assert_eq!(
            parse_range("bytes=12-", 16),
            ParsedRange::Range { start: 12, end: 15 }
        );
        assert_eq!(
            parse_range("bytes=-4", 16),
            ParsedRange::Range { start: 12, end: 15 }
        );
        assert_eq!(parse_range("bytes=16-20", 16), ParsedRange::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-2, 4-6", 16), ParsedRange::Ignore);
        assert_eq!(parse_range("items=0-2", 16), ParsedRange::Ignore);
    }
}
