//! Cordis static file server middleware over `std:fs` and `std:server`.
//!
//! Features:
//! - Canonical root caching with symlink containment and retarget refresh
//! - Zero-regex glob exclusions (`picomatch` `dot: true` semantics)
//! - Bounded parallel candidate probing (`MAX_PROBE_CONCURRENCY = 8`) with strict precedence
//! - Single-open MIME sniffing up to `MAX_PROBE_BYTES` (1 MiB) with replay streaming
//! - Strong/weak `ETag`, `Last-Modified`, `Cache-Control`, `304 Not Modified`, `If-Range`,
//!   `206 Partial Content`, `416 Range Not Satisfiable`, `HEAD` parity, `301` directory redirects,
//!   SPA fallback, `fallthrough`, and custom `error_pages`
//! - Binary `postcard` serialization for [`StaticConfig`] and [`Disposition`]
//! - Full `wasm32-unknown-unknown` compatibility (pure config, glob, MIME, and HTTP helpers)

pub mod config;
pub mod glob;
pub mod http;
pub mod mime;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use config::{Disposition, DotfilesPolicy, StaticConfig};
pub use glob::GlobMatcher;
pub use http::{
    ParsedRange, PrecompressedEncoding, build_cache_control, build_redirect_location,
    collapse_slashes, compute_etag, compute_etag_with_encoding, compute_etag_with_options,
    decode_uri_component, encode_path, encode_uri_component, format_http_date, fs_error_status,
    has_dotfile_segment, if_range_matches, is_fresh, is_spa_route, normalize_route_prefix,
    parse_accept_encoding, parse_range,
};
pub use mime::{
    MAX_PROBE_BYTES, SniffDecision, StreamProbeResult, content_type, create_replay_stream,
    probe_stream_mime, sniff_magic_bytes,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle, register};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cordis_fs::{EntryType, Stats};

    use super::*;

    #[test]
    fn static_config_defaults_and_postcard_roundtrip() {
        let default_cfg = StaticConfig::new("memory:///site/");
        assert!(default_cfg.strong_etag);
        assert_eq!(default_cfg.dotfiles, DotfilesPolicy::Ignore);
        assert!(!default_cfg.precompressed);

        for disp in [Disposition::Attachment, Disposition::Inline] {
            let encoded = disp.to_postcard().unwrap();
            let decoded = Disposition::from_postcard(&encoded).unwrap();
            assert_eq!(decoded, disp);
        }

        for policy in [
            DotfilesPolicy::Ignore,
            DotfilesPolicy::Deny,
            DotfilesPolicy::Allow,
        ] {
            let encoded = policy.to_postcard().unwrap();
            let decoded = DotfilesPolicy::from_postcard(&encoded).unwrap();
            assert_eq!(decoded, policy);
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
            strong_etag: false,
            last_modified: true,
            cache_control: true,
            max_age: 31_536_000,
            immutable: true,
            accept_ranges: true,
            spa_fallback: Some("index.html".to_owned()),
            dotfiles: DotfilesPolicy::Deny,
            precompressed: true,
        };

        let encoded = cfg.to_postcard().unwrap();
        let decoded = StaticConfig::from_postcard(&encoded).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn dotfile_segment_detection() {
        assert!(has_dotfile_segment(".env"));
        assert!(has_dotfile_segment("/.env"));
        assert!(has_dotfile_segment("nested/.git/config"));
        assert!(has_dotfile_segment(".well-known/security.txt"));
        assert!(has_dotfile_segment("a/b/.hidden/"));
        assert!(!has_dotfile_segment(""));
        assert!(!has_dotfile_segment("/"));
        assert!(!has_dotfile_segment("index.html"));
        assert!(!has_dotfile_segment("nested/app.bundle.js"));
        assert!(!has_dotfile_segment("a/file..txt"));
    }

    #[test]
    fn accept_encoding_parsing_and_per_encoding_etag() {
        assert_eq!(
            parse_accept_encoding("gzip, br"),
            vec![PrecompressedEncoding::Brotli, PrecompressedEncoding::Gzip]
        );
        assert_eq!(
            parse_accept_encoding("br;q=0, gzip;q=0.8"),
            vec![PrecompressedEncoding::Gzip]
        );
        assert_eq!(
            parse_accept_encoding("gzip;q=1.0, br;q=0.5"),
            vec![PrecompressedEncoding::Gzip, PrecompressedEncoding::Brotli]
        );
        assert_eq!(
            parse_accept_encoding("*, br;q=0"),
            vec![PrecompressedEncoding::Gzip]
        );
        assert_eq!(
            parse_accept_encoding("x-gzip;q=0.7"),
            vec![PrecompressedEncoding::Gzip]
        );
        assert_eq!(parse_accept_encoding("deflate, identity"), Vec::new());
        assert_eq!(parse_accept_encoding("br;q=0, gzip;q=0"), Vec::new());
        assert_eq!(
            parse_accept_encoding("br;q=invalid, gzip"),
            vec![PrecompressedEncoding::Gzip]
        );

        let stats = Stats {
            entry_type: EntryType::File,
            size: 128,
            mtime_ms: 1_700_000_000_000,
            mode: None,
            ino: None,
            dev: None,
            version: None,
        };
        let raw = compute_etag(&stats);
        let br = compute_etag_with_encoding(&stats, Some("br"));
        let gz = compute_etag_with_encoding(&stats, Some("gzip"));
        assert_ne!(raw, br);
        assert_ne!(raw, gz);
        assert_ne!(br, gz);
        assert!(br.ends_with("-br\""));
        assert!(gz.ends_with("-gzip\""));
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
        assert_eq!(parse_range("bytes=10-5", 16), ParsedRange::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 16), ParsedRange::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-2, 4-6", 16), ParsedRange::Ignore);
        assert_eq!(parse_range("items=0-2", 16), ParsedRange::Ignore);
        assert_eq!(parse_range("bytes=-", 16), ParsedRange::Ignore);
        assert_eq!(parse_range("bytes=abc-def", 16), ParsedRange::Ignore);
        assert_eq!(parse_range("bytes=123", 16), ParsedRange::Ignore);
    }
}
