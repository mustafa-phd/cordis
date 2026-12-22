use std::collections::BTreeMap;

use cordis_fs::{EntryType, FsError, FsErrorCode, Stats};
use cordis_server::body::Headers;
use cordis_server::static_files::*;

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

#[test]
fn fs_error_status_maps_intercept_denied_and_permission_denied_to_403() {
    let intercept_err = FsError::intercept_denied(None, "blocked by intercept");
    assert_eq!(fs_error_status(Some(&intercept_err)), (403, "Forbidden"));

    let perm_err = FsError::new(FsErrorCode::PermissionDenied, None, "denied");
    assert_eq!(fs_error_status(Some(&perm_err)), (403, "Forbidden"));

    let not_found = FsError::new(FsErrorCode::NotFound, None, "missing");
    assert_eq!(fs_error_status(Some(&not_found)), (404, "Not Found"));
    assert_eq!(fs_error_status(None), (404, "Not Found"));
}

#[test]
fn compute_etag_supports_strong_default_and_weak_opt_in() {
    let stats = Stats {
        entry_type: EntryType::File,
        size: 128,
        mtime_ms: 1_700_000_000_000,
        mode: None,
        ino: None,
        dev: None,
        version: None,
    };
    let strong = compute_etag(&stats);
    assert!(strong.starts_with('"') && strong.ends_with('"'));
    assert!(!strong.starts_with("W/"));

    let strong_br = compute_etag_with_encoding(&stats, Some("br"));
    assert!(strong_br.starts_with('"') && strong_br.ends_with("-br\""));

    let weak = compute_etag_with_options(&stats, None, false);
    assert_eq!(weak, format!("W/{strong}"));

    let weak_gz = compute_etag_with_options(&stats, Some("gzip"), false);
    assert!(weak_gz.starts_with("W/\"") && weak_gz.ends_with("-gzip\""));
}

#[test]
fn is_fresh_uses_weak_comparison_for_strong_and_weak_etags() {
    let mut h_weak = Headers::new();
    h_weak.set("if-none-match", "W/\"abc\"");
    assert!(is_fresh(&h_weak, Some("\"abc\""), None));
    assert!(is_fresh(&h_weak, Some("W/\"abc\""), None));

    let mut h_strong = Headers::new();
    h_strong.set("if-none-match", "\"abc\"");
    assert!(is_fresh(&h_strong, Some("\"abc\""), None));
    assert!(is_fresh(&h_strong, Some("W/\"abc\""), None));
}

#[test]
fn if_range_matches_validates_strong_etags_and_exact_http_dates() {
    let mtime_ms = 1_700_000_000_456;
    let lm = format_http_date(mtime_ms).unwrap();
    let earlier = format_http_date(mtime_ms - 1_000).unwrap();
    let later = format_http_date(mtime_ms + 1_000).unwrap();

    // Absent If-Range always matches.
    let empty = Headers::new();
    assert!(if_range_matches(&empty, Some("\"v1\""), Some(mtime_ms)));
    assert!(if_range_matches(&empty, None, None));

    // Exact strong ETag match.
    let mut h = Headers::new();
    h.set("if-range", "\"v1\"");
    assert!(if_range_matches(&h, Some("\"v1\""), Some(mtime_ms)));
    assert!(!if_range_matches(&h, Some("\"v2\""), Some(mtime_ms)));
    assert!(!if_range_matches(&h, Some("W/\"v1\""), Some(mtime_ms)));
    assert!(!if_range_matches(&h, None, Some(mtime_ms)));

    // Weak If-Range is always rejected per RFC 9110 Section 13.1.5.
    for weak in ["W/\"v1\"", "w/\"v1\""] {
        let mut hw = Headers::new();
        hw.set("if-range", weak);
        assert!(!if_range_matches(&hw, Some("\"v1\""), Some(mtime_ms)));
        assert!(!if_range_matches(&hw, Some("W/\"v1\""), Some(mtime_ms)));
    }

    // Exact HTTP-date match (one-second precision).
    let mut hd = Headers::new();
    hd.set("if-range", &lm);
    assert!(if_range_matches(&hd, Some("\"v1\""), Some(mtime_ms)));
    assert!(if_range_matches(&hd, Some("W/\"v1\""), Some(mtime_ms)));
    assert!(!if_range_matches(&hd, Some("\"v1\""), None));
    assert!(!if_range_matches(&hd, Some("\"v1\""), Some(-1)));

    // Stale or future HTTP-dates do not match.
    for other_date in [earlier, later] {
        let mut h_other = Headers::new();
        h_other.set("if-range", &other_date);
        assert!(!if_range_matches(&h_other, Some("\"v1\""), Some(mtime_ms)));
    }

    // Malformed values return false.
    for bad in ["", "   ", "\"", "\"v1", "\"v1\", \"v2\"", "not-a-date"] {
        let mut hb = Headers::new();
        hb.set("if-range", bad);
        assert!(
            !if_range_matches(&hb, Some("\"v1\""), Some(mtime_ms)),
            "expected false for bad If-Range={bad:?}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn apply_headers_batches_owned_and_borrowed_entries_preserving_unrelated_headers() {
    use std::borrow::Cow;

    use cordis_server::body::Response;
    use cordis_server::static_files::service::apply_headers;

    let res = Response::new();
    res.set_header("x-request-id", "req-123");
    res.set_header("content-type", "text/plain");

    let headers = vec![
        (
            "content-type",
            Cow::Borrowed("text/javascript; charset=utf-8"),
        ),
        ("etag", Cow::Owned("\"abc\"".to_owned())),
        ("cache-control", Cow::Owned("public, max-age=60".to_owned())),
        ("accept-ranges", Cow::Borrowed("bytes")),
        ("content-length", Cow::Owned("4096".to_owned())),
    ];
    apply_headers(&res, headers);

    res.with_headers(|h| {
        assert_eq!(h.get("x-request-id").as_deref(), Some("req-123"));
        assert_eq!(
            h.get("content-type").as_deref(),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(h.get("etag").as_deref(), Some("\"abc\""));
        assert_eq!(
            h.get("cache-control").as_deref(),
            Some("public, max-age=60")
        );
        assert_eq!(h.get("accept-ranges").as_deref(), Some("bytes"));
        assert_eq!(h.get("content-length").as_deref(), Some("4096"));
    });
}
