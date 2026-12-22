use super::harness::*;
use super::probing_and_streaming::ChunkedFs;

#[tokio::test]
async fn static_46_default_caching_headers() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    let etag = res.headers.get("etag").unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"') && !etag.starts_with("W/\""));
    let lm = res.headers.get("last-modified").unwrap();
    assert!(cordis_server::http_util::parse_http_date(lm).is_some());
    assert_eq!(res.headers.get("cache-control"), Some("public, max-age=0"));
    assert_eq!(res.headers.get("accept-ranges"), Some("bytes"));
    let body = res.text().await.unwrap();
    assert_eq!(body, "<h1>Hello</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_47_cache_control_max_age_immutable_and_disabling_headers() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.max_age = 31_536_000;
    cfg.immutable = true;
    let env = TestEnv::setup(cfg).await;
    let res1 = env.get("/hello.html").await;
    assert_eq!(res1.status, 200);
    assert_eq!(
        res1.headers.get("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    env.dispose().await;

    let mut cfg2 = StaticConfig::new("memory:///site/");
    cfg2.etag = false;
    cfg2.last_modified = false;
    cfg2.cache_control = false;
    cfg2.accept_ranges = false;
    let env2 = TestEnv::setup(cfg2).await;
    let res2 = env2.get("/hello.html").await;
    assert_eq!(res2.status, 200);
    assert_eq!(res2.headers.get("etag"), None);
    assert_eq!(res2.headers.get("last-modified"), None);
    assert_eq!(res2.headers.get("cache-control"), None);
    assert_eq!(res2.headers.get("accept-ranges"), None);
    assert_eq!(res2.headers.get("content-length"), Some("15"));
    env2.dispose().await;
}

struct NoVersionFs(MemoryFs);
impl FsProvider for NoVersionFs {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        self.0.supported_ops()
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.0.realpath(url)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.0.read(url, options)
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let mut s = self.0.stat(url, follow).await?;
            s.version = None;
            Ok(s)
        })
    }
}

#[tokio::test]
async fn static_48_strong_and_weak_etag_from_size_and_mtime_when_version_absent() {
    let provider = Arc::new(NoVersionFs(build_memory_fs(default_site())));
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    let etag = res.headers.get("etag").unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.contains('-') && etag.ends_with('"'));

    let r304 = env
        .req("GET", "/hello.html", &[("if-none-match", &etag)])
        .await;
    assert_eq!(r304.status, 304);
    assert_eq!(r304.text().await.unwrap(), "");
    env.dispose().await;

    let provider_weak = Arc::new(NoVersionFs(build_memory_fs(default_site())));
    let mut weak_cfg = StaticConfig::new("memory:///site/");
    weak_cfg.strong_etag = false;
    let env_weak = TestEnv::with_provider(weak_cfg, provider_weak, None).await;
    let res_weak = env_weak.get("/hello.html").await;
    assert_eq!(res_weak.status, 200);
    let weak_etag = res_weak.headers.get("etag").unwrap().to_owned();
    assert!(weak_etag.starts_with("W/\"") && weak_etag.contains('-') && weak_etag.ends_with('"'));
    let r304_weak = env_weak
        .req("GET", "/hello.html", &[("if-none-match", &weak_etag)])
        .await;
    assert_eq!(r304_weak.status, 304);
    env_weak.dispose().await;
}

struct CountingFs {
    inner: MemoryFs,
    reads: Arc<AtomicUsize>,
}
impl FsProvider for CountingFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        self.inner.supported_ops()
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.inner.realpath(url)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(url, options)
    }
}

#[tokio::test]
async fn static_49_304_not_modified_zero_reads() {
    let reads = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingFs {
        inner: build_memory_fs(default_site()),
        reads: Arc::clone(&reads),
    });
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.max_age = 60;
    let env = TestEnv::with_provider(cfg, provider, None).await;

    let first = env.get("/hello.html").await;
    assert_eq!(first.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    let etag = first.headers.get("etag").unwrap().to_owned();
    let lm = first.headers.get("last-modified").unwrap().to_owned();
    let weak = format!("W/{etag}");

    // Strong match
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req("GET", "/hello.html", &[("if-none-match", &etag)])
        .await;
    assert_eq!(r.status, 304);
    assert_eq!(r.headers.get("etag"), Some(etag.as_str()));
    assert_eq!(r.headers.get("last-modified"), Some(lm.as_str()));
    assert_eq!(r.headers.get("cache-control"), Some("public, max-age=60"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Weak If-None-Match against strong ETag still matches per RFC 9110 Section 13.1.2
    reads.store(0, Ordering::SeqCst);
    let r_weak = env
        .req("GET", "/hello.html", &[("if-none-match", &weak)])
        .await;
    assert_eq!(r_weak.status, 304);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Comma-separated list with strong ETag
    reads.store(0, Ordering::SeqCst);
    let list = format!("\"other\", {etag}");
    let r = env
        .req("GET", "/hello.html", &[("if-none-match", &list)])
        .await;
    assert_eq!(r.status, 304);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Wildcard
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req("GET", "/hello.html", &[("if-none-match", "*")])
        .await;
    assert_eq!(r.status, 304);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Mismatched If-None-Match overrides fresh If-Modified-Since
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req(
            "GET",
            "/hello.html",
            &[("if-none-match", "W/\"stale\""), ("if-modified-since", &lm)],
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    // Fresh If-Modified-Since without If-None-Match
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req("GET", "/hello.html", &[("if-modified-since", &lm)])
        .await;
    assert_eq!(r.status, 304);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Stale If-Modified-Since
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req(
            "GET",
            "/hello.html",
            &[("if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT")],
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    env.dispose().await;
}

// ============================================================================
// 14. range requests
// ============================================================================

#[tokio::test]
async fn static_50_single_byte_ranges_206() {
    let mut files = BTreeMap::new();
    files.insert("data.txt".to_owned(), MemoryTree::text("0123456789abcdef"));
    let env = TestEnv::setup_files(StaticConfig::new("memory:///site/"), files).await;

    let r1 = env.req("GET", "/data.txt", &[("range", "bytes=2-5")]).await;
    assert_eq!(r1.status, 206);
    assert_eq!(r1.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(r1.headers.get("content-length"), Some("4"));
    assert_eq!(r1.text().await.unwrap(), "2345");

    let r2 = env.req("GET", "/data.txt", &[("range", "bytes=12-")]).await;
    assert_eq!(r2.status, 206);
    assert_eq!(r2.headers.get("content-range"), Some("bytes 12-15/16"));
    assert_eq!(r2.text().await.unwrap(), "cdef");

    let r3 = env.req("GET", "/data.txt", &[("range", "bytes=-4")]).await;
    assert_eq!(r3.status, 206);
    assert_eq!(r3.headers.get("content-range"), Some("bytes 12-15/16"));
    assert_eq!(r3.text().await.unwrap(), "cdef");

    let r4 = env
        .req("GET", "/data.txt", &[("range", "bytes=10-999")])
        .await;
    assert_eq!(r4.status, 206);
    assert_eq!(r4.headers.get("content-range"), Some("bytes 10-15/16"));
    assert_eq!(r4.text().await.unwrap(), "abcdef");
    env.dispose().await;
}

#[tokio::test]
async fn static_51_416_range_not_satisfiable_zero_reads() {
    let mut files = BTreeMap::new();
    files.insert("data.txt".to_owned(), MemoryTree::text("0123456789abcdef"));
    files.insert("empty.txt".to_owned(), MemoryTree::text(""));
    let reads = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingFs {
        inner: build_memory_fs(files),
        reads: Arc::clone(&reads),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    for range in ["bytes=16-20", "bytes=10-5", "bytes=-0"] {
        reads.store(0, Ordering::SeqCst);
        let res = env.req("GET", "/data.txt", &[("range", range)]).await;
        assert_eq!(res.status, 416, "range={range}");
        assert_eq!(res.headers.get("content-range"), Some("bytes */16"));
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    for malformed in ["bytes=-", "bytes=abc-def", "bytes=123"] {
        let res = env.req("GET", "/data.txt", &[("range", malformed)]).await;
        assert_eq!(res.status, 200, "malformed range={malformed}");
        assert_eq!(res.text().await.unwrap(), "0123456789abcdef");
    }

    reads.store(0, Ordering::SeqCst);
    let empty = env
        .req("GET", "/empty.txt", &[("range", "bytes=0-0")])
        .await;
    assert_eq!(empty.status, 416);
    assert_eq!(empty.headers.get("content-range"), Some("bytes */0"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_52_fallback_200_for_multi_range_other_unit_or_disabled() {
    let mut files = BTreeMap::new();
    files.insert("data.txt".to_owned(), MemoryTree::text("0123456789abcdef"));
    let env = TestEnv::setup_files(StaticConfig::new("memory:///site/"), files.clone()).await;

    let multi = env
        .req("GET", "/data.txt", &[("range", "bytes=0-2, 4-6")])
        .await;
    assert_eq!(multi.status, 200);
    assert_eq!(multi.text().await.unwrap(), "0123456789abcdef");

    let other = env.req("GET", "/data.txt", &[("range", "items=0-2")]).await;
    assert_eq!(other.status, 200);
    assert_eq!(other.text().await.unwrap(), "0123456789abcdef");
    env.dispose().await;

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.accept_ranges = false;
    let env2 = TestEnv::setup_files(cfg, files).await;
    let disabled = env2
        .req("GET", "/data.txt", &[("range", "bytes=0-3")])
        .await;
    assert_eq!(disabled.status, 200);
    assert_eq!(disabled.headers.get("accept-ranges"), None);
    assert_eq!(disabled.text().await.unwrap(), "0123456789abcdef");
    env2.dispose().await;
}

#[tokio::test]
async fn static_52b_if_range_strong_etag_http_date_weak_malformed_and_head() {
    let mut files = BTreeMap::new();
    files.insert("data.txt".to_owned(), MemoryTree::text("0123456789abcdef"));
    let reads = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingFs {
        inner: build_memory_fs(files.clone()),
        reads: Arc::clone(&reads),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let initial = env.get("/data.txt").await;
    assert_eq!(initial.status, 200);
    let etag = initial.headers.get("etag").unwrap().to_owned();
    let lm = initial.headers.get("last-modified").unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'));

    // Matching strong ETag -> 206 Partial Content (GET + HEAD).
    let r_etag_ok = env
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &etag)],
        )
        .await;
    assert_eq!(r_etag_ok.status, 206);
    assert_eq!(r_etag_ok.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(r_etag_ok.headers.get("content-length"), Some("4"));
    assert_eq!(r_etag_ok.headers.get("etag"), Some(etag.as_str()));
    assert_eq!(r_etag_ok.text().await.unwrap(), "2345");

    reads.store(0, Ordering::SeqCst);
    let h_etag_ok = env
        .req(
            "HEAD",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &etag)],
        )
        .await;
    assert_eq!(h_etag_ok.status, 206);
    assert_eq!(h_etag_ok.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(h_etag_ok.headers.get("content-length"), Some("4"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Stale strong ETag -> 200 OK full representation (GET + HEAD).
    let r_etag_stale = env
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", "\"stale\"")],
        )
        .await;
    assert_eq!(r_etag_stale.status, 200);
    assert_eq!(r_etag_stale.headers.get("content-range"), None);
    assert_eq!(r_etag_stale.headers.get("content-length"), Some("16"));
    assert_eq!(r_etag_stale.text().await.unwrap(), "0123456789abcdef");

    reads.store(0, Ordering::SeqCst);
    let h_etag_stale = env
        .req(
            "HEAD",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", "\"stale\"")],
        )
        .await;
    assert_eq!(h_etag_stale.status, 200);
    assert_eq!(h_etag_stale.headers.get("content-range"), None);
    assert_eq!(h_etag_stale.headers.get("content-length"), Some("16"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Weak ETag in If-Range header -> 200 OK even when opaque tag matches.
    let weak_etag = format!("W/{etag}");
    let r_weak_hdr = env
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &weak_etag)],
        )
        .await;
    assert_eq!(r_weak_hdr.status, 200);
    assert_eq!(r_weak_hdr.headers.get("content-range"), None);
    assert_eq!(r_weak_hdr.text().await.unwrap(), "0123456789abcdef");

    // Exact Last-Modified HTTP-date -> 206 Partial Content (GET + HEAD).
    let r_date_ok = env
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &lm)],
        )
        .await;
    assert_eq!(r_date_ok.status, 206);
    assert_eq!(r_date_ok.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(r_date_ok.text().await.unwrap(), "2345");

    reads.store(0, Ordering::SeqCst);
    let h_date_ok = env
        .req(
            "HEAD",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &lm)],
        )
        .await;
    assert_eq!(h_date_ok.status, 206);
    assert_eq!(h_date_ok.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Stale HTTP-date -> 200 OK.
    let r_date_stale = env
        .req(
            "GET",
            "/data.txt",
            &[
                ("range", "bytes=2-5"),
                ("if-range", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ],
        )
        .await;
    assert_eq!(r_date_stale.status, 200);
    assert_eq!(r_date_stale.headers.get("content-range"), None);
    assert_eq!(r_date_stale.text().await.unwrap(), "0123456789abcdef");

    // Malformed If-Range -> 200 OK.
    let r_malformed = env
        .req(
            "GET",
            "/data.txt",
            &[
                ("range", "bytes=2-5"),
                ("if-range", "not-a-valid-validator"),
            ],
        )
        .await;
    assert_eq!(r_malformed.status, 200);
    assert_eq!(r_malformed.headers.get("content-range"), None);
    assert_eq!(r_malformed.text().await.unwrap(), "0123456789abcdef");

    // Stale, weak, or malformed If-Range overrides unsatisfiable Range (200 instead of 416).
    for bad_if_range in [
        "\"stale\"",
        weak_etag.as_str(),
        "Thu, 01 Jan 1970 00:00:00 GMT",
        "not-a-valid-validator",
    ] {
        let r_override = env
            .req(
                "GET",
                "/data.txt",
                &[("range", "bytes=16-20"), ("if-range", bad_if_range)],
            )
            .await;
        assert_eq!(r_override.status, 200, "if-range={bad_if_range}");
        assert_eq!(r_override.headers.get("content-range"), None);
        assert_eq!(r_override.text().await.unwrap(), "0123456789abcdef");
    }

    // Matching If-Range with unsatisfiable Range still returns 416 with zero reads.
    reads.store(0, Ordering::SeqCst);
    let r_416 = env
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=16-20"), ("if-range", &etag)],
        )
        .await;
    assert_eq!(r_416.status, 416);
    assert_eq!(r_416.headers.get("content-range"), Some("bytes */16"));
    assert_eq!(r_416.headers.get("etag"), Some(etag.as_str()));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    env.dispose().await;

    // strong_etag = false emits weak W/"..." ETags and rejects ETag If-Range while still
    // allowing If-None-Match 304 and Last-Modified If-Range 206.
    let mut weak_cfg = StaticConfig::new("memory:///site/");
    weak_cfg.strong_etag = false;
    let env_weak = TestEnv::setup_files(weak_cfg, files).await;

    let first_weak = env_weak.get("/data.txt").await;
    assert_eq!(first_weak.status, 200);
    let server_weak_etag = first_weak.headers.get("etag").unwrap().to_owned();
    let server_lm = first_weak.headers.get("last-modified").unwrap().to_owned();
    assert!(server_weak_etag.starts_with("W/\"") && server_weak_etag.ends_with('"'));
    let stripped_strong = server_weak_etag.strip_prefix("W/").unwrap().to_owned();

    // Weak ETag in If-Range -> 200 OK.
    let r_weak_if_range = env_weak
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &server_weak_etag)],
        )
        .await;
    assert_eq!(r_weak_if_range.status, 200);
    assert_eq!(r_weak_if_range.headers.get("content-range"), None);
    assert_eq!(r_weak_if_range.text().await.unwrap(), "0123456789abcdef");

    // Strong ETag in If-Range against weak server ETag -> 200 OK.
    let r_strong_vs_weak = env_weak
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &stripped_strong)],
        )
        .await;
    assert_eq!(r_strong_vs_weak.status, 200);
    assert_eq!(r_strong_vs_weak.headers.get("content-range"), None);
    assert_eq!(r_strong_vs_weak.text().await.unwrap(), "0123456789abcdef");

    // If-None-Match with weak ETag still returns 304.
    let r_weak_304 = env_weak
        .req("GET", "/data.txt", &[("if-none-match", &server_weak_etag)])
        .await;
    assert_eq!(r_weak_304.status, 304);

    // Matching Last-Modified in If-Range still returns 206 even when strong_etag = false.
    let r_weak_date_206 = env_weak
        .req(
            "GET",
            "/data.txt",
            &[("range", "bytes=2-5"), ("if-range", &server_lm)],
        )
        .await;
    assert_eq!(r_weak_date_206.status, 206);
    assert_eq!(
        r_weak_date_206.headers.get("content-range"),
        Some("bytes 2-5/16")
    );
    assert_eq!(r_weak_date_206.text().await.unwrap(), "2345");

    env_weak.dispose().await;
}

// ============================================================================
// 15. HEAD requests
// ============================================================================

#[tokio::test]
async fn static_53_head_matching_headers_zero_reads_for_known_extensions() {
    let mut files = default_site();
    files.insert("image".to_owned(), MemoryTree::bytes(PNG_1X1));
    let reads = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingFs {
        inner: build_memory_fs(files),
        reads: Arc::clone(&reads),
    });
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.error_pages.insert(404, "errors/404.html".to_owned());
    let env = TestEnv::with_provider(cfg, provider, None).await;

    let get_res = env.get("/hello.html").await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    reads.store(0, Ordering::SeqCst);
    let head_res = env.req("HEAD", "/hello.html", &[]).await;
    assert_eq!(head_res.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        head_res.headers.get("content-type"),
        get_res.headers.get("content-type")
    );
    assert_eq!(head_res.headers.get("content-length"), Some("15"));
    assert_eq!(head_res.headers.get("etag"), get_res.headers.get("etag"));
    assert_eq!(head_res.text().await.unwrap(), "");

    let etag = get_res.headers.get("etag").unwrap().to_owned();
    reads.store(0, Ordering::SeqCst);
    let h304 = env
        .req("HEAD", "/hello.html", &[("if-none-match", &etag)])
        .await;
    assert_eq!(h304.status, 304);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let h206 = env
        .req("HEAD", "/hello.html", &[("range", "bytes=0-3")])
        .await;
    assert_eq!(h206.status, 206);
    assert_eq!(h206.headers.get("content-range"), Some("bytes 0-3/15"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    let h301 = env.req("HEAD", "/sub", &[]).await;
    assert_eq!(h301.status, 301);
    assert_eq!(h301.headers.get("location"), Some("/sub/"));

    let h404 = env.req("HEAD", "/missing", &[]).await;
    assert_eq!(h404.status, 404);
    assert_eq!(
        h404.headers.get("content-type"),
        Some("text/html; charset=utf-8")
    );

    reads.store(0, Ordering::SeqCst);
    let h_png = env.req("HEAD", "/image", &[]).await;
    assert_eq!(h_png.status, 200);
    assert_eq!(h_png.headers.get("content-type"), Some("image/png"));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    env.dispose().await;
}

#[tokio::test]
async fn static_54_head_unknown_mime_zero_byte_no_read_and_cancel_probe() {
    let mut large_png = PNG_1X1.to_vec();
    large_png.resize(large_png.len() + 64 * 1024, 0x42);
    let mut files = BTreeMap::new();
    files.insert("image".to_owned(), MemoryTree::bytes(large_png.clone()));
    files.insert("empty".to_owned(), MemoryTree::text(""));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 1024,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let g = env.get("/image").await;
    assert_eq!(g.status, 200);
    assert_eq!(g.headers.get("content-type"), Some("image/png"));
    assert_eq!(g.bytes().await.unwrap().as_ref(), large_png.as_slice());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let h = env.req("HEAD", "/image", &[]).await;
    assert_eq!(h.status, 200);
    assert_eq!(h.headers.get("content-type"), Some("image/png"));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let h_empty = env.req("HEAD", "/empty", &[]).await;
    assert_eq!(h_empty.status, 200);
    assert_eq!(
        h_empty.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let g_empty = env.get("/empty").await;
    assert_eq!(g_empty.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

// ============================================================================
// 16. SPA fallback
// ============================================================================

#[tokio::test]
async fn static_55_spa_fallback_get_and_head() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.spa_fallback = Some("index.html".to_owned());
    let env = TestEnv::setup(cfg).await;

    let deep_get = env
        .req("GET", "/dashboard/settings", &[("accept", "text/html")])
        .await;
    assert_eq!(deep_get.status, 200);
    assert_eq!(
        deep_get.headers.get("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(deep_get.text().await.unwrap(), "<h1>Index</h1>\n");

    let deep_head = env
        .req("HEAD", "/dashboard/settings", &[("accept", "text/html")])
        .await;
    assert_eq!(deep_head.status, 200);
    assert_eq!(deep_head.headers.get("content-length"), Some("15"));
    assert_eq!(deep_head.text().await.unwrap(), "");

    let existing = env.get("/hello.html").await;
    assert_eq!(existing.status, 200);
    assert_eq!(existing.text().await.unwrap(), "<h1>Hello</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_56_spa_fallback_preserves_404_exclude_and_fallthrough() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.spa_fallback = Some("index.html".to_owned());
    cfg.exclude = vec!["**/.*".to_owned(), "private/**".to_owned()];
    cfg.error_pages.insert(404, "errors/404.html".to_owned());
    let env = TestEnv::setup(cfg).await;

    let secret = env.req("GET", "/.secret", &[("accept", "text/html")]).await;
    assert_eq!(secret.status, 404);
    assert_eq!(secret.text().await.unwrap(), "<h1>Not Found</h1>\n");

    let priv_missing = env
        .req("GET", "/private/dashboard", &[("accept", "text/html")])
        .await;
    assert_eq!(priv_missing.status, 404);

    let asset = env
        .req("GET", "/assets/chunk.js", &[("accept", "text/html")])
        .await;
    assert_eq!(asset.status, 404);

    let api = env
        .req("GET", "/api/users", &[("accept", "application/json")])
        .await;
    assert_eq!(api.status, 404);
    env.dispose().await;

    let mut cfg2 = StaticConfig::new("memory:///site/");
    cfg2.spa_fallback = Some("index.html".to_owned());
    cfg2.fallthrough = true;
    let env2 = TestEnv::setup(cfg2).await;
    env2.server
        .get(
            &env2.ctx,
            "/api/users",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(HttpResponseData::json(
                        200,
                        &sonic_rs::json!({ "ok": true }),
                    )?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let api_res = env2
        .req("GET", "/api/users", &[("accept", "application/json")])
        .await;
    assert_eq!(api_res.status, 200);
    let spa_res = env2
        .req("GET", "/app/profile", &[("accept", "text/html")])
        .await;
    assert_eq!(spa_res.status, 200);
    assert_eq!(spa_res.text().await.unwrap(), "<h1>Index</h1>\n");
    env2.dispose().await;
}

#[tokio::test]
async fn static_57_spa_fallback_enforces_root_containment_and_exclude() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.spa_fallback = Some("../outside.html".to_owned());
    let env = TestEnv::setup(cfg).await;
    assert_eq!(
        env.req("GET", "/dashboard", &[("accept", "text/html")])
            .await
            .status,
        404
    );
    env.dispose().await;

    let mut cfg2 = StaticConfig::new("memory:///site/");
    cfg2.spa_fallback = Some(".secret".to_owned());
    cfg2.exclude = vec!["**/.*".to_owned()];
    let env2 = TestEnv::setup(cfg2).await;
    assert_eq!(
        env2.req("GET", "/dashboard", &[("accept", "text/html")])
            .await
            .status,
        404
    );
    env2.dispose().await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp = TempDirGuard(make_temp_dir("spa-symlink"));
        let root_dir = tmp.0.join("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(tmp.0.join("outside.html"), "<h1>OUTSIDE</h1>\n").unwrap();
        symlink("../outside.html", root_dir.join("index.html")).unwrap();
        let mut cfg3 = StaticConfig::new("");
        cfg3.spa_fallback = Some("index.html".to_owned());
        let env3 = TestEnv::setup_local(&root_dir, cfg3).await;
        let res = env3
            .req("GET", "/dashboard", &[("accept", "text/html")])
            .await;
        assert_eq!(res.status, 404);
        assert_eq!(res.text().await.unwrap(), "");
        env3.dispose().await;
    }
}

// ============================================================================
// 17. canonical root caching & parallel candidate probing
// ============================================================================
