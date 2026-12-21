use super::harness::*;

#[tokio::test]
async fn static_66_precompressed_br_gz_negotiation_and_fallback() {
    let raw_js = "console.log('hello world');\n".repeat(100);
    let fake_br = b"PRECOMPRESSED-BROTLI-BYTES".to_vec();
    let fake_gz = b"PRECOMPRESSED-GZIP-BYTES".to_vec();

    let mut files = BTreeMap::new();
    files.insert("app.js".to_owned(), MemoryTree::text(&raw_js));
    files.insert("app.js.br".to_owned(), MemoryTree::bytes(fake_br.clone()));
    files.insert("app.js.gz".to_owned(), MemoryTree::bytes(fake_gz.clone()));
    files.insert(
        "only-gz.css".to_owned(),
        MemoryTree::text("body{color:red}"),
    );
    files.insert(
        "only-gz.css.gz".to_owned(),
        MemoryTree::bytes(b"GZIP-CSS".to_vec()),
    );
    files.insert(
        "archive.gz".to_owned(),
        MemoryTree::bytes(b"RAW-GZ-ARCHIVE".to_vec()),
    );
    files.insert(
        "archive.gz.br".to_owned(),
        MemoryTree::bytes(b"SHOULD-NOT-BE-SERVED".to_vec()),
    );

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.precompressed = true;
    cfg.disposition = Some(Disposition::Attachment);
    let env = TestEnv::setup_files(cfg, files.clone()).await;

    // 1. Accept-Encoding: gzip, br -> prefers .br, preserves original Content-Type and Content-Disposition, sets Vary
    let r_br = env
        .req("GET", "/app.js", &[("accept-encoding", "gzip, br")])
        .await;
    assert_eq!(r_br.status, 200);
    assert_eq!(r_br.headers.get("content-encoding"), Some("br"));
    assert_eq!(r_br.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(
        r_br.headers.get("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        r_br.headers.get("content-disposition"),
        Some("attachment; filename*=UTF-8''app.js")
    );
    assert_eq!(
        r_br.headers.get("content-length"),
        Some(fake_br.len().to_string().as_str())
    );
    assert_eq!(r_br.bytes().await.unwrap().as_ref(), fake_br.as_slice());

    // 2. Client q-value preference: br;q=0, gzip;q=0.8 -> serves .gz
    let r_gz_q0 = env
        .req(
            "GET",
            "/app.js",
            &[("accept-encoding", "br;q=0, gzip;q=0.8")],
        )
        .await;
    assert_eq!(r_gz_q0.status, 200);
    assert_eq!(r_gz_q0.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(r_gz_q0.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(r_gz_q0.bytes().await.unwrap().as_ref(), fake_gz.as_slice());

    // 3. Client q-value preference: gzip;q=1.0, br;q=0.5 -> serves .gz
    let r_gz = env
        .req(
            "GET",
            "/app.js",
            &[("accept-encoding", "gzip;q=1.0, br;q=0.5")],
        )
        .await;
    assert_eq!(r_gz.status, 200);
    assert_eq!(r_gz.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(r_gz.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(r_gz.bytes().await.unwrap().as_ref(), fake_gz.as_slice());

    // 4. No matching encoding -> serves uncompressed with Vary: Accept-Encoding
    let r_plain = env
        .req("GET", "/app.js", &[("accept-encoding", "identity")])
        .await;
    assert_eq!(r_plain.status, 200);
    assert_eq!(r_plain.headers.get("content-encoding"), None);
    assert_eq!(r_plain.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(r_plain.text().await.unwrap(), raw_js);

    // 5. Fallback from missing .br to available .gz
    let r_fallback = env
        .req("GET", "/only-gz.css", &[("accept-encoding", "br, gzip")])
        .await;
    assert_eq!(r_fallback.status, 200);
    assert_eq!(r_fallback.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(r_fallback.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(
        r_fallback.headers.get("content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(r_fallback.bytes().await.unwrap().as_ref(), b"GZIP-CSS");

    // 6. Filename already ending in .gz skips precompressed sibling lookup
    let r_already = env
        .req("GET", "/archive.gz", &[("accept-encoding", "br, gzip")])
        .await;
    assert_eq!(r_already.status, 200);
    assert_eq!(r_already.headers.get("content-encoding"), None);
    assert_eq!(r_already.headers.get("vary"), None);
    assert_eq!(r_already.bytes().await.unwrap().as_ref(), b"RAW-GZ-ARCHIVE");

    env.dispose().await;

    // 7. Default precompressed = false disables sibling lookup and omits Vary
    let env_off = TestEnv::setup_files(StaticConfig::new("memory:///site/"), files).await;
    let r_off = env_off
        .req("GET", "/only-gz.css", &[("accept-encoding", "gzip")])
        .await;
    assert_eq!(r_off.status, 200);
    assert_eq!(r_off.headers.get("content-encoding"), None);
    assert_eq!(r_off.headers.get("vary"), None);
    assert_eq!(r_off.text().await.unwrap(), "body{color:red}");
    env_off.dispose().await;
}

#[tokio::test]
async fn static_67_precompressed_range_bypass_and_encoding_distinct_etags() {
    let mut files = BTreeMap::new();
    files.insert("data.txt".to_owned(), MemoryTree::text("0123456789abcdef"));
    files.insert(
        "data.txt.br".to_owned(),
        MemoryTree::bytes(b"BR-PAYLOAD".to_vec()),
    );
    files.insert(
        "data.txt.gz".to_owned(),
        MemoryTree::bytes(b"GZIP-PAYLOAD-123".to_vec()),
    );

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.precompressed = true;
    let env = TestEnv::setup_files(cfg, files).await;

    // 1. Range header bypasses precompressed sibling and serves 206 from uncompressed file
    let r_range = env
        .req(
            "GET",
            "/data.txt",
            &[("accept-encoding", "br, gzip"), ("range", "bytes=2-5")],
        )
        .await;
    assert_eq!(r_range.status, 206);
    assert_eq!(r_range.headers.get("content-encoding"), None);
    assert_eq!(r_range.headers.get("content-range"), Some("bytes 2-5/16"));
    assert_eq!(r_range.text().await.unwrap(), "2345");

    // 2. Encoding-distinct ETags for uncompressed, br, and gzip
    let r_raw = env
        .req("GET", "/data.txt", &[("accept-encoding", "identity")])
        .await;
    let r_br = env
        .req("GET", "/data.txt", &[("accept-encoding", "br")])
        .await;
    let r_gz = env
        .req("GET", "/data.txt", &[("accept-encoding", "gzip")])
        .await;

    let etag_raw = r_raw.headers.get("etag").unwrap().to_owned();
    let etag_br = r_br.headers.get("etag").unwrap().to_owned();
    let etag_gz = r_gz.headers.get("etag").unwrap().to_owned();

    assert!(etag_br.ends_with("-br\""), "expected -br suffix: {etag_br}");
    assert!(
        etag_gz.ends_with("-gzip\""),
        "expected -gzip suffix: {etag_gz}"
    );
    assert_ne!(etag_raw, etag_br);
    assert_ne!(etag_raw, etag_gz);
    assert_ne!(etag_br, etag_gz);

    // 3. If-None-Match matches only the matching encoding's ETag
    let r_304 = env
        .req(
            "GET",
            "/data.txt",
            &[("accept-encoding", "br"), ("if-none-match", &etag_br)],
        )
        .await;
    assert_eq!(r_304.status, 304);
    assert_eq!(r_304.headers.get("content-encoding"), Some("br"));
    assert_eq!(r_304.headers.get("vary"), Some("Accept-Encoding"));

    let r_mismatch = env
        .req(
            "GET",
            "/data.txt",
            &[("accept-encoding", "gzip"), ("if-none-match", &etag_br)],
        )
        .await;
    assert_eq!(r_mismatch.status, 200);
    assert_eq!(r_mismatch.headers.get("content-encoding"), Some("gzip"));

    env.dispose().await;
}

#[tokio::test]
async fn static_68_precompressed_preserves_exclude_and_root_containment() {
    // 1. Exclude glob prevents serving excluded .br sibling and falls back to .gz
    let mut files = BTreeMap::new();
    files.insert("app.txt".to_owned(), MemoryTree::text("plain text"));
    files.insert(
        "app.txt.br".to_owned(),
        MemoryTree::bytes(b"EXCLUDED-BR".to_vec()),
    );
    files.insert(
        "app.txt.gz".to_owned(),
        MemoryTree::bytes(b"ALLOWED-GZ".to_vec()),
    );

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.precompressed = true;
    cfg.exclude = vec!["*.br".to_owned()];
    let env = TestEnv::setup_files(cfg, files).await;

    let res = env
        .req("GET", "/app.txt", &[("accept-encoding", "br, gzip")])
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"ALLOWED-GZ");
    env.dispose().await;

    // 2. Canonical root containment rejects symlinked .br sibling escaping root
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp = TempDirGuard(make_temp_dir("precompressed-escape"));
        let root_dir = tmp.0.join("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(root_dir.join("safe.txt"), "SAFE-PLAIN").unwrap();
        std::fs::write(tmp.0.join("secret.br"), "OUTSIDE-SECRET").unwrap();
        symlink("../secret.br", root_dir.join("safe.txt.br")).unwrap();

        let mut cfg_local = StaticConfig::new("");
        cfg_local.precompressed = true;
        let env_local = TestEnv::setup_local(&root_dir, cfg_local).await;
        let r = env_local
            .req("GET", "/safe.txt", &[("accept-encoding", "br")])
            .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.headers.get("content-encoding"), None);
        assert_eq!(r.headers.get("vary"), Some("Accept-Encoding"));
        assert_eq!(r.text().await.unwrap(), "SAFE-PLAIN");
        env_local.dispose().await;
    }
}

// ============================================================================
// 21. DotfilesPolicy (Ignore / Deny / Allow) + symlink & SPA fallback checks
// ============================================================================

#[tokio::test]
async fn static_69_dotfiles_policy_ignore_deny_allow_and_no_spa_fallback() {
    let mut files = BTreeMap::new();
    files.insert("index.html".to_owned(), MemoryTree::text("<h1>SPA</h1>\n"));
    files.insert(".env".to_owned(), MemoryTree::text("SECRET=1\n"));
    files.insert(
        "nested/.git/config".to_owned(),
        MemoryTree::text("[core]\n"),
    );
    files.insert(
        ".well-known/security.txt".to_owned(),
        MemoryTree::text("Contact: mailto:sec@example.com\n"),
    );

    // 1. Default policy (DotfilesPolicy::Ignore) returns 404 and does NOT trigger spa_fallback
    let mut ignore_cfg = StaticConfig::new("memory:///site/");
    assert_eq!(ignore_cfg.dotfiles, DotfilesPolicy::Ignore);
    ignore_cfg.spa_fallback = Some("index.html".to_owned());
    let env_ignore = TestEnv::setup_files(ignore_cfg, files.clone()).await;

    for path in [
        "/.env",
        "/nested/.git/config",
        "/.well-known/security.txt",
        "/nested/.git/",
    ] {
        let r = env_ignore
            .req("GET", path, &[("accept", "text/html")])
            .await;
        assert_eq!(r.status, 404, "Ignore should 404 on {path}");
        assert_eq!(
            r.text().await.unwrap(),
            "",
            "Ignore must not trigger spa_fallback on {path}"
        );
    }
    // Regular missing SPA route still triggers spa_fallback
    let r_spa = env_ignore
        .req("GET", "/app/dashboard", &[("accept", "text/html")])
        .await;
    assert_eq!(r_spa.status, 200);
    assert_eq!(r_spa.text().await.unwrap(), "<h1>SPA</h1>\n");
    env_ignore.dispose().await;

    // 2. DotfilesPolicy::Deny returns 403 and does NOT trigger spa_fallback
    let mut deny_cfg = StaticConfig::new("memory:///site/");
    deny_cfg.dotfiles = DotfilesPolicy::Deny;
    deny_cfg.spa_fallback = Some("index.html".to_owned());
    let env_deny = TestEnv::setup_files(deny_cfg, files.clone()).await;

    for path in [
        "/.env",
        "/nested/.git/config",
        "/.well-known/security.txt",
        "/nested/.git/",
    ] {
        let r = env_deny.req("GET", path, &[("accept", "text/html")]).await;
        assert_eq!(r.status, 403, "Deny should 403 on {path}");
        assert_eq!(
            r.text().await.unwrap(),
            "",
            "Deny must not trigger spa_fallback on {path}"
        );
    }
    env_deny.dispose().await;

    // 3. DotfilesPolicy::Allow serves dotfiles normally
    let mut allow_cfg = StaticConfig::new("memory:///site/");
    allow_cfg.dotfiles = DotfilesPolicy::Allow;
    let env_allow = TestEnv::setup_files(allow_cfg, files).await;

    let r_env = env_allow.get("/.env").await;
    assert_eq!(r_env.status, 200);
    assert_eq!(r_env.text().await.unwrap(), "SECRET=1\n");

    let r_git = env_allow.get("/nested/.git/config").await;
    assert_eq!(r_git.status, 200);
    assert_eq!(r_git.text().await.unwrap(), "[core]\n");

    let r_wk = env_allow.get("/.well-known/security.txt").await;
    assert_eq!(r_wk.status, 200);
    assert_eq!(
        r_wk.text().await.unwrap(),
        "Contact: mailto:sec@example.com\n"
    );
    env_allow.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_70_dotfiles_policy_enforced_after_symlink_realpath() {
    use std::os::unix::fs::symlink;

    let tmp = TempDirGuard(make_temp_dir("dotfiles-symlink"));
    let root_dir = tmp.0.join("root");
    std::fs::create_dir_all(root_dir.join("nested/.git")).unwrap();
    std::fs::write(root_dir.join("index.html"), "<h1>SPA</h1>\n").unwrap();
    std::fs::write(root_dir.join(".env"), "TOP_SECRET=1\n").unwrap();
    std::fs::write(root_dir.join("nested/.git/config"), "[core]\n").unwrap();
    std::fs::write(root_dir.join("nested/.git/index.html"), "<h1>GIT</h1>\n").unwrap();

    symlink(".env", root_dir.join("public-env.txt")).unwrap();
    symlink("nested/.git", root_dir.join("public-git")).unwrap();

    // 1. Ignore -> 404 without spa_fallback or 301 redirect
    let mut ignore_cfg = StaticConfig::new("");
    ignore_cfg.spa_fallback = Some("index.html".to_owned());
    let env_ignore = TestEnv::setup_local(&root_dir, ignore_cfg).await;

    for path in [
        "/public-env.txt",
        "/public-git/config",
        "/public-git/",
        "/public-git",
    ] {
        let r = env_ignore
            .req("GET", path, &[("accept", "text/html")])
            .await;
        assert_eq!(r.status, 404, "Ignore should 404 symlink {path}");
        assert_eq!(r.text().await.unwrap(), "");
    }
    env_ignore.dispose().await;

    // 2. Deny -> 403 without spa_fallback or 301 redirect
    let mut deny_cfg = StaticConfig::new("");
    deny_cfg.dotfiles = DotfilesPolicy::Deny;
    deny_cfg.spa_fallback = Some("index.html".to_owned());
    let env_deny = TestEnv::setup_local(&root_dir, deny_cfg).await;

    for path in [
        "/public-env.txt",
        "/public-git/config",
        "/public-git/",
        "/public-git",
    ] {
        let r = env_deny.req("GET", path, &[("accept", "text/html")]).await;
        assert_eq!(r.status, 403, "Deny should 403 symlink {path}");
        assert_eq!(r.text().await.unwrap(), "");
    }
    env_deny.dispose().await;

    // 3. Allow -> 200
    let mut allow_cfg = StaticConfig::new("");
    allow_cfg.dotfiles = DotfilesPolicy::Allow;
    let env_allow = TestEnv::setup_local(&root_dir, allow_cfg).await;

    let r_env = env_allow.get("/public-env.txt").await;
    assert_eq!(r_env.status, 200);
    assert_eq!(r_env.text().await.unwrap(), "TOP_SECRET=1\n");

    let r_cfg = env_allow.get("/public-git/config").await;
    assert_eq!(r_cfg.status, 200);
    assert_eq!(r_cfg.text().await.unwrap(), "[core]\n");
    env_allow.dispose().await;
}

#[tokio::test]
async fn static_71_sidecar_cache_reuses_stats_and_invalidates_on_base_change() {
    use std::sync::RwLock as StdRwLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSidecarFs {
        inner: StdRwLock<Arc<MemoryFs>>,
        br_stats: Arc<AtomicUsize>,
        gz_stats: Arc<AtomicUsize>,
    }

    impl FsProvider for CountingSidecarFs {
        fn capabilities(&self) -> Capabilities {
            self.inner.read().unwrap().capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            self.inner.read().unwrap().supported_ops()
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            if url.path().ends_with(".br") {
                self.br_stats.fetch_add(1, Ordering::SeqCst);
            } else if url.path().ends_with(".gz") {
                self.gz_stats.fetch_add(1, Ordering::SeqCst);
            }
            let fs = Arc::clone(&self.inner.read().unwrap());
            Box::pin(async move { fs.stat(url, follow).await })
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::RealpathResult>> {
            let fs = Arc::clone(&self.inner.read().unwrap());
            Box::pin(async move { fs.realpath(url).await })
        }
        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            let fs = Arc::clone(&self.inner.read().unwrap());
            Box::pin(async move { fs.read(url, options).await })
        }
    }

    let mut initial = BTreeMap::new();
    initial.insert("app.js".to_owned(), MemoryTree::text("console.log('v1');"));
    initial.insert("app.js.gz".to_owned(), MemoryTree::text("GZIP_V1"));

    let br_stats = Arc::new(AtomicUsize::new(0));
    let gz_stats = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingSidecarFs {
        inner: StdRwLock::new(Arc::new(build_memory_fs(initial))),
        br_stats: Arc::clone(&br_stats),
        gz_stats: Arc::clone(&gz_stats),
    });

    let ctx = Context::new();
    let fs = Fs::with_base_url("memory:///").unwrap();
    let provider_dyn: Arc<dyn FsProvider> = provider.clone();
    let _mount = fs.mount("memory:", provider_dyn).unwrap();
    let _ = ctx.provide_named("std:fs", Arc::new(fs));

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let url = server.public_url();
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.precompressed = true;
    register(&ctx, cfg).unwrap();
    let client = Http::register(&ctx, HttpConfig::default()).unwrap();

    let mut req_cfg = RequestConfig::new();
    req_cfg.config.headers = cordis_http::HeaderPatch::new().set("accept-encoding", "br, gzip");

    // First request probes .br (miss) and .gz (hit) in parallel.
    let r1 = client
        .request(&format!("{url}/app.js"), req_cfg.clone())
        .await
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(r1.bytes().await.unwrap().as_ref(), b"GZIP_V1");
    let br_after_1 = br_stats.load(Ordering::SeqCst);
    let gz_after_1 = gz_stats.load(Ordering::SeqCst);
    assert!(br_after_1 >= 1 && gz_after_1 >= 1);

    // Second request with identical base mtime/size hits the SidecarCache with zero sidecar stats.
    let r2 = client
        .request(&format!("{url}/app.js"), req_cfg.clone())
        .await
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.headers.get("content-encoding"), Some("gzip"));
    assert_eq!(r2.bytes().await.unwrap().as_ref(), b"GZIP_V1");
    assert_eq!(
        br_stats.load(Ordering::SeqCst),
        br_after_1,
        "cached missing .br should not re-stat"
    );
    assert_eq!(
        gz_stats.load(Ordering::SeqCst),
        gz_after_1,
        "cached present .gz should not re-stat"
    );

    // Mutate the base file size and add a .br sidecar; cache must invalidate and pick up .br.
    let mut updated = BTreeMap::new();
    updated.insert(
        "app.js".to_owned(),
        MemoryTree::text("console.log('v2-longer-payload');"),
    );
    updated.insert("app.js.br".to_owned(), MemoryTree::text("BROTLI_V2"));
    updated.insert("app.js.gz".to_owned(), MemoryTree::text("GZIP_V2"));
    *provider.inner.write().unwrap() = Arc::new(build_memory_fs(updated));

    let r3 = client
        .request(&format!("{url}/app.js"), req_cfg)
        .await
        .unwrap();
    assert_eq!(r3.status, 200);
    assert_eq!(r3.headers.get("content-encoding"), Some("br"));
    assert_eq!(r3.bytes().await.unwrap().as_ref(), b"BROTLI_V2");
    assert!(
        br_stats.load(Ordering::SeqCst) > br_after_1,
        "base file size change must invalidate SidecarCache and re-probe .br"
    );

    let _ = ctx.fiber().dispose().await;
}

#[tokio::test]
async fn static_version_mismatch_retries_once_for_known_and_probed_mime() {
    struct VersionFlipFs {
        inner: std::sync::RwLock<MemoryFs>,
        remaining_flips: AtomicUsize,
        updated_files: Mutex<Option<BTreeMap<String, MemoryTree>>>,
        observed_if_match: Mutex<Vec<Option<String>>>,
    }

    impl FsProvider for VersionFlipFs {
        fn capabilities(&self) -> Capabilities {
            self.inner.read().unwrap().capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            self.inner.read().unwrap().supported_ops()
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            let guard = self.inner.read().unwrap();
            let fut = guard.stat(url, follow);
            let res = futures_util::FutureExt::now_or_never(fut).expect("memory stat is immediate");
            Box::pin(async move { res })
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            let guard = self.inner.read().unwrap();
            let fut = guard.realpath(url);
            let res =
                futures_util::FutureExt::now_or_never(fut).expect("memory realpath is immediate");
            Box::pin(async move { res })
        }
        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            self.observed_if_match
                .lock()
                .unwrap()
                .push(options.if_match.clone());
            let prev = self.remaining_flips.load(Ordering::SeqCst);
            if prev > 0
                && self
                    .remaining_flips
                    .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                if let Some(next_files) = self.updated_files.lock().unwrap().take() {
                    *self.inner.write().unwrap() = build_memory_fs(next_files);
                }
                return Box::pin(async move {
                    Err(FsError::new(
                        FsErrorCode::VersionMismatch,
                        Some(url),
                        "simulated concurrent write between stat and stream",
                    ))
                });
            }
            let guard = self.inner.read().unwrap();
            let fut = guard.read(url, options);
            let res = futures_util::FutureExt::now_or_never(fut).expect("memory read is immediate");
            Box::pin(async move { res })
        }
    }

    // 1. Known-MIME file (.txt) changes between stat and stream -> catches VersionMismatch before
    //    sending headers, re-stats, and serves fresh v2 body with updated Content-Length.
    let mut v1 = BTreeMap::new();
    v1.insert("note.txt".to_owned(), MemoryTree::text("v1"));
    v1.insert("blob".to_owned(), MemoryTree::bytes(b"plain-v1".to_vec()));

    let mut v2 = BTreeMap::new();
    v2.insert(
        "note.txt".to_owned(),
        MemoryTree::text("v2-updated-content"),
    );
    v2.insert("blob".to_owned(), MemoryTree::bytes(PNG_1X1.to_vec()));

    let provider = Arc::new(VersionFlipFs {
        inner: std::sync::RwLock::new(build_memory_fs(v1)),
        remaining_flips: AtomicUsize::new(1),
        updated_files: Mutex::new(Some(v2.clone())),
        observed_if_match: Mutex::new(Vec::new()),
    });
    let env = TestEnv::with_provider(
        StaticConfig::new("memory:///site/"),
        Arc::clone(&provider) as Arc<dyn FsProvider>,
        None,
    )
    .await;

    let res = env.get("/note.txt").await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.headers.get("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(res.headers.get("content-length"), Some("18"));
    assert_eq!(res.text().await.unwrap(), "v2-updated-content");
    {
        let seen = provider.observed_if_match.lock().unwrap();
        assert_eq!(seen.len(), 2, "expected initial read + 1 retry");
        assert!(seen[0].is_some(), "expected if_match version on first read");
        assert!(seen[1].is_some(), "expected if_match version on retry read");
    }

    // 2. Probed-MIME file (no extension) changes between stat and stream -> retries and sniffs PNG.
    provider.observed_if_match.lock().unwrap().clear();
    provider.remaining_flips.store(1, Ordering::SeqCst);
    let blob_res = env.get("/blob").await;
    assert_eq!(blob_res.status, 200);
    assert_eq!(blob_res.headers.get("content-type"), Some("image/png"));
    assert_eq!(blob_res.bytes().await.unwrap().as_ref(), PNG_1X1);
    assert_eq!(provider.observed_if_match.lock().unwrap().len(), 2);

    // 3. Persistent VersionMismatch beyond bounded retry (1 retry) returns 500 cleanly.
    provider.observed_if_match.lock().unwrap().clear();
    provider.remaining_flips.store(5, Ordering::SeqCst);
    let fail_res = env.get("/note.txt").await;
    assert_eq!(fail_res.status, 500);
    assert_eq!(
        provider.observed_if_match.lock().unwrap().len(),
        2,
        "must stop after 1 bounded retry"
    );

    env.dispose().await;
}

#[tokio::test]
async fn static_72_fused_local_fs_hops_for_warm_get_head_304_range_and_sidecar() {
    #[derive(Default)]
    struct HopCounters {
        resolve_and_stat: AtomicUsize,
        realpath: AtomicUsize,
        stat: AtomicUsize,
        read: AtomicUsize,
    }

    impl HopCounters {
        fn reset(&self) {
            self.resolve_and_stat.store(0, Ordering::SeqCst);
            self.realpath.store(0, Ordering::SeqCst);
            self.stat.store(0, Ordering::SeqCst);
            self.read.store(0, Ordering::SeqCst);
        }

        fn total(&self) -> usize {
            self.resolve_and_stat.load(Ordering::SeqCst)
                + self.realpath.load(Ordering::SeqCst)
                + self.stat.load(Ordering::SeqCst)
                + self.read.load(Ordering::SeqCst)
        }
    }

    struct CountingLocalFs {
        inner: LocalFs,
        counters: Arc<HopCounters>,
    }

    impl FsProvider for CountingLocalFs {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            self.inner.supported_ops()
        }
        fn resolve_and_stat(
            &self,
            url: Url,
            follow: bool,
        ) -> BoxFuture<'_, FsResult<cordis_fs::ResolveAndStatResult>> {
            self.counters
                .resolve_and_stat
                .fetch_add(1, Ordering::SeqCst);
            self.inner.resolve_and_stat(url, follow)
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            self.counters.realpath.fetch_add(1, Ordering::SeqCst);
            self.inner.realpath(url)
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            self.counters.stat.fetch_add(1, Ordering::SeqCst);
            self.inner.stat(url, follow)
        }
        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            self.counters.read.fetch_add(1, Ordering::SeqCst);
            self.inner.read(url, options)
        }
    }

    let tmp = TempDirGuard(make_temp_dir("fused-hops"));
    let payload = "console.log('hello');\n".repeat(200);
    let br_payload = b"BROTLI-COMPRESSED-APP-JS".to_vec();
    std::fs::write(tmp.0.join("app.js"), &payload).unwrap();
    std::fs::write(tmp.0.join("app.js.br"), &br_payload).unwrap();

    let counters = Arc::new(HopCounters::default());
    let provider = Arc::new(CountingLocalFs {
        inner: LocalFs::new(),
        counters: Arc::clone(&counters),
    });

    let ctx = Context::new();
    let root_url = Url::from_directory_path(&tmp.0).unwrap();
    let fs = Fs::with_base_url(root_url.as_str()).unwrap();
    let _mount = fs.mount("file:", provider).unwrap();
    let _ = ctx.provide_named("std:fs", Arc::new(fs));

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let base_url = server.public_url();
    let mut cfg = StaticConfig::new(root_url.as_str());
    cfg.precompressed = true;
    register(&ctx, cfg).unwrap();
    let client = Http::register(&ctx, HttpConfig::default()).unwrap();

    let req = |method: &str, path: &str, headers: &[(&str, &str)]| {
        let client = client.clone();
        let url = format!("{base_url}{path}");
        let mut rcfg = RequestConfig::new();
        rcfg.method = Some(method.to_owned());
        rcfg.redirect = RedirectMode::Manual;
        for &(k, v) in headers {
            rcfg.config.headers = rcfg.config.headers.set(k, v);
        }
        async move { client.request(&url, rcfg).await.unwrap() }
    };

    // Warm canonical root cache without probing precompressed sidecars.
    let warmup = req("GET", "/app.js", &[("accept-encoding", "identity")]).await;
    assert_eq!(warmup.status, 200);
    assert_eq!(warmup.text().await.unwrap(), payload);

    // 1. Warm GET /app.js without precompressed encoding: at most 2 blocking hops (1 resolve_and_stat + 1 read).
    counters.reset();
    let r_get = req("GET", "/app.js", &[("accept-encoding", "identity")]).await;
    assert_eq!(r_get.status, 200);
    let etag = r_get.headers.get("etag").unwrap().to_owned();
    assert_eq!(r_get.text().await.unwrap(), payload);
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 1);
    assert_eq!(counters.read.load(Ordering::SeqCst), 1);
    assert_eq!(counters.realpath.load(Ordering::SeqCst), 0);
    assert_eq!(counters.stat.load(Ordering::SeqCst), 0);
    assert_eq!(counters.total(), 2);

    // 2. Warm HEAD /app.js: 1 blocking hop (1 resolve_and_stat, 0 reads).
    counters.reset();
    let r_head = req("HEAD", "/app.js", &[("accept-encoding", "identity")]).await;
    assert_eq!(r_head.status, 200);
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 1);
    assert_eq!(counters.read.load(Ordering::SeqCst), 0);
    assert_eq!(counters.total(), 1);

    // 3. Conditional 304 Not Modified: 1 blocking hop (1 resolve_and_stat, 0 reads).
    counters.reset();
    let r_304 = req(
        "GET",
        "/app.js",
        &[("accept-encoding", "identity"), ("if-none-match", &etag)],
    )
    .await;
    assert_eq!(r_304.status, 304);
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 1);
    assert_eq!(counters.read.load(Ordering::SeqCst), 0);
    assert_eq!(counters.total(), 1);

    // 4. Byte-range 206 Partial Content: 2 blocking hops (1 resolve_and_stat + 1 ranged read).
    counters.reset();
    let r_range = req("GET", "/app.js", &[("range", "bytes=0-15")]).await;
    assert_eq!(r_range.status, 206);
    assert_eq!(r_range.text().await.unwrap(), &payload[..16]);
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 1);
    assert_eq!(counters.read.load(Ordering::SeqCst), 1);
    assert_eq!(counters.total(), 2);

    // 5. Cold sidecar GET /app.js (Accept-Encoding: br): 3 blocking hops (1 base + 1 sidecar + 1 read).
    counters.reset();
    let r_br_cold = req("GET", "/app.js", &[("accept-encoding", "br")]).await;
    assert_eq!(r_br_cold.status, 200);
    assert_eq!(r_br_cold.headers.get("content-encoding"), Some("br"));
    assert_eq!(
        r_br_cold.bytes().await.unwrap().as_ref(),
        br_payload.as_slice()
    );
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 2);
    assert_eq!(counters.read.load(Ordering::SeqCst), 1);
    assert_eq!(counters.realpath.load(Ordering::SeqCst), 0);
    assert_eq!(counters.stat.load(Ordering::SeqCst), 0);
    assert_eq!(counters.total(), 3);

    // 6. Warm sidecar GET /app.js (Accept-Encoding: br, sidecar_cache hit): 2 blocking hops (1 base + 1 read).
    counters.reset();
    let r_br_warm = req("GET", "/app.js", &[("accept-encoding", "br")]).await;
    assert_eq!(r_br_warm.status, 200);
    assert_eq!(r_br_warm.headers.get("content-encoding"), Some("br"));
    assert_eq!(
        r_br_warm.bytes().await.unwrap().as_ref(),
        br_payload.as_slice()
    );
    assert_eq!(counters.resolve_and_stat.load(Ordering::SeqCst), 1);
    assert_eq!(counters.read.load(Ordering::SeqCst), 1);
    assert_eq!(counters.realpath.load(Ordering::SeqCst), 0);
    assert_eq!(counters.stat.load(Ordering::SeqCst), 0);
    assert_eq!(counters.total(), 2);

    let _ = ctx.fiber().dispose().await;
}
