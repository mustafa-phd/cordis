use super::harness::*;

#[tokio::test]
async fn static_01_root_relative_against_base_url() {
    let env = TestEnv::setup(StaticConfig::new("site")).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Hello</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_02_root_without_trailing_slash_as_directory() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site")).await;
    let res = env.get("/sub/").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Sub Index</h1>\n");
    env.dispose().await;
}

// ============================================================================
// 2. serving files
// ============================================================================

#[tokio::test]
async fn static_03_serve_existing_file() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Hello</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_04_missing_file_returns_404() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/nonexistent.html").await;
    assert_eq!(res.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_05_serve_file_without_extension() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/noext").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "plain text\n");
    env.dispose().await;
}

// ============================================================================
// 3. extension fallback
// ============================================================================

#[tokio::test]
async fn static_06_no_extensions_by_default() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/hello").await;
    assert_eq!(res.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_07_try_html_extension_when_configured() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".html".to_owned()];
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/hello").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Hello</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_08_redirect_directory_before_extension() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".html".to_owned()];
    let mut files = default_site();
    files.insert("sub.html".to_owned(), MemoryTree::text("SUB FILE"));
    let env = TestEnv::setup_files(cfg, files).await;
    let res = env.get("/sub").await;
    assert_eq!(res.status, 301);
    assert_eq!(res.headers.get("location"), Some("/sub/"));
    env.dispose().await;
}

#[tokio::test]
async fn static_09_no_extension_fallback_for_directory_when_redirect_disabled() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".html".to_owned()];
    cfg.redirect = false;
    let mut files = default_site();
    files.insert("sub.html".to_owned(), MemoryTree::text("SUB FILE"));
    let env = TestEnv::setup_files(cfg, files).await;
    let res = env.get("/sub").await;
    assert_eq!(res.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_10_prefer_exact_file_over_extension() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".html".to_owned()];
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/page").await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.text().await.unwrap(),
        "<h1>Page without extension</h1>\n"
    );
    env.dispose().await;
}

// ============================================================================
// 4. index files
// ============================================================================

#[tokio::test]
async fn static_11_serve_index_for_root() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Index</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_12_serve_index_for_subdirectory_with_trailing_slash() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/sub/").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "<h1>Sub Index</h1>\n");
    env.dispose().await;
}

// ============================================================================
// 5. directory redirect
// ============================================================================

#[tokio::test]
async fn static_13_redirect_directory_without_trailing_slash() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/sub").await;
    assert_eq!(res.status, 301);
    assert!(res.headers.get("location").unwrap().contains("/sub/"));
    env.dispose().await;
}

#[tokio::test]
async fn static_14_no_redirect_when_disabled() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.redirect = false;
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/sub").await;
    assert_ne!(res.status, 301);
    env.dispose().await;
}

#[tokio::test]
async fn static_15_no_protocol_relative_location_for_encoded_traversal() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = raw_get(env.server.port(), "//example.invalid/..%2fsub").await;
    assert_eq!(res.status, 301);
    let loc = res.header("location").unwrap();
    assert_eq!(loc, "/sub/");
    assert!(!loc.starts_with("//"));
    assert!(!loc.starts_with("/\\"));
    env.dispose().await;
}

#[tokio::test]
async fn static_16_no_protocol_relative_location_for_raw_double_slash_traversal() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = raw_get(env.server.port(), "//example.invalid/../sub").await;
    assert_eq!(res.status, 301);
    assert_eq!(res.header("location"), Some("/sub/"));
    env.dispose().await;
}

#[tokio::test]
async fn static_17_preserve_mounted_route_prefix_in_redirects() {
    let mem = build_memory_fs(default_site());
    let env = TestEnv::with_provider(
        StaticConfig::new("memory:///site/"),
        Arc::new(mem),
        Some("/prefix"),
    )
    .await;

    let res = env.get("/prefix/sub").await;
    assert_eq!(res.status, 301);
    assert_eq!(res.headers.get("location"), Some("/prefix/sub/"));

    let traversal = raw_get(env.server.port(), "/prefix//example.invalid/..%2fsub").await;
    assert_eq!(traversal.status, 301);
    assert_eq!(traversal.header("location"), Some("/prefix/sub/"));
    env.dispose().await;
}

#[tokio::test]
async fn static_18_normalize_duplicate_and_trailing_slashes_in_prefix() {
    let mem = build_memory_fs(default_site());
    let env = TestEnv::with_provider(
        StaticConfig::new("memory:///site/"),
        Arc::new(mem),
        Some("//prefix/"),
    )
    .await;

    let res = raw_get(env.server.port(), "//prefix//sub").await;
    assert_eq!(res.status, 301);
    assert_eq!(res.header("location"), Some("/prefix/sub/"));
    env.dispose().await;
}

#[tokio::test]
async fn static_19_preserve_percent_encoding_for_spaces_and_unicode() {
    let mut files = default_site();
    files.insert(
        "my dir/index.html".to_owned(),
        MemoryTree::text("<h1>Space Dir</h1>\n"),
    );
    files.insert(
        "目录/index.html".to_owned(),
        MemoryTree::text("<h1>Unicode Dir</h1>\n"),
    );
    let env = TestEnv::setup_files(StaticConfig::new("memory:///site/"), files).await;

    let space_res = env.get("/my%20dir").await;
    assert_eq!(space_res.status, 301);
    assert_eq!(space_res.headers.get("location"), Some("/my%20dir/"));

    let encoded_dir = cordis_server::static_files::encode_uri_component("目录");
    let unicode_res = env.get(&format!("/{encoded_dir}")).await;
    assert_eq!(unicode_res.status, 301);
    assert_eq!(
        unicode_res.headers.get("location"),
        Some(format!("/{encoded_dir}/").as_str())
    );
    env.dispose().await;
}

// ============================================================================
// 6. path traversal protection
// ============================================================================

#[tokio::test]
async fn static_20_path_traversal_returns_403() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = raw_get(env.server.port(), "/..%2F..%2F..%2Fetc/passwd").await;
    assert_eq!(res.status, 403);
    env.dispose().await;
}

// ============================================================================
// 7. symlink containment (LocalFs, Unix)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn static_21_symlink_blocks_escapes_and_excluded_allows_in_root() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("symlink"));
    let root_dir = tmp.0.join("root");
    let outside_dir = tmp.0.join("outside-dir");
    std::fs::create_dir_all(root_dir.join("private")).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(tmp.0.join("outside-marker.txt"), "OUTSIDE FILE\n").unwrap();
    std::fs::write(outside_dir.join("nested-marker.txt"), "OUTSIDE NESTED\n").unwrap();
    std::fs::write(outside_dir.join("index.html"), "<h1>Outside Index</h1>\n").unwrap();
    std::fs::write(root_dir.join(".secret"), "TOP SECRET\n").unwrap();
    std::fs::write(root_dir.join("private/hidden.txt"), "PRIVATE SECRET\n").unwrap();
    std::fs::write(root_dir.join("public.txt"), "PUBLIC CONTENT\n").unwrap();

    symlink("../outside-marker.txt", root_dir.join("link-outside.txt")).unwrap();
    symlink("../outside-dir", root_dir.join("dir-link")).unwrap();
    symlink(".secret", root_dir.join("public-alias.txt")).unwrap();
    symlink("private", root_dir.join("private-link")).unwrap();
    symlink("public.txt", root_dir.join("in-root-link.txt")).unwrap();

    let mut cfg = StaticConfig::new("");
    cfg.exclude = vec!["**/.*".to_owned(), "private/**".to_owned()];
    let env = TestEnv::setup_local(&root_dir, cfg).await;

    for escaped in [
        "/link-outside.txt",
        "/dir-link/nested-marker.txt",
        "/dir-link/",
        "/dir-link",
    ] {
        let r = env.get(escaped).await;
        assert!(
            r.status == 403 || r.status == 404,
            "path {escaped} -> {}",
            r.status
        );
        assert_eq!(r.text().await.unwrap(), "");
    }

    let excl1 = env.get("/public-alias.txt").await;
    assert_eq!(excl1.status, 404);
    assert_eq!(excl1.text().await.unwrap(), "");

    let excl2 = env.get("/private-link/hidden.txt").await;
    assert_eq!(excl2.status, 404);
    assert_eq!(excl2.text().await.unwrap(), "");

    let ok = env.get("/in-root-link.txt").await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text().await.unwrap(), "PUBLIC CONTENT\n");
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_22_symlinked_parent_root_serves_in_root_and_blocks_escape() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("symlink-parent"));
    let real_parent = tmp.0.join("real-parent");
    let link_parent = tmp.0.join("link-parent");
    let real_root = real_parent.join("site");
    std::fs::create_dir_all(&real_root).unwrap();
    std::fs::write(real_root.join("hello.txt"), "HELLO FROM SYMLINKED ROOT\n").unwrap();
    std::fs::write(real_parent.join("outside.txt"), "OUTSIDE\n").unwrap();
    symlink("../outside.txt", real_root.join("escape.txt")).unwrap();
    symlink(&real_parent, &link_parent).unwrap();

    let env = TestEnv::setup_local(&link_parent.join("site"), StaticConfig::new("")).await;
    let ok = env.get("/hello.txt").await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text().await.unwrap(), "HELLO FROM SYMLINKED ROOT\n");

    let esc = env.get("/escape.txt").await;
    assert!(esc.status == 403 || esc.status == 404);
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_23_dangling_and_cyclic_symlinks_return_404() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("dangling"));
    let root_dir = tmp.0.join("root");
    std::fs::create_dir_all(&root_dir).unwrap();
    symlink("missing-target.txt", root_dir.join("dangling-local.txt")).unwrap();
    symlink("missing-dir/target.txt", root_dir.join("dangling-deep.txt")).unwrap();
    symlink("cycle-b.txt", root_dir.join("cycle-a.txt")).unwrap();
    symlink("cycle-a.txt", root_dir.join("cycle-b.txt")).unwrap();

    let env = TestEnv::setup_local(&root_dir, StaticConfig::new("")).await;
    assert_eq!(env.get("/dangling-local.txt").await.status, 404);
    assert_eq!(env.get("/dangling-deep.txt").await.status, 404);
    assert_eq!(env.get("/cycle-a.txt").await.status, 404);
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_24_error_pages_enforce_canonical_root_containment() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("errpage-escape"));
    let root_dir = tmp.0.join("root");
    std::fs::create_dir_all(root_dir.join("errors")).unwrap();
    std::fs::write(
        tmp.0.join("outside-404.html"),
        "<h1>LEAKED ERROR PAGE</h1>\n",
    )
    .unwrap();
    symlink("../../outside-404.html", root_dir.join("errors/404.html")).unwrap();

    let mut cfg = StaticConfig::new("");
    cfg.error_pages.insert(404, "errors/404.html".to_owned());
    let env = TestEnv::setup_local(&root_dir, cfg).await;

    let res = env.get("/does-not-exist").await;
    assert_eq!(res.status, 404);
    assert_eq!(res.text().await.unwrap(), "");
    env.dispose().await;
}

// ============================================================================
// 8. fallthrough
// ============================================================================

#[tokio::test]
async fn static_25_no_fallthrough_by_default() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    assert_eq!(env.get("/missing").await.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_26_fallthrough_when_enabled() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.fallthrough = true;
    let env = TestEnv::setup(cfg).await;
    env.server
        .get(
            &env.ctx,
            "{/*path}",
            Arc::new(|_, _, _| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "fallback"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env.get("/missing").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "fallback");
    env.dispose().await;
}

// ============================================================================
// 9. error pages
// ============================================================================

#[tokio::test]
async fn static_27_custom_error_page_with_original_status() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.error_pages.insert(404, "errors/404.html".to_owned());
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/nonexistent").await;
    assert_eq!(res.status, 404);
    assert_eq!(res.text().await.unwrap(), "<h1>Not Found</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_28_error_page_omits_disposition() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.disposition = Some(Disposition::Attachment);
    cfg.error_pages.insert(404, "errors/404.html".to_owned());
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/nonexistent").await;
    assert_eq!(res.status, 404);
    assert_eq!(res.headers.get("content-disposition"), None);
    env.dispose().await;
}

// ============================================================================
// 10. exclude + path normalization (MemoryFs & LocalFs)
// ============================================================================
