use super::harness::*;

#[tokio::test]
async fn static_29_exclude_blocks_matching_pattern() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.exclude = vec!["**/.*".to_owned()];
    let env = TestEnv::setup(cfg).await;
    assert_eq!(env.get("/.secret").await.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_30_exclude_serves_non_matching_file() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.exclude = vec!["**/.*".to_owned()];
    let env = TestEnv::setup(cfg).await;
    assert_eq!(env.get("/hello.html").await.status, 200);
    env.dispose().await;
}

#[tokio::test]
async fn static_31_exclude_supports_multiple_patterns() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.exclude = vec!["*.html".to_owned(), "noext".to_owned()];
    let env = TestEnv::setup(cfg).await;
    assert_eq!(env.get("/hello.html").await.status, 404);
    assert_eq!(env.get("/noext").await.status, 404);
    env.dispose().await;
}

#[tokio::test]
async fn static_32_exclude_matches_slash_separated_paths() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.exclude = vec!["sub/**".to_owned()];
    let env = TestEnv::setup(cfg).await;
    assert_eq!(env.get("/sub/index.html").await.status, 404);
    assert_eq!(env.get("/hello.html").await.status, 200);
    env.dispose().await;
}

async fn assert_path_normalization_exclusions(port: u16) {
    let pub_res = raw_get(port, "/public.txt").await;
    assert_eq!(pub_res.status, 200);
    assert_eq!(pub_res.body, "public content\n");

    let enc_res = raw_get(port, "/my%20file%20%231.txt").await;
    assert_eq!(enc_res.status, 200);
    assert_eq!(enc_res.body, "encoded filename\n");

    for blocked in [
        "/blocked-root.txt",
        "/private/blocked-nested.txt",
        "/.secret",
        "/sub/index.html",
        "/sub//index.html",
        "/private//blocked-nested.txt",
        "/sub//",
        "/x/..//.secret",
        "/x/..//blocked-root.txt",
        "/sub%2F%2Findex.html",
        "/x/..%2F%2F.secret",
    ] {
        assert_eq!(
            raw_get(port, blocked).await.status,
            404,
            "expected 404 for {blocked}"
        );
    }
}

#[tokio::test]
async fn static_33_exclude_path_normalization_memory_fs() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.exclude = vec![
        "**/.*".to_owned(),
        "sub/**".to_owned(),
        "blocked-root.txt".to_owned(),
        "private/*".to_owned(),
    ];
    let mut files = BTreeMap::new();
    files.insert(".secret".to_owned(), MemoryTree::text("sensitive data\n"));
    files.insert(
        "blocked-root.txt".to_owned(),
        MemoryTree::text("blocked root\n"),
    );
    files.insert(
        "private/blocked-nested.txt".to_owned(),
        MemoryTree::text("blocked nested\n"),
    );
    files.insert(
        "sub/index.html".to_owned(),
        MemoryTree::text("<h1>Sub Index</h1>\n"),
    );
    files.insert(
        "public.txt".to_owned(),
        MemoryTree::text("public content\n"),
    );
    files.insert(
        "my file #1.txt".to_owned(),
        MemoryTree::text("encoded filename\n"),
    );
    let env = TestEnv::setup_files(cfg, files).await;
    assert_path_normalization_exclusions(env.server.port()).await;
    env.dispose().await;
}

#[tokio::test]
async fn static_34_preserve_trailing_slash_duplicate_slashes_memory_fs() {
    let mut files = BTreeMap::new();
    files.insert(
        "sub/index.html".to_owned(),
        MemoryTree::text("<h1>Sub Index</h1>\n"),
    );
    let env = TestEnv::setup_files(StaticConfig::new("memory:///site/"), files).await;
    let res = raw_get(env.server.port(), "/sub//").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "<h1>Sub Index</h1>\n");
    env.dispose().await;
}

#[tokio::test]
async fn static_35_exclude_path_normalization_local_fs() {
    let tmp = TempDirGuard(make_temp_dir("norm-local"));
    std::fs::create_dir_all(tmp.0.join("private")).unwrap();
    std::fs::create_dir_all(tmp.0.join("sub")).unwrap();
    std::fs::write(tmp.0.join(".secret"), "sensitive data\n").unwrap();
    std::fs::write(tmp.0.join("blocked-root.txt"), "blocked root\n").unwrap();
    std::fs::write(tmp.0.join("private/blocked-nested.txt"), "blocked nested\n").unwrap();
    std::fs::write(tmp.0.join("sub/index.html"), "<h1>Sub Index</h1>\n").unwrap();
    std::fs::write(tmp.0.join("public.txt"), "public content\n").unwrap();
    std::fs::write(tmp.0.join("my file #1.txt"), "encoded filename\n").unwrap();

    let mut cfg = StaticConfig::new("");
    cfg.exclude = vec![
        "**/.*".to_owned(),
        "sub/**".to_owned(),
        "blocked-root.txt".to_owned(),
        "private/*".to_owned(),
    ];
    let env = TestEnv::setup_local(&tmp.0, cfg).await;
    assert_path_normalization_exclusions(env.server.port()).await;
    env.dispose().await;
}

#[tokio::test]
async fn static_36_preserve_trailing_slash_duplicate_slashes_local_fs() {
    let tmp = TempDirGuard(make_temp_dir("slash-local"));
    std::fs::create_dir_all(tmp.0.join("sub")).unwrap();
    std::fs::write(tmp.0.join("sub/index.html"), "<h1>Sub Index</h1>\n").unwrap();
    let env = TestEnv::setup_local(&tmp.0, StaticConfig::new("")).await;
    let res = raw_get(env.server.port(), "/sub//").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "<h1>Sub Index</h1>\n");
    env.dispose().await;
}

// ============================================================================
// 11. disposition
// ============================================================================

#[tokio::test]
async fn static_37_attachment_disposition() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.disposition = Some(Disposition::Attachment);
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    assert!(
        res.headers
            .get("content-disposition")
            .unwrap()
            .contains("attachment")
    );
    env.dispose().await;
}

#[tokio::test]
async fn static_38_inline_disposition() {
    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.disposition = Some(Disposition::Inline);
    let env = TestEnv::setup(cfg).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    assert!(
        res.headers
            .get("content-disposition")
            .unwrap()
            .contains("inline")
    );
    env.dispose().await;
}

// ============================================================================
// 12. content type (chunked single-open stream sniffing)
// ============================================================================
