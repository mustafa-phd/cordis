#![cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::Context;
use cordis_fs::local::LocalFs;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
    BoxFuture, ByteStream, Capabilities, Fs, FsError, FsErrorCode, FsProvider, FsResult,
    ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps,
};
use cordis_http::{Http, HttpConfig, RedirectMode, RequestConfig};
use cordis_server::static_files::{Disposition, DotfilesPolicy, StaticConfig, register};
use cordis_server::{
    HttpResponseData, RouteOptions, Server, ServerConfig, ServerIntercept, ServerLogger,
};
use futures_util::stream::{self, StreamExt};
use url::Url;

const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0x60, 0xF8, 0x5F,
    0x0F, 0x00, 0x02, 0x87, 0x01, 0x80, 0xEB, 0x47, 0xBA, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn make_zip(name: &str, size: usize) -> Vec<u8> {
    let filename = name.as_bytes();
    let mut local = [0u8; 30];
    local[0..4].copy_from_slice(&0x0403_4B50u32.to_le_bytes());
    local[4..6].copy_from_slice(&10u16.to_le_bytes());
    local[18..22].copy_from_slice(&(size as u32).to_le_bytes());
    local[22..26].copy_from_slice(&(size as u32).to_le_bytes());
    local[26..28].copy_from_slice(&(filename.len() as u16).to_le_bytes());

    let mut central = [0u8; 46];
    central[0..4].copy_from_slice(&0x0201_4B50u32.to_le_bytes());
    central[4..6].copy_from_slice(&10u16.to_le_bytes());
    central[6..8].copy_from_slice(&10u16.to_le_bytes());
    central[20..24].copy_from_slice(&(size as u32).to_le_bytes());
    central[24..28].copy_from_slice(&(size as u32).to_le_bytes());
    central[28..30].copy_from_slice(&(filename.len() as u16).to_le_bytes());

    let mut end = [0u8; 22];
    end[0..4].copy_from_slice(&0x0605_4B50u32.to_le_bytes());
    end[8..10].copy_from_slice(&1u16.to_le_bytes());
    end[10..12].copy_from_slice(&1u16.to_le_bytes());
    end[12..16].copy_from_slice(&((central.len() + filename.len()) as u32).to_le_bytes());
    end[16..20].copy_from_slice(&((local.len() + filename.len() + size) as u32).to_le_bytes());

    let mut out = Vec::with_capacity(
        local.len() + filename.len() + size + central.len() + filename.len() + end.len(),
    );
    out.extend_from_slice(&local);
    out.extend_from_slice(filename);
    out.resize(out.len() + size, 0);
    out.extend_from_slice(&central);
    out.extend_from_slice(filename);
    out.extend_from_slice(&end);
    out
}

fn default_site() -> BTreeMap<String, MemoryTree> {
    let mut m = BTreeMap::new();
    m.insert(".secret".to_owned(), MemoryTree::text("sensitive data\n"));
    m.insert(
        "errors/404.html".to_owned(),
        MemoryTree::text("<h1>Not Found</h1>\n"),
    );
    m.insert(
        "hello.html".to_owned(),
        MemoryTree::text("<h1>Hello</h1>\n"),
    );
    m.insert(
        "index.html".to_owned(),
        MemoryTree::text("<h1>Index</h1>\n"),
    );
    m.insert("noext".to_owned(), MemoryTree::text("plain text\n"));
    m.insert(
        "page".to_owned(),
        MemoryTree::text("<h1>Page without extension</h1>\n"),
    );
    m.insert(
        "page.html".to_owned(),
        MemoryTree::text("<h1>Page with extension</h1>\n"),
    );
    m.insert(
        "sub/index.html".to_owned(),
        MemoryTree::text("<h1>Sub Index</h1>\n"),
    );
    m
}

fn build_memory_fs(site_files: BTreeMap<String, MemoryTree>) -> MemoryFs {
    let mem = MemoryFs::new();
    let mut root_tree = BTreeMap::new();
    root_tree.insert("site".to_owned(), MemoryTree::Dir(site_files));
    mem.populate("memory:", &root_tree).unwrap();
    mem
}

struct TestEnv {
    ctx: Context,
    server: Server,
    client: Http,
    url: String,
    _mount: cordis_fs::MountGuard,
}

impl TestEnv {
    async fn with_provider(
        config: StaticConfig,
        provider: Arc<dyn FsProvider>,
        prefix: Option<&str>,
    ) -> Self {
        let ctx = Context::new();
        let fs = Fs::with_base_url("memory:///").unwrap();
        let mount = fs.mount("memory:", provider).unwrap();
        let _ = ctx.provide_named("std:fs", Arc::new(fs));

        let server = Server::start(
            &ctx,
            ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 0,
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let url = server.public_url();

        if let Some(p) = prefix {
            let scoped = ctx.intercept::<Server>(ServerIntercept {
                path: Some(p.to_owned()),
                ..ServerIntercept::default()
            });
            register(&scoped, config).unwrap();
        } else {
            register(&ctx, config).unwrap();
        }

        let client = Http::register(&ctx, HttpConfig::default()).unwrap();
        Self {
            ctx,
            server,
            client,
            url,
            _mount: mount,
        }
    }

    async fn setup(config: StaticConfig) -> Self {
        let mem = build_memory_fs(default_site());
        Self::with_provider(config, Arc::new(mem), None).await
    }

    async fn setup_files(config: StaticConfig, files: BTreeMap<String, MemoryTree>) -> Self {
        let mem = build_memory_fs(files);
        Self::with_provider(config, Arc::new(mem), None).await
    }

    async fn setup_local(root_dir: &Path, mut config: StaticConfig) -> Self {
        let ctx = Context::new();
        let root_url = Url::from_directory_path(root_dir).unwrap();
        if config.root.is_empty() {
            config.root = root_url.as_str().to_owned();
        }
        let fs = Fs::with_base_url(root_url.as_str()).unwrap();
        let mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
        let _ = ctx.provide_named("std:fs", Arc::new(fs));

        let server = Server::start(
            &ctx,
            ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 0,
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let url = server.public_url();
        register(&ctx, config).unwrap();
        let client = Http::register(&ctx, HttpConfig::default()).unwrap();
        Self {
            ctx,
            server,
            client,
            url,
            _mount: mount,
        }
    }

    async fn get(&self, path: &str) -> cordis_http::HttpResponse {
        let mut cfg = RequestConfig::new();
        cfg.redirect = RedirectMode::Manual;
        self.client
            .request(&format!("{}{}", self.url, path), cfg)
            .await
            .unwrap()
    }

    async fn req(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> cordis_http::HttpResponse {
        let mut cfg = RequestConfig::new();
        cfg.method = Some(method.to_owned());
        cfg.redirect = RedirectMode::Manual;
        for &(k, v) in headers {
            cfg.config.headers = cfg.config.headers.set(k, v);
        }
        self.client
            .request(&format!("{}{}", self.url, path), cfg)
            .await
            .unwrap()
    }

    async fn dispose(self) {
        let _ = self.ctx.fiber().dispose().await;
    }
}

struct RawResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn raw_get(port: u16, request_path: &str) -> RawResp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "GET {request_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    RawResp {
        status,
        headers,
        body: body.to_owned(),
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cordis-static-{label}-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// 1. root
// ============================================================================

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

struct ActiveDropGuard(Arc<AtomicUsize>);
impl Drop for ActiveDropGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ChunkedFs {
    inner: MemoryFs,
    chunk_size: usize,
    fail_at_chunk: Option<usize>,
    reads: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

impl FsProvider for ChunkedFs {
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
        let chunk_size = self.chunk_size;
        let fail_at = self.fail_at_chunk;
        let active = Arc::clone(&self.active);
        Box::pin(async move {
            let res = self.inner.read(url.clone(), options).await?;
            let data = cordis_fs::collect_stream(res.stream).await?;
            active.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveDropGuard(active);
            struct State {
                data: Vec<u8>,
                offset: usize,
                chunk_idx: usize,
                chunk_size: usize,
                fail_at: Option<usize>,
                url: Url,
                _guard: ActiveDropGuard,
            }
            let st = State {
                data,
                offset: 0,
                chunk_idx: 0,
                chunk_size,
                fail_at,
                url,
                _guard: guard,
            };
            let s: ByteStream = Box::pin(stream::unfold(st, |mut st| async move {
                if st.fail_at == Some(st.chunk_idx) {
                    return Some((
                        Err(FsError::new(
                            FsErrorCode::Unknown,
                            Some(st.url.clone()),
                            "simulated mid-stream read error",
                        )),
                        State {
                            offset: st.data.len(),
                            fail_at: None,
                            ..st
                        },
                    ));
                }
                if st.offset >= st.data.len() {
                    return None;
                }
                let end = (st.offset + st.chunk_size).min(st.data.len());
                let chunk = st.data[st.offset..end].to_vec();
                st.offset = end;
                st.chunk_idx += 1;
                Some((Ok(chunk), st))
            }));
            Ok(ReadResult {
                stream: s,
                version: res.version,
            })
        })
    }
}

#[tokio::test]
async fn static_39_open_text_file_only_once() {
    let mut files = BTreeMap::new();
    files.insert(
        "hello.html".to_owned(),
        MemoryTree::text("<h1>Hello</h1>\n"),
    );
    files.insert("noext".to_owned(), MemoryTree::text("plain text\n"));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 8,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let html = env.get("/hello.html").await;
    assert_eq!(html.status, 200);
    assert_eq!(
        html.headers.get("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(html.text().await.unwrap(), "<h1>Hello</h1>\n");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let noext = env.get("/noext").await;
    assert_eq!(noext.status, 200);
    assert_eq!(
        noext.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(noext.text().await.unwrap(), "plain text\n");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_40_detect_small_chunk_png_single_read() {
    let mut files = BTreeMap::new();
    files.insert("image".to_owned(), MemoryTree::bytes(PNG_1X1));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 8,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/image").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-type"), Some("image/png"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), PNG_1X1);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_41_detect_zip_beyond_first_chunk_single_read() {
    let archive = make_zip("data.bin", 192 * 1024);
    let mut files = BTreeMap::new();
    files.insert("archive".to_owned(), MemoryTree::bytes(archive.clone()));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64 * 1024,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/archive").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-type"), Some("application/zip"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), archive.as_slice());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_42_serve_empty_files_single_read_no_leaks() {
    let mut files = BTreeMap::new();
    files.insert("empty.txt".to_owned(), MemoryTree::text(""));
    files.insert("empty".to_owned(), MemoryTree::text(""));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let txt = env.get("/empty.txt").await;
    assert_eq!(txt.status, 200);
    assert_eq!(
        txt.headers.get("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(txt.text().await.unwrap(), "");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let raw = env.get("/empty").await;
    assert_eq!(raw.status, 200);
    assert_eq!(
        raw.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(raw.text().await.unwrap(), "");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_43_enforce_probe_buffer_cap_and_replay_all_bytes() {
    let large_archive = make_zip("big.bin", 1200 * 1024);
    let mut files = BTreeMap::new();
    files.insert(
        "large.zip".to_owned(),
        MemoryTree::bytes(large_archive.clone()),
    );
    files.insert("large".to_owned(), MemoryTree::bytes(large_archive.clone()));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64 * 1024,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let named = env.get("/large.zip").await;
    assert_eq!(named.status, 200);
    assert_eq!(named.headers.get("content-type"), Some("application/zip"));
    assert_eq!(
        named.bytes().await.unwrap().as_ref(),
        large_archive.as_slice()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let unnamed = env.get("/large").await;
    assert_eq!(unnamed.status, 200);
    assert_eq!(
        unnamed.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        unnamed.bytes().await.unwrap().as_ref(),
        large_archive.as_slice()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_44_mid_stream_probe_errors_surface_without_leaks() {
    let mut files = BTreeMap::new();
    files.insert("image".to_owned(), MemoryTree::bytes(PNG_1X1));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 4,
        fail_at_chunk: Some(1),
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/image").await;
    assert_eq!(res.status, 500);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_45_cancel_underlying_reader_on_early_drop() {
    let active = Arc::new(AtomicUsize::new(1));
    let guard = ActiveDropGuard(Arc::clone(&active));
    let mut s: ByteStream = Box::pin(stream::unfold((0usize, guard), |(i, g)| async move {
        if i >= 128 {
            None
        } else {
            Some((Ok(vec![0x61u8; 16 * 1024]), (i + 1, g)))
        }
    }));
    let first = s.next().await.unwrap().unwrap();
    let probe = cordis_server::static_files::probe_stream_mime(&mut s, first, 1024 * 1024).await;
    let mut replay = cordis_server::static_files::create_replay_stream(s, probe);
    let _chunk = replay.next().await.unwrap().unwrap();
    assert_eq!(active.load(Ordering::SeqCst), 1);
    drop(replay);
    assert_eq!(active.load(Ordering::SeqCst), 0);
}

// ============================================================================
// 13. caching and conditional requests
// ============================================================================

#[tokio::test]
async fn static_46_default_caching_headers() {
    let env = TestEnv::setup(StaticConfig::new("memory:///site/")).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    let etag = res.headers.get("etag").unwrap().to_owned();
    assert!(etag.starts_with("W/\"") && etag.ends_with('"'));
    let lm = res.headers.get("last-modified").unwrap();
    assert!(httpdate::parse_http_date(lm).is_ok());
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
async fn static_48_weak_etag_from_size_and_mtime_when_version_absent() {
    let provider = Arc::new(NoVersionFs(build_memory_fs(default_site())));
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;
    let res = env.get("/hello.html").await;
    assert_eq!(res.status, 200);
    let etag = res.headers.get("etag").unwrap().to_owned();
    assert!(etag.starts_with("W/\"") && etag.contains('-') && etag.ends_with('"'));

    let r304 = env
        .req("GET", "/hello.html", &[("if-none-match", &etag)])
        .await;
    assert_eq!(r304.status, 304);
    assert_eq!(r304.text().await.unwrap(), "");
    env.dispose().await;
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
    let strong = etag.strip_prefix("W/").unwrap().to_owned();

    // Weak match
    reads.store(0, Ordering::SeqCst);
    let r = env
        .req("GET", "/hello.html", &[("if-none-match", &etag)])
        .await;
    assert_eq!(r.status, 304);
    assert_eq!(r.headers.get("etag"), Some(etag.as_str()));
    assert_eq!(r.headers.get("last-modified"), Some(lm.as_str()));
    assert_eq!(r.headers.get("cache-control"), Some("public, max-age=60"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Comma-separated list with strong ETag
    reads.store(0, Ordering::SeqCst);
    let list = format!("\"other\", {strong}");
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
                        &serde_json::json!({ "ok": true }),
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

struct TrackingFs {
    inner: MemoryFs,
    root_calls: Arc<AtomicUsize>,
    fail_once: Arc<AtomicBool>,
}
impl FsProvider for TrackingFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.inner.read(url, options)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let root_calls = Arc::clone(&self.root_calls);
        let fail_once = Arc::clone(&self.fail_once);
        Box::pin(async move {
            if url.as_str() == "memory:///site/" {
                root_calls.fetch_add(1, Ordering::SeqCst);
                if fail_once.swap(false, Ordering::SeqCst) {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        Some(url),
                        "transient root unavailable",
                    ));
                }
            }
            Ok(RealpathResult { url })
        })
    }
}

#[tokio::test]
async fn static_58_cache_canonical_root_across_requests() {
    let root_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(TrackingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_once: Arc::new(AtomicBool::new(false)),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let r1 = env.get("/hello.html").await;
    assert_eq!(r1.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    let etag = r1.headers.get("etag").unwrap().to_owned();
    assert_eq!(
        env.req("GET", "/hello.html", &[("if-none-match", &etag)])
            .await
            .status,
        304
    );
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    assert_eq!(env.req("HEAD", "/hello.html", &[]).await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    assert_eq!(env.get("/missing-file.txt").await.status, 404);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);
    env.dispose().await;
}

#[tokio::test]
async fn static_59_clear_failed_canonical_root_for_transient_recovery() {
    let root_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(TrackingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_once: Arc::new(AtomicBool::new(true)),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    assert_eq!(env.get("/hello.html").await.status, 404);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    let r2 = env.get("/hello.html").await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text().await.unwrap(), "<h1>Hello</h1>\n");
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);

    assert_eq!(env.get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_60_refresh_cached_canonical_root_when_symlink_retargeted() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("retarget"));
    let v1 = tmp.0.join("v1");
    let v2 = tmp.0.join("v2");
    let current = tmp.0.join("current");
    std::fs::create_dir_all(&v1).unwrap();
    std::fs::create_dir_all(&v2).unwrap();
    std::fs::write(v1.join("app.txt"), "VERSION 1\n").unwrap();
    std::fs::write(v2.join("app.txt"), "VERSION 2\n").unwrap();
    std::fs::write(tmp.0.join("secret.txt"), "OUTSIDE SECRET\n").unwrap();
    symlink("../secret.txt", v2.join("escape.txt")).unwrap();
    symlink(&v1, &current).unwrap();

    let env = TestEnv::setup_local(&current, StaticConfig::new("")).await;
    assert_eq!(
        env.get("/app.txt").await.text().await.unwrap(),
        "VERSION 1\n"
    );

    let next_link = tmp.0.join("current-next");
    symlink(&v2, &next_link).unwrap();
    std::fs::rename(&next_link, &current).unwrap();

    assert_eq!(
        env.get("/app.txt").await.text().await.unwrap(),
        "VERSION 2\n"
    );
    let esc = env.get("/escape.txt").await;
    assert!(esc.status == 403 || esc.status == 404);
    env.dispose().await;
}

struct DelayedProbeFs {
    inner: MemoryFs,
    delays_ms: BTreeMap<String, u64>,
    default_delay_ms: u64,
    in_flight: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    opened_streams: Arc<Mutex<Vec<String>>>,
}
impl FsProvider for DelayedProbeFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let delay = self
            .delays_ms
            .get(url.as_str())
            .copied()
            .unwrap_or(self.default_delay_ms);
        let in_flight = Arc::clone(&self.in_flight);
        let max_c = Arc::clone(&self.max_concurrent);
        Box::pin(async move {
            let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_c.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(RealpathResult { url })
        })
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.opened_streams
            .lock()
            .unwrap()
            .push(url.as_str().to_owned());
        self.inner.read(url, options)
    }
}

#[tokio::test]
async fn static_61_preserve_extension_and_index_precedence_under_parallel_probing() {
    let mut delays = BTreeMap::new();
    delays.insert("memory:///site/doc.first".to_owned(), 35);
    delays.insert("memory:///site/doc.second".to_owned(), 2);
    delays.insert("memory:///site/dir/first.html".to_owned(), 35);
    delays.insert("memory:///site/dir/second.html".to_owned(), 2);
    delays.insert("memory:///site/index.html".to_owned(), 2);

    let mut files = BTreeMap::new();
    files.insert(
        "doc.first".to_owned(),
        MemoryTree::text("FIRST EXTENSION\n"),
    );
    files.insert(
        "doc.second".to_owned(),
        MemoryTree::text("SECOND EXTENSION\n"),
    );
    files.insert(
        "dir/first.html".to_owned(),
        MemoryTree::text("FIRST INDEX\n"),
    );
    files.insert(
        "dir/second.html".to_owned(),
        MemoryTree::text("SECOND INDEX\n"),
    );
    files.insert("index.html".to_owned(), MemoryTree::text("SPA FALLBACK\n"));

    let max_c = Arc::new(AtomicUsize::new(0));
    let opened = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(DelayedProbeFs {
        inner: build_memory_fs(files),
        delays_ms: delays,
        default_delay_ms: 10,
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_concurrent: Arc::clone(&max_c),
        opened_streams: Arc::clone(&opened),
    });

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".first".to_owned(), ".second".to_owned()];
    cfg.index = vec!["first.html".to_owned(), "second.html".to_owned()];
    cfg.spa_fallback = Some("index.html".to_owned());
    let env = TestEnv::with_provider(cfg, provider, None).await;

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let ext = env.get("/doc").await;
    assert_eq!(ext.status, 200);
    assert_eq!(ext.text().await.unwrap(), "FIRST EXTENSION\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(*opened.lock().unwrap(), vec!["memory:///site/doc.first"]);

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let dir = env.get("/dir/").await;
    assert_eq!(dir.status, 200);
    assert_eq!(dir.text().await.unwrap(), "FIRST INDEX\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(
        *opened.lock().unwrap(),
        vec!["memory:///site/dir/first.html"]
    );

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let spa = env
        .req("GET", "/app/route", &[("accept", "text/html")])
        .await;
    assert_eq!(spa.status, 200);
    assert_eq!(spa.text().await.unwrap(), "SPA FALLBACK\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(*opened.lock().unwrap(), vec!["memory:///site/index.html"]);
    env.dispose().await;
}

#[tokio::test]
async fn static_62_bound_concurrent_candidate_probes_to_8() {
    let mut files = BTreeMap::new();
    files.insert("target.ext19".to_owned(), MemoryTree::text("FOUND LAST\n"));
    let max_c = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(DelayedProbeFs {
        inner: build_memory_fs(files),
        delays_ms: BTreeMap::new(),
        default_delay_ms: 5,
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_concurrent: Arc::clone(&max_c),
        opened_streams: Arc::new(Mutex::new(Vec::new())),
    });

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = (0..20).map(|i| format!(".ext{i}")).collect();
    let env = TestEnv::with_provider(cfg, provider, None).await;

    // Warm canonical root cache
    let _ = env.get("/target.ext19").await;

    max_c.store(0, Ordering::SeqCst);
    let res = env.get("/target").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "FOUND LAST\n");
    let peak = max_c.load(Ordering::SeqCst);
    assert!(peak > 1 && peak <= 8, "peak concurrency was {peak}");
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_63_reject_symlink_escapes_when_root_cached_with_extensions() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("cached-escape"));
    let root_dir = tmp.0.join("root");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::write(root_dir.join("ok.txt"), "OK\n").unwrap();
    std::fs::write(tmp.0.join("outside.html"), "OUTSIDE HTML\n").unwrap();
    symlink("../outside.html", root_dir.join("escaped.html")).unwrap();
    symlink("../outside.html", root_dir.join("index.html")).unwrap();

    let mut cfg = StaticConfig::new("");
    cfg.extensions = vec![".html".to_owned()];
    cfg.index = vec!["index.html".to_owned()];
    let env = TestEnv::setup_local(&root_dir, cfg).await;

    assert_eq!(env.get("/ok.txt").await.text().await.unwrap(), "OK\n");

    for path in ["/escaped.html", "/escaped", "/"] {
        let r = env.get(path).await;
        assert!(r.status == 403 || r.status == 404, "{path} -> {}", r.status);
        assert_eq!(r.text().await.unwrap(), "");
    }
    env.dispose().await;
}

// ============================================================================
// 18. FsError logging & root invalidation
// ============================================================================

struct FailingFs {
    inner: MemoryFs,
    root_calls: Arc<AtomicUsize>,
    fail_realpath: Arc<AtomicBool>,
    fail_stat: Arc<AtomicBool>,
    fail_read: Arc<AtomicBool>,
}
impl FsProvider for FailingFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let root_calls = Arc::clone(&self.root_calls);
        let fail = self.fail_realpath.load(Ordering::SeqCst);
        Box::pin(async move {
            if url.as_str() == "memory:///site/" {
                root_calls.fetch_add(1, Ordering::SeqCst);
            }
            if fail && url.as_str().ends_with("/noext") {
                return Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "realpath failure",
                ));
            }
            Ok(RealpathResult { url })
        })
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        if self.fail_stat.load(Ordering::SeqCst) && url.as_str().ends_with("/noext") {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "stat failure",
                ))
            });
        }
        self.inner.stat(url, follow)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        if self.fail_read.load(Ordering::SeqCst) && url.as_str().ends_with("/noext") {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "read failure",
                ))
            });
        }
        self.inner.read(url, options)
    }
}

#[tokio::test]
async fn static_64_log_500_fs_errors_and_invalidate_cached_root() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w_clone = Arc::clone(&warnings);
    let root_calls = Arc::new(AtomicUsize::new(0));
    let fail_realpath = Arc::new(AtomicBool::new(false));
    let fail_stat = Arc::new(AtomicBool::new(false));
    let fail_read = Arc::new(AtomicBool::new(false));

    let provider = Arc::new(FailingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_realpath: Arc::clone(&fail_realpath),
        fail_stat: Arc::clone(&fail_stat),
        fail_read: Arc::clone(&fail_read),
    });

    let ctx = Context::new();
    let _ = ctx.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(move |msg| {
            w_clone.lock().unwrap().push(msg.to_owned());
        })),
    );
    let fs = Fs::with_base_url("memory:///").unwrap();
    let _mount = fs.mount("memory:", provider).unwrap();
    let _ = ctx.provide_named("std:fs", Arc::new(fs));

    let server = Server::start(
        &ctx,
        ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let url = server.public_url();
    register(&ctx, StaticConfig::new("memory:///site/")).unwrap();
    let client = Http::register(&ctx, HttpConfig::default()).unwrap();

    let get = |path: &str| {
        let client = client.clone();
        let full = format!("{url}{path}");
        async move { client.request(&full, RequestConfig::new()).await.unwrap() }
    };

    // Warm cache
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    // 404 does not log
    assert_eq!(get("/does-not-exist").await.status, 404);
    assert!(warnings.lock().unwrap().is_empty());

    // 500 from realpath logs and invalidates cached root
    fail_realpath.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    fail_realpath.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 1);
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);

    // 500 from stat logs and invalidates cached root
    fail_stat.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    fail_stat.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 2);
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 3);

    // 500 from stream read on unknown-MIME GET and HEAD logs for both
    fail_read.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    let mut head_cfg = RequestConfig::new();
    head_cfg.method = Some("HEAD".to_owned());
    assert_eq!(
        client
            .request(&format!("{url}/noext"), head_cfg)
            .await
            .unwrap()
            .status,
        500
    );
    fail_read.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 4);

    let _ = ctx.fiber().dispose().await;
}

#[tokio::test]
async fn static_65_streams_chunks_incrementally_before_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct GatedFs {
        inner: MemoryFs,
        release_second: Arc<tokio::sync::Notify>,
    }

    impl FsProvider for GatedFs {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            self.inner.supported_ops()
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            self.inner.stat(url, follow)
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::RealpathResult>> {
            self.inner.realpath(url)
        }
        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            let release = Arc::clone(&self.release_second);
            Box::pin(async move {
                let res = self.inner.read(url, options).await?;
                let data = cordis_fs::collect_stream(res.stream).await?;
                let mid = data.len() / 2;
                let first = data[..mid].to_vec();
                let second = data[mid..].to_vec();
                let s: ByteStream = Box::pin(stream::unfold(
                    (0u8, first, second, release),
                    |(step, first, second, release)| async move {
                        match step {
                            0 => Some((Ok(first), (1, Vec::new(), second, release))),
                            1 => {
                                release.notified().await;
                                Some((Ok(second), (2, Vec::new(), Vec::new(), release)))
                            }
                            _ => None,
                        }
                    },
                ));
                Ok(ReadResult {
                    stream: s,
                    version: res.version,
                })
            })
        }
    }

    let mut files = BTreeMap::new();
    files.insert(
        "stream.txt".to_owned(),
        MemoryTree::text("FIRST-PARTSECOND-PART"),
    );
    let release = Arc::new(tokio::sync::Notify::new());
    let provider = Arc::new(GatedFs {
        inner: build_memory_fs(files),
        release_second: Arc::clone(&release),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let mut sock = TcpStream::connect(("127.0.0.1", env.server.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /stream.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        env.server.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "socket closed before first static chunk");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("FIRST-PART") {
                break;
            }
        }
    })
    .await
    .expect("first static chunk did not arrive before EOF");
    assert!(!String::from_utf8_lossy(&received).contains("SECOND-PART"));

    release.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("static stream did not complete")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("FIRST-PARTSECOND-PART"));

    env.dispose().await;
}

// ============================================================================
// 20. Precompressed .br / .gz static sibling serving
// ============================================================================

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
