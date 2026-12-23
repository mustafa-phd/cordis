use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

use crate::common::{HookedLocalFs, TempDirGuard, TestRequest, send, start_server};
use cordis_core::Context;
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
use cordis_server::http::decode_percent_lenient;
use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};
use cordis_server::{CompressionConfig, HttpResponseData, RouteOptions, Server, ServerConfig, ServerIntercept};
#[cfg(unix)]
use futures_util::future::join_all;

#[tokio::test]
async fn static_files_etag_range_precompressed_spa_and_security() {
  let tmp = TempDirGuard::new("cordis-static-test");
  let dir = tmp.path();
  std::fs::write(dir.join("index.html"), b"<h1>home</h1>").unwrap();
  std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
  std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();
  std::fs::write(dir.join(".env"), b"SECRET=1").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: dir.to_string_lossy().into_owned(),
      dotfiles: DotfilesPolicy::Deny,
      precompressed: true,
      spa_fallback: Some("index.html".into()),
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Basic serve + ETag -> 304
  let r = send(&server, TestRequest::new("GET", "/hello.txt")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"0123456789");
  let etag = r.headers().get("etag").unwrap();
  let r304 = send(&server, TestRequest::new("GET", "/hello.txt").header("if-none-match", etag)).await;
  assert_eq!(r304.status, 304);

  // Byte range 206 & invalid range 416
  let r206 = send(&server, TestRequest::new("GET", "/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!(r206.status, 206);
  assert_eq!(r206.body, b"2345");
  let r416 = send(&server, TestRequest::new("GET", "/hello.txt").header("range", "bytes=99-100")).await;
  assert_eq!(r416.status, 416);

  // Precompressed .gz
  let rgz = send(&server, TestRequest::new("GET", "/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!(rgz.status, 200);
  assert_eq!(rgz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(rgz.body, b"fake-gz");

  // SPA fallback
  let spa = send(&server, TestRequest::new("GET", "/app/route")).await;
  assert_eq!(spa.status, 200);
  assert_eq!(spa.body, b"<h1>home</h1>");

  // Dotfiles denied & path traversal blocked
  let dot = send(&server, TestRequest::new("GET", "/.env")).await;
  assert_eq!(dot.status, 403);
  let trav = send(&server, TestRequest::new("GET", "/../etc/passwd")).await;
  assert_eq!(trav.status, 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_confinement_hardening_and_directory_redirect() {
  let tmp = TempDirGuard::new("cordis-static-hardening");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>root</h1>").unwrap();
  std::fs::write(root.join(".env"), b"DOT_SECRET").unwrap();
  std::fs::write(root.join("secret.txt"), b"EXCLUDED_SECRET").unwrap();
  std::fs::write(root.join("100%25.txt"), b"LITERAL_PERCENT").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs</h1>").unwrap();

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("index.html.gz")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("index.html.br")).unwrap();
  }

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: root.to_string_lossy().into_owned(),
      dotfiles: DotfilesPolicy::Deny,
      exclude: vec!["secret.txt".into()],
      precompressed: true,
      redirect: true,
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Double-encoded dotfile and excluded file must NOT bypass checks
  let ddot = send(&server, TestRequest::get("/%252eenv")).await;
  assert!(matches!(ddot.status, 403 | 404));
  assert!(!ddot.text().contains("DOT_SECRET"));

  let dexc = send(&server, TestRequest::get("/%2573ecret.txt")).await;
  assert_eq!(dexc.status, 404);
  assert!(!dexc.text().contains("EXCLUDED_SECRET"));

  // Malformed percent-encoding rejected with 400
  let bad_pct = send(&server, TestRequest::get("/%ZZ")).await;
  assert_eq!(bad_pct.status, 400);

  // Literal filename containing % served accurately with single decode
  let lit = send(&server, TestRequest::get("/100%2525.txt")).await;
  assert_eq!(lit.status, 200);
  assert_eq!(lit.text(), "LITERAL_PERCENT");

  // Primary and precompressed .gz / .br symlink escapes blocked
  #[cfg(unix)]
  {
    let esc = send(&server, TestRequest::get("/escape.txt")).await;
    assert_eq!(esc.status, 403);
    assert!(!esc.text().contains("OUTSIDE_SECRET"));

    for enc in ["gzip", "br"] {
      let pre = send(&server, TestRequest::get("/index.html").header("accept-encoding", enc)).await;
      assert!(!pre.text().contains("OUTSIDE_SECRET"));
      assert_eq!(pre.status, 200);
      assert_eq!(pre.text(), "<h1>root</h1>");
    }
  }

  // Directory redirect (301 with query string & single-leading-slash sanitization)
  let r_dir = send(&server, TestRequest::get("/docs?page=2")).await;
  assert_eq!(r_dir.status, 301);
  assert_eq!(r_dir.headers().get("location").as_deref(), Some("/docs/?page=2"));

  let r_open = send(&server, TestRequest::get("//docs")).await;
  assert_eq!(r_open.status, 301);
  assert_eq!(r_open.headers().get("location").as_deref(), Some("/docs/"));

  let r_slash = send(&server, TestRequest::get("/docs/")).await;
  assert_eq!(r_slash.status, 200);
  assert_eq!(r_slash.text(), "<h1>docs</h1>");

  // redirect: false serves directory index directly with 200
  let ctx_noredir = Context::new();
  let fs2 = Fs::new();
  let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx_noredir.provide(Arc::new(fs2)).unwrap();
  let srv_noredir = start_server(&ctx_noredir, ServerConfig::default()).await;
  let scoped_ctx = ctx_noredir.intercept::<Server>(ServerIntercept { path: Some("/assets".into()) });
  static_files::register(&scoped_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
  let r_no_redir = send(&srv_noredir, TestRequest::get("/assets/docs")).await;
  assert_eq!(r_no_redir.status, 200);
  assert_eq!(r_no_redir.text(), "<h1>docs</h1>");
  ctx_noredir.fiber().dispose().await.unwrap();

  // Fail-closed realpath: provider returning Err from realpath on files must return 403
  let ctx_fc = Context::new();
  let fs_fc = Fs::new();
  let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_non_root_realpath());
  let _m_fc = fs_fc.mount("file:///", hooked).unwrap();
  ctx_fc.provide(Arc::new(fs_fc)).unwrap();
  let srv_fc = start_server(&ctx_fc, ServerConfig::default()).await;
  static_files::register(&ctx_fc, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();
  let fc_resp = send(&srv_fc, TestRequest::get("/index.html")).await;
  assert_eq!(fc_resp.status, 403);

  ctx_fc.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_head_finalizes_without_opening_stream_or_triggering_fallback() {
  let tmp = TempDirGuard::new("cordis-static-head");
  let dir = tmp.path();
  std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
  std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();

  let hooked = Arc::new(HookedLocalFs::new());
  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), precompressed: true, fallthrough: true, ..StaticConfig::default() }).unwrap();
  let fb = server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  // HEAD 200: accurate metadata, empty body, no stream opened, no fallback triggered
  let h200 = send(&server, TestRequest::new("HEAD", "/hello.txt")).await;
  assert_eq!(h200.status, 200);
  assert_eq!(h200.headers().get("content-length").as_deref(), Some("10"));
  assert!(h200.headers().get("etag").is_some());
  assert!(h200.headers().get("content-type").is_some_and(|ct| ct.starts_with("text/plain")));
  assert!(h200.body.is_empty());
  assert_eq!(hooked.read_calls(), 0);

  // HEAD 206: byte range metadata, empty body, no stream opened
  let h206 = send(&server, TestRequest::new("HEAD", "/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!(h206.status, 206);
  assert_eq!(h206.headers().get("content-range").as_deref(), Some("bytes 2-5/10"));
  assert_eq!(h206.headers().get("content-length").as_deref(), Some("4"));
  assert!(h206.body.is_empty());
  assert_eq!(hooked.read_calls(), 0);

  // HEAD 304: If-None-Match
  let etag = h200.headers().get("etag").unwrap();
  let h304 = send(&server, TestRequest::new("HEAD", "/hello.txt").header("if-none-match", etag)).await;
  assert_eq!(h304.status, 304);
  assert!(h304.body.is_empty());
  assert_eq!(hooked.read_calls(), 0);

  // HEAD precompressed negotiation
  let hgz = send(&server, TestRequest::new("HEAD", "/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!(hgz.status, 200);
  assert_eq!(hgz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(hgz.headers().get("content-length").as_deref(), Some("7"));
  assert!(hgz.body.is_empty());
  assert_eq!(hooked.read_calls(), 0);

  // HEAD 404 on missing file when no fallback catches it
  fb.dispose();
  let h404 = send(&server, TestRequest::new("HEAD", "/missing.txt")).await;
  assert_eq!(h404.status, 404);
  assert!(h404.body.is_empty());
  assert_eq!(hooked.read_calls(), 0);

  // Sanity check: GET does open the file stream
  let g200 = send(&server, TestRequest::get("/hello.txt")).await;
  assert_eq!(g200.status, 200);
  assert_eq!(g200.body, b"0123456789");
  assert!(hooked.read_calls() > 0);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn static_files_symlink_dotfile_bypass_blocked_across_policies() {
  let tmp = TempDirGuard::new("cordis-static-symlink-dotfiles");
  let root = tmp.path().join("root");
  let secret_dir = root.join(".secret");
  let sub_dir = root.join("sub");
  std::fs::create_dir_all(&secret_dir).unwrap();
  std::fs::create_dir_all(&sub_dir).unwrap();

  std::fs::write(root.join(".env"), b"ENV_SECRET").unwrap();
  std::fs::write(secret_dir.join("token"), b"TOKEN_SECRET").unwrap();
  std::fs::write(secret_dir.join("index.html"), b"SECRET_INDEX").unwrap();
  std::fs::write(root.join("hello.txt"), b"PLAIN_HELLO").unwrap();
  std::fs::write(root.join(".hidden.gz"), b"HIDDEN_GZ_SECRET").unwrap();

  // In-root symlinks targeting dotfiles and dot-directories:
  std::os::unix::fs::symlink(root.join(".env"), root.join("leak-env.txt")).unwrap();
  std::os::unix::fs::symlink(secret_dir.join("token"), root.join("leak-token.txt")).unwrap();
  std::os::unix::fs::symlink(&secret_dir, root.join("public-secret")).unwrap();
  std::os::unix::fs::symlink(root.join(".env"), sub_dir.join("index.html")).unwrap();
  std::os::unix::fs::symlink(root.join(".hidden.gz"), root.join("hello.txt.gz")).unwrap();

  async fn run_policy(root: &std::path::Path, policy: DotfilesPolicy, fallthrough: bool) -> (Context, Server, cordis_fs::MountGuard) {
    let ctx = Context::new();
    let fs = Fs::new();
    let mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    static_files::register(&ctx, StaticConfig { root: root.to_string_lossy().into_owned(), dotfiles: policy, precompressed: true, redirect: true, fallthrough, ..StaticConfig::default() }).unwrap();
    if fallthrough {
      server
        .all_async(&ctx, "/*path", |_req, res| async move {
          res.status(200).text("fell-through");
          Ok(())
        })
        .unwrap();
    }
    (ctx, server, mount)
  }

  // 1. DotfilesPolicy::Deny -> 403 for all symlink-to-dotfile paths (never leaks content or 301 redirect)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Deny, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 403, "Deny must return 403 for {path}, got {}", r.status);
      let body = r.text();
      assert!(!body.contains("SECRET"), "Deny leaked secret for {path}: {body}");
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(pre.status, 403, "Deny must return 403 for precompressed symlink to dotfile");
    assert!(!pre.text().contains("SECRET"));
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. DotfilesPolicy::Ignore (fallthrough=false -> 404; precompressed symlink skipped -> serves plain hello.txt)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Ignore, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 404, "Ignore (fallthrough=false) must return 404 for {path}, got {}", r.status);
      assert!(!r.text().contains("SECRET"));
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(pre.status, 200);
    assert!(pre.headers().get("content-encoding").is_none());
    assert_eq!(pre.body, b"PLAIN_HELLO");
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. DotfilesPolicy::Ignore (fallthrough=true -> falls through to downstream route)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Ignore, true).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 200);
      assert_eq!(r.text(), "fell-through");
    }
    ctx.fiber().dispose().await.unwrap();
  }

  // 4. DotfilesPolicy::Allow -> serves all dotfile targets normally
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Allow, false).await;
    let r_env = send(&server, TestRequest::get("/leak-env.txt")).await;
    assert_eq!(r_env.status, 200);
    assert_eq!(r_env.body, b"ENV_SECRET");

    let r_tok = send(&server, TestRequest::get("/leak-token.txt")).await;
    assert_eq!(r_tok.status, 200);
    assert_eq!(r_tok.body, b"TOKEN_SECRET");

    let r_dir = send(&server, TestRequest::get("/public-secret/")).await;
    assert_eq!(r_dir.status, 200);
    assert_eq!(r_dir.body, b"SECRET_INDEX");

    let r_sub = send(&server, TestRequest::get("/sub/")).await;
    assert_eq!(r_sub.status, 200);
    assert_eq!(r_sub.body, b"ENV_SECRET");

    let r_pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(r_pre.status, 200);
    assert_eq!(r_pre.headers().get("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(r_pre.body, b"HIDDEN_GZ_SECRET");
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn static_files_cached_root_policy_precompressed_redirects_spa_and_symlinks() {
  let tmp = TempDirGuard::new("cordis-static-cache");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside_dir = base.join("outside-dir");
  let outside_file = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
  std::fs::write(outside_dir.join("index.html"), b"OUTSIDE_DIR_INDEX").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>spa-root</h1>").unwrap();
  std::fs::write(root.join("index.html.br"), b"BR_INDEX").unwrap();
  std::fs::write(root.join("app.js"), b"console.log('raw');").unwrap();
  std::fs::write(root.join("app.js.br"), b"BR_APP_JS").unwrap();
  std::fs::write(root.join("app.js.gz"), b"GZ_APP_JS").unwrap();
  std::fs::write(root.join("hello.txt"), b"HELLO_IN_ROOT").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs-raw</h1>").unwrap();
  std::fs::write(docs.join("index.html.br"), b"BR_DOCS_INDEX").unwrap();

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(root.join("hello.txt"), root.join("in_root_link.txt")).unwrap();
    std::os::unix::fs::symlink(&outside_file, root.join("escape_file.txt")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, root.join("escape_dir")).unwrap();
  }

  let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_first_root_realpath());
  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig { root: root.to_string_lossy().into_owned(), precompressed: true, redirect: true, spa_fallback: Some("index.html".into()), fallthrough: false, ..StaticConfig::default() },
  )
  .unwrap();

  // Transient root realpath failure returns 500 and must NOT poison OnceCell
  let init_fail = send(&server, TestRequest::get("/app.js")).await;
  assert_eq!(init_fail.status, 500);
  assert_eq!(hooked.root_realpath_calls(), 1);

  // First successful request initializes CachedRoot once
  let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
  assert_eq!(r_raw.status, 200);
  assert_eq!(r_raw.body(), b"console.log('raw');");
  assert!(r_raw.headers().get("content-encoding").is_none());
  let js_ct = r_raw.headers().get("content-type").unwrap();
  assert!(js_ct.contains("javascript"), "expected JS content-type, got {js_ct}");
  assert_eq!(hooked.root_realpath_calls(), 2);

  // Precompressed .br preferred over .gz while keeping logical JS content-type
  let r_br = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip, br")).await;
  assert_eq!(r_br.status, 200);
  assert_eq!(r_br.body(), b"BR_APP_JS");
  assert_eq!(r_br.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(r_br.headers().get("content-type").as_deref(), Some(js_ct.as_str()));
  assert!(r_br.headers().get("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

  // Precompressed .gz when only gzip is accepted
  let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
  assert_eq!(r_gz.status, 200);
  assert_eq!(r_gz.body(), b"GZ_APP_JS");
  assert_eq!(r_gz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(r_gz.headers().get("content-type").as_deref(), Some(js_ct.as_str()));

  // Directory redirect (301 with query preserved) and index precompressed serving
  let r_dir = send(&server, TestRequest::get("/docs?tab=api")).await;
  assert_eq!(r_dir.status, 301);
  assert_eq!(r_dir.headers().get("location").as_deref(), Some("/docs/?tab=api"));

  let r_docs = send(&server, TestRequest::get("/docs/").header("accept-encoding", "br")).await;
  assert_eq!(r_docs.status, 200);
  assert_eq!(r_docs.body(), b"BR_DOCS_INDEX");
  assert_eq!(r_docs.headers().get("content-encoding").as_deref(), Some("br"));
  assert!(r_docs.headers().get("content-type").is_some_and(|ct| ct.contains("text/html")));

  // SPA fallback serves index.html (and precompressed .br when requested)
  let r_spa = send(&server, TestRequest::get("/dashboard/settings").header("accept-encoding", "br")).await;
  assert_eq!(r_spa.status, 200);
  assert_eq!(r_spa.body(), b"BR_INDEX");
  assert_eq!(r_spa.headers().get("content-encoding").as_deref(), Some("br"));
  assert!(r_spa.headers().get("content-type").is_some_and(|ct| ct.contains("text/html")));

  // In-root symlink allowed; out-of-root file and directory symlinks rejected with 403
  // (must NOT fall back to SPA index.html or issue 301 redirect)
  #[cfg(unix)]
  {
    let r_in = send(&server, TestRequest::get("/in_root_link.txt")).await;
    assert_eq!(r_in.status, 200);
    assert_eq!(r_in.body(), b"HELLO_IN_ROOT");

    let r_esc_file = send(&server, TestRequest::get("/escape_file.txt")).await;
    assert_eq!(r_esc_file.status, 403);
    assert!(!r_esc_file.text().contains("OUTSIDE_SECRET"));

    let r_esc_dir = send(&server, TestRequest::get("/escape_dir")).await;
    assert_eq!(r_esc_dir.status, 403);
    assert!(r_esc_dir.headers().get("location").is_none());
  }

  // Confirm root realpath was NEVER called again after initial caching
  assert_eq!(hooked.root_realpath_calls(), 2, "root realpath should only run once on failed init and once on cached init");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_staged_resolution_bounds_candidates_and_prunes_spa_fallback() {
  let tmp = TempDirGuard::new("cordis-static-batch-count");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside_file = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::write(&outside_file, b"OUTSIDE").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>spa</h1>").unwrap();
  std::fs::write(root.join("index.html.br"), b"BR_SPA").unwrap();
  std::fs::write(root.join("app.js"), b"console.log('raw');").unwrap();
  std::fs::write(root.join("app.js.br"), b"BR_JS").unwrap();
  std::fs::write(root.join("about.html"), b"<h1>about</h1>").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs</h1>").unwrap();
  std::fs::write(docs.join("index.html.br"), b"BR_DOCS").unwrap();

  #[cfg(unix)]
  std::os::unix::fs::symlink(&outside_file, root.join("escape.txt")).unwrap();

  let hooked = Arc::new(HookedLocalFs::new());
  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: root.to_string_lossy().into_owned(),
      precompressed: true,
      redirect: true,
      extensions: vec!["html".into()],
      spa_fallback: Some("index.html".into()),
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Direct hit with Accept-Encoding: identity -> 1 batch with 1 URL
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body(), b"console.log('raw');");
  let recorded = hooked.resolve_batches();
  assert_eq!(recorded.len(), 1, "direct identity hit should use 1 batch: {recorded:?}");
  assert_eq!(recorded[0].len(), 1, "direct identity hit should probe exactly 1 URL: {recorded:?}");
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Direct hit with Accept-Encoding: br, gzip -> 1 batch with at most 3 URLs
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br, gzip")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body(), b"BR_JS");
  let recorded = hooked.resolve_batches();
  assert_eq!(recorded.len(), 1, "direct precompressed hit should use 1 batch: {recorded:?}");
  assert!(recorded[0].len() <= 3, "direct br,gzip hit should probe at most 3 URLs: {recorded:?}");
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Directory redirect with redirect: true -> 1 batch without probing index, extensions, or spa_fallback
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/docs").header("accept-encoding", "br")).await;
  assert_eq!(resp.status, 301);
  let recorded = hooked.resolve_batches();
  assert_eq!(recorded.len(), 1, "directory redirect should short-circuit on Phase 1: {recorded:?}");
  for u in recorded.iter().flatten() {
    assert!(!u.contains("index.html"), "directory redirect must not probe index or spa_fallback: {u}");
    assert!(!u.contains(".html"), "directory redirect must not probe extensions: {u}");
  }
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Directory index on /docs/ -> resolves /docs/index.html.br without single fallback
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/docs/").header("accept-encoding", "br")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body(), b"BR_DOCS");
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Extension resolution on /about -> resolves /about.html without single fallback
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/about").header("accept-encoding", "identity")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body(), b"<h1>about</h1>");
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Deep SPA route -> resolves /index.html.br and NEVER passes /index.html/index.html or /index.html.html
  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/dashboard/deep/route").header("accept-encoding", "br")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body(), b"BR_SPA");
  let recorded = hooked.resolve_batches();
  let all_urls: Vec<&str> = recorded.iter().flatten().map(String::as_str).collect();
  assert!(all_urls.iter().any(|u| u.ends_with("/index.html.br") || u.ends_with("/index.html")), "expected SPA fallback probe in {all_urls:?}");
  for u in &all_urls {
    assert!(!u.contains("/index.html/index.html"), "SPA file fallback must never append index: {u}");
    assert!(!u.contains("/index.html.html"), "SPA file fallback must never append extensions: {u}");
  }
  assert_eq!(hooked.resolve_and_stat_calls(), 0);

  // Symlink escape -> returns 403 on Phase 1 without probing fallback candidates
  #[cfg(unix)]
  {
    hooked.clear_batches();
    let resp = send(&server, TestRequest::get("/escape.txt").header("accept-encoding", "br")).await;
    assert_eq!(resp.status, 403);
    let recorded = hooked.resolve_batches();
    assert_eq!(recorded.len(), 1, "symlink escape must short-circuit on Phase 1: {recorded:?}");
    for u in recorded.iter().flatten() {
      assert!(!u.contains("index.html"), "symlink escape must not probe spa_fallback: {u}");
      assert!(!u.contains(".html"), "symlink escape must not probe extensions: {u}");
    }
    assert_eq!(hooked.resolve_and_stat_calls(), 0);
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_localfs_path_traversal_null_bytes_backslashes_and_double_encoding() {
  let tmp = TempDirGuard::new("cordis-static-traversal");
  let root = tmp.path().join("root");
  let sub = root.join("sub");
  let outside = tmp.path().join("outside.txt");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
  std::fs::write(root.join("hello.txt"), b"HELLO_INSIDE").unwrap();
  std::fs::write(sub.join("index.html"), b"<h1>sub</h1>").unwrap();

  let root_url = url::Url::from_directory_path(&root).expect("root file URL").to_string();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
  static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  // Sanity check: legitimate inside file is served.
  let ok = send(&server, TestRequest::get("/hello.txt")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.text(), "HELLO_INSIDE");

  // 1. Null-byte (%00) injection variants must be rejected with 400.
  for path in ["/hello.txt%00.html", "/%00", "/sub/%00/index.html", "/..%00/outside.txt", "/hello.txt%00"] {
    let resp = send(&server, TestRequest::get(path)).await;
    assert_eq!(resp.status, 400, "null-byte path {path:?} must return 400");
    assert!(!resp.text().contains("OUTSIDE_SECRET"));
    assert!(!resp.text().contains("HELLO_INSIDE"));
  }

  // 2. Backslash (\) and percent-encoded backslash (%5c / %5C) variants must return 400.
  for path in ["/..\\outside.txt", "/sub\\..\\..\\outside.txt", "/..%5coutside.txt", "/..%5Coutside.txt", "/%2e%2e%5coutside.txt", "/sub/%2e%2e%5C%2e%2e%5Coutside.txt"] {
    let resp = send(&server, TestRequest::get(path)).await;
    assert_eq!(resp.status, 400, "backslash path {path:?} must return 400");
    assert!(!resp.text().contains("OUTSIDE_SECRET"));
  }

  // 3. Double-encoded traversal (%252e%252e) must NOT decode twice or escape root.
  for path in ["/%252e%252e/outside.txt", "/%252e%252e%252foutside.txt", "/sub/%252e%252e/%252e%252e/outside.txt", "/%252e%252e%255coutside.txt"] {
    let resp = send(&server, TestRequest::get(path)).await;
    assert!(matches!(resp.status, 400 | 403 | 404), "double-encoded traversal {path:?} returned unexpected status {}", resp.status);
    assert!(!resp.text().contains("OUTSIDE_SECRET"), "double-encoded traversal {path:?} leaked outside file");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
  let tmp = TempDirGuard::new("cordis-static-toctou");
  let root = tmp.path().join("root");
  let outside = tmp.path().join("outside.txt");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(&outside, b"OUTSIDE_SECRET_TOCTOU").unwrap();

  let target = root.join("swap.txt");
  std::fs::write(&target, b"INSIDE_SAFE_PAYLOAD").unwrap();

  let root_url = url::Url::from_directory_path(&root).expect("root file URL").to_string();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;

  // Confine std:fs to `root` so LocalFs uses openat2(RESOLVE_BENEATH) / O_NOFOLLOW.
  let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
  static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_swapper = Arc::clone(&stop);
  let root_swap = root.clone();
  let outside_swap = outside.clone();

  let safe_src = root.join(".safe-src");
  std::fs::write(&safe_src, b"INSIDE_SAFE_PAYLOAD").unwrap();

  // Background OS thread rapidly atomically swaps `root/swap.txt` between a
  // regular file inside `root` and a symlink pointing outside `root`.
  let swapper = std::thread::spawn(move || {
    let tmp_link = root_swap.join(".tmp-link");
    let tmp_file = root_swap.join(".tmp-file");
    let dst = root_swap.join("swap.txt");
    let mut iter = 0u64;
    let mut swaps = 0u64;
    while !stop_swapper.load(Ordering::Acquire) {
      if iter.is_multiple_of(2) {
        let _ = std::fs::remove_file(&tmp_link);
        if std::os::unix::fs::symlink(&outside_swap, &tmp_link).is_ok() && std::fs::rename(&tmp_link, &dst).is_ok() {
          swaps += 1;
        }
      } else {
        let _ = std::fs::remove_file(&tmp_file);
        if std::fs::hard_link(&safe_src, &tmp_file).is_ok() && std::fs::rename(&tmp_file, &dst).is_ok() {
          swaps += 1;
        }
      }
      iter = iter.wrapping_add(1);
    }
    swaps
  });

  let mut saw_safe = 0usize;
  let mut saw_rejected = 0usize;

  for _ in 0..8 {
    let requests = (0..120).map(|_| {
      let srv = server.clone();
      async move { send(&srv, TestRequest::get("/swap.txt")).await }
    });
    let responses = join_all(requests).await;

    for resp in responses {
      let body = resp.text();
      assert!(!body.contains("OUTSIDE_SECRET_TOCTOU"), "TOCTOU symlink swap leaked outside file! status={}, body={body:?}", resp.status);
      match resp.status {
        200 => {
          assert_eq!(body, "INSIDE_SAFE_PAYLOAD", "unexpected 200 body during TOCTOU race: {body:?}");
          saw_safe += 1;
        }
        403 | 404 => {
          saw_rejected += 1;
        }
        other => panic!("unexpected status {other} during TOCTOU symlink-swap test"),
      }
    }
    if saw_safe > 0 && saw_rejected > 0 {
      break;
    }
  }

  stop.store(true, Ordering::Release);
  let swaps = swapper.join().expect("swapper thread joined");

  assert!(swaps > 0, "expected swapper thread to perform symlink/file swaps during TOCTOU test");
  assert!(saw_safe > 0 && saw_rejected > 0, "expected both safe ({saw_safe}) and fail-closed rejected ({saw_rejected}) outcomes during TOCTOU symlink-swap test (swaps={swaps})");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_exclude_blocks_unnormalized_paths_fallbacks_index_precompressed_and_symlinks() {
  let tmp = TempDirGuard::new("cordis-static-exclude");
  let root = tmp.path().join("root");
  let nested = root.join("nested");
  let docs = root.join("docs");
  let secret_dir = root.join("secret_dir");
  std::fs::create_dir_all(&nested).unwrap();
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::create_dir_all(&secret_dir).unwrap();

  std::fs::write(root.join("secret.txt"), b"ROOT_SECRET").unwrap();
  std::fs::write(root.join("secret.txt.gz"), b"ROOT_SECRET_GZ").unwrap();
  std::fs::write(root.join("secret.txt.br"), b"ROOT_SECRET_BR").unwrap();
  std::fs::write(nested.join("hidden.txt"), b"NESTED_SECRET").unwrap();

  std::fs::write(docs.join("index.html"), b"EXCLUDED_INDEX").unwrap();
  std::fs::write(docs.join("index.html.gz"), b"EXCLUDED_INDEX_GZ").unwrap();

  std::fs::write(root.join("private.html"), b"EXCLUDED_EXT_HTML").unwrap();
  std::fs::write(root.join("private.html.br"), b"EXCLUDED_EXT_HTML_BR").unwrap();

  std::fs::write(root.join("public.txt"), b"PUBLIC_PLAIN").unwrap();
  std::fs::write(root.join("public.txt.gz"), b"EXCLUDED_PRECOMP_GZ").unwrap();
  std::fs::write(root.join("public.txt.br"), b"EXCLUDED_PRECOMP_BR").unwrap();

  std::fs::write(root.join("onlycomp.txt.gz"), b"ONLYCOMP_GZ_SECRET").unwrap();
  std::fs::write(root.join("onlycomp.txt.br"), b"ONLYCOMP_BR_SECRET").unwrap();

  std::fs::write(secret_dir.join("index.html"), b"SECRET_DIR_INDEX").unwrap();

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(root.join("secret.txt"), root.join("alias.txt")).unwrap();
    std::os::unix::fs::symlink(&secret_dir, root.join("public_dir_link")).unwrap();
  }

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  static_files::register(
    &ctx,
    StaticConfig {
      root: root.to_string_lossy().into_owned(),
      index: vec!["index.html".into()],
      extensions: vec!["html".into()],
      precompressed: true,
      redirect: false,
      fallthrough: false,
      exclude: vec!["secret.txt".into(), "nested/hidden.txt".into(), "docs/index.html".into(), "private.html".into(), "*.gz".into(), "*.br".into(), "secret_dir/**".into()],
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Sanity check: non-excluded file is served
  let ok = send(&server, TestRequest::get("/public.txt")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.text(), "PUBLIC_PLAIN");

  // 1. Unnormalized /./ and // path variants against excluded paths must return 404
  for path in ["/secret.txt", "/./secret.txt", "//secret.txt", "/././secret.txt", "/secret.txt/", "/nested//hidden.txt", "/nested/./hidden.txt", "//nested//./hidden.txt"] {
    let resp = send(&server, TestRequest::get(path)).await;
    assert_eq!(resp.status, 404, "unnormalized excluded path {path:?} must return 404");
    assert!(!resp.text().contains("SECRET"));
  }

  // 2. Excluded base files must NOT be served via precompressed variants either
  for enc in ["gzip", "br", "br, gzip"] {
    for path in ["/secret.txt", "/./secret.txt", "//secret.txt"] {
      let resp = send(&server, TestRequest::get(path).header("accept-encoding", enc)).await;
      assert_eq!(resp.status, 404, "excluded base path {path:?} with accept-encoding {enc:?} must return 404");
      assert!(!resp.text().contains("SECRET"));
    }
  }

  // 3. Directory index file resolution matching an exclude rule (with and without Accept-Encoding)
  for path in ["/docs", "/docs/", "/./docs/", "//docs/"] {
    let resp = send(&server, TestRequest::get(path).header("accept-encoding", "gzip, br")).await;
    assert_eq!(resp.status, 404, "excluded directory index for {path:?} must return 404");
    assert!(!resp.text().contains("EXCLUDED_INDEX"));
  }

  // 4. Extension fallback resolution matching an exclude rule (with and without Accept-Encoding)
  for path in ["/private", "/./private", "//private"] {
    let resp = send(&server, TestRequest::get(path).header("accept-encoding", "br, gzip")).await;
    assert_eq!(resp.status, 404, "excluded extension fallback for {path:?} must return 404");
    assert!(!resp.text().contains("EXCLUDED_EXT_HTML"));
  }

  // 5. Precompressed variants (.gz / .br) matching an exclude rule must NOT be served
  for enc in ["gzip", "br", "br, gzip"] {
    let resp = send(&server, TestRequest::get("/public.txt").header("accept-encoding", enc)).await;
    assert_eq!(resp.status, 200, "public.txt should fall back to uncompressed when precompressed variant is excluded");
    assert!(resp.headers().get("content-encoding").is_none(), "excluded precompressed variant must not be served for {enc}");
    assert_eq!(resp.text(), "PUBLIC_PLAIN");

    let only = send(&server, TestRequest::get("/onlycomp.txt").header("accept-encoding", enc)).await;
    assert_eq!(only.status, 404, "precompressed-only excluded file must return 404 for {enc}");
    assert!(!only.text().contains("ONLYCOMP"));
  }

  // 6. Symlink resolution to an excluded target must NOT serve the excluded file
  #[cfg(unix)]
  {
    let sym_file = send(&server, TestRequest::get("/alias.txt")).await;
    assert_eq!(sym_file.status, 404, "symlink to excluded file must return 404");
    assert!(!sym_file.text().contains("ROOT_SECRET"));

    let sym_dir = send(&server, TestRequest::get("/public_dir_link/")).await;
    assert_eq!(sym_dir.status, 404, "symlink to excluded directory must return 404");
    assert!(!sym_dir.text().contains("SECRET_DIR_INDEX"));
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
  assert!(matches!(decode_percent_lenient("plain-ascii"), std::borrow::Cow::Borrowed("plain-ascii")));
  assert_eq!(decode_percent_lenient("hello%20world"), "hello world");
  assert_eq!(decode_percent_lenient("a+b%20c&d=e"), "a+b c&d=e");
  assert_eq!(decode_percent_lenient("caf%C3%A9%20%f0%9f%9a%80"), "café 🚀");
  assert!(matches!(decode_percent_lenient("bad%"), std::borrow::Cow::Borrowed("bad%")));
  assert!(matches!(decode_percent_lenient("bad%2"), std::borrow::Cow::Borrowed("bad%2")));
  assert!(matches!(decode_percent_lenient("bad%ZZ"), std::borrow::Cow::Borrowed("bad%ZZ")));
  assert_eq!(decode_percent_lenient("bad%2gok%21"), "bad%2gok!");
  assert_eq!(decode_percent_lenient("raw%FFend"), "raw\u{FFFD}end");

  let tmp = TempDirGuard::new("cordis-percent-test");
  let dir = tmp.path();
  std::fs::write(dir.join("hello world.txt"), b"valid-percent").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let handle = static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  // Valid percent-encoding succeeds
  let ok = send(&server, TestRequest::get("/hello%20world.txt")).await;
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.body(), b"valid-percent");

  // Malformed percent-encodings are strictly rejected with 400
  for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
    let r = send(&server, TestRequest::get(bad)).await;
    assert_eq!(r.status(), 400, "expected 400 for {bad}");
  }

  // With fallthrough: true, invalid UTF-8 percent-encoding (%FF) falls through to next route,
  // while malformed percent syntax (%ZZ) is rejected at the transport layer with 400.
  handle.dispose();
  static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), fallthrough: true, ..StaticConfig::default() }).unwrap();
  server
    .get(
      &ctx,
      "/*rest",
      Arc::new(|_req, res, _next| {
        Box::pin(async move {
          res.text("fell-through");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let ft = send(&server, TestRequest::get("/%FF")).await;
  assert_eq!(ft.status(), 200);
  assert_eq!(ft.text(), "fell-through");

  let malformed = send(&server, TestRequest::get("/%ZZ")).await;
  assert_eq!(malformed.status(), 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_precompressed_respects_q_values_and_q_zero() {
  let tmp = TempDirGuard::new("cordis-static-qval");
  let base = tmp.path();
  std::fs::write(base.join("app.js"), b"RAW_JS").unwrap();
  std::fs::write(base.join("app.js.br"), b"BR_JS").unwrap();
  std::fs::write(base.join("app.js.gz"), b"GZ_JS").unwrap();
  std::fs::write(base.join("only_br.js"), b"RAW_ONLY_BR").unwrap();
  std::fs::write(base.join("only_br.js.br"), b"BR_ONLY").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(&ctx, StaticConfig { root: base.to_string_lossy().into_owned(), precompressed: true, fallthrough: false, ..StaticConfig::default() }).unwrap();

  // br;q=0, gzip;q=1 -> must serve .gz, NOT .br
  let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=1")).await;
  assert_eq!(r_gz.status, 200);
  assert_eq!(r_gz.body(), b"GZ_JS");
  assert_eq!(r_gz.headers().get("content-encoding").as_deref(), Some("gzip"));

  // br;q=0, gzip;q=0 -> must serve uncompressed
  let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=0")).await;
  assert_eq!(r_raw.status, 200);
  assert_eq!(r_raw.body(), b"RAW_JS");
  assert!(r_raw.headers().get("content-encoding").is_none());

  // br;q=0.5, gzip;q=1 -> prefers .gz when both exist
  let r_pref_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0.5, gzip;q=1")).await;
  assert_eq!(r_pref_gz.status, 200);
  assert_eq!(r_pref_gz.body(), b"GZ_JS");
  assert_eq!(r_pref_gz.headers().get("content-encoding").as_deref(), Some("gzip"));

  // br;q=0.5, gzip;q=1 on file with only .br -> falls back to .br
  let r_fallback_br = send(&server, TestRequest::get("/only_br.js").header("accept-encoding", "br;q=0.5, gzip;q=1")).await;
  assert_eq!(r_fallback_br.status, 200);
  assert_eq!(r_fallback_br.body(), b"BR_ONLY");
  assert_eq!(r_fallback_br.headers().get("content-encoding").as_deref(), Some("br"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_spa_fallback_probes_index_for_directory_without_trailing_slash() {
  let tmp = TempDirGuard::new("cordis-static-spa-dir");
  let base = tmp.path();
  let app_dir = base.join("app");
  let empty_dir = base.join("empty");
  std::fs::create_dir_all(&app_dir).unwrap();
  std::fs::create_dir_all(&empty_dir).unwrap();
  std::fs::write(base.join("index.html"), b"<h1>root-spa</h1>").unwrap();
  std::fs::write(app_dir.join("index.html"), b"<h1>app-spa</h1>").unwrap();

  // Case 1: spa_fallback = Some("/app") without trailing slash probes /app/index.html
  {
    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    static_files::register(
      &ctx,
      StaticConfig { root: base.to_string_lossy().into_owned(), index: vec!["index.html".into()], spa_fallback: Some("/app".into()), fallthrough: false, ..StaticConfig::default() },
    )
    .unwrap();

    let resp = send(&server, TestRequest::get("/app/missing")).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body(), b"<h1>app-spa</h1>");

    let other = send(&server, TestRequest::get("/other/missing")).await;
    assert_eq!(other.status, 200);
    assert_eq!(other.body(), b"<h1>app-spa</h1>");

    ctx.fiber().dispose().await.unwrap();
  }

  // Case 2: spa_fallback = Some("") without trailing slash probes root index.html
  {
    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    static_files::register(
      &ctx,
      StaticConfig { root: base.to_string_lossy().into_owned(), index: vec!["index.html".into()], spa_fallback: Some("".into()), fallthrough: false, ..StaticConfig::default() },
    )
    .unwrap();

    let resp = send(&server, TestRequest::get("/app/missing")).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body(), b"<h1>root-spa</h1>");

    ctx.fiber().dispose().await.unwrap();
  }

  // Case 3: directory spa_fallback with no matching index file still returns 404
  {
    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    static_files::register(
      &ctx,
      StaticConfig { root: base.to_string_lossy().into_owned(), index: vec!["index.html".into()], spa_fallback: Some("/empty".into()), fallthrough: false, ..StaticConfig::default() },
    )
    .unwrap();

    let resp = send(&server, TestRequest::get("/app/missing")).await;
    assert_eq!(resp.status, 404);

    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn static_files_precompressed_304_emits_vary_and_encoding_scoped_etags() {
  let tmp = TempDirGuard::new("cordis-static-precomp-304");
  let dir = tmp.path();
  let raw_path = dir.join("app.js");
  let br_path = dir.join("app.js.br");
  let gz_path = dir.join("app.js.gz");
  let plain_path = dir.join("plain.txt");

  // Same byte length (10 bytes) and identical mtime to test ETag collision prevention across encodings
  std::fs::write(&raw_path, b"raw-bytes!").unwrap();
  std::fs::write(&br_path, b"br--bytes!").unwrap();
  std::fs::write(&gz_path, b"gz--bytes!").unwrap();
  std::fs::write(&plain_path, b"plain-only").unwrap();
  let fixed_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
  for p in [&raw_path, &br_path, &gz_path] {
    std::fs::File::options().write(true).open(p).unwrap().set_modified(fixed_mtime).unwrap();
  }

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), precompressed: true, fallthrough: false, ..StaticConfig::default() }).unwrap();

  // 1. Precompressed .br 200 -> encoding-scoped ETag, Content-Encoding, Vary: Accept-Encoding
  let br200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
  assert_eq!(br200.status, 200);
  assert_eq!(br200.body(), b"br--bytes!");
  assert_eq!(br200.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(br200.headers().get("vary").as_deref(), Some("Accept-Encoding"));
  let br_etag = br200.headers().get("etag").unwrap();
  assert!(br_etag.ends_with("-br\""), "expected encoding-scoped br ETag, got {br_etag}");

  // 2. Precompressed .br 304 -> preserves Content-Encoding, Vary: Accept-Encoding, and ETag
  let br304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &br_etag)).await;
  assert_eq!(br304.status, 304);
  assert!(br304.body().is_empty());
  assert_eq!(br304.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(br304.headers().get("vary").as_deref(), Some("Accept-Encoding"));
  assert_eq!(br304.headers().get("etag").as_deref(), Some(br_etag.as_str()));

  // 3. Precompressed .br 206 -> includes Content-Encoding and Vary: Accept-Encoding
  let br206 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("range", "bytes=0-3")).await;
  assert_eq!(br206.status, 206);
  assert_eq!(br206.body(), b"br--");
  assert_eq!(br206.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(br206.headers().get("vary").as_deref(), Some("Accept-Encoding"));

  // 4. Uncompressed fallback under precompressed: true -> emits Vary: Accept-Encoding, distinct ETag
  let raw200 = send(&server, TestRequest::get("/app.js")).await;
  assert_eq!(raw200.status, 200);
  assert_eq!(raw200.body(), b"raw-bytes!");
  assert!(raw200.headers().get("content-encoding").is_none());
  assert_eq!(raw200.headers().get("vary").as_deref(), Some("Accept-Encoding"));
  let raw_etag = raw200.headers().get("etag").unwrap();
  assert_ne!(raw_etag, br_etag, "same-size raw and .br variants must have distinct ETags");

  let raw304 = send(&server, TestRequest::get("/app.js").header("if-none-match", &raw_etag)).await;
  assert_eq!(raw304.status, 304);
  assert!(raw304.headers().get("content-encoding").is_none());
  assert_eq!(raw304.headers().get("vary").as_deref(), Some("Accept-Encoding"));

  // 5. Sending raw ETag with Accept-Encoding: br must return 200 OK with .br variant, not a false 304
  let cross = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &raw_etag)).await;
  assert_eq!(cross.status, 200);
  assert_eq!(cross.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(cross.body(), b"br--bytes!");

  // 6. Precompressed .gz also gets its own distinct encoding-scoped ETag
  let gz200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
  assert_eq!(gz200.status, 200);
  let gz_etag = gz200.headers().get("etag").unwrap();
  assert!(gz_etag.ends_with("-gzip\""), "expected encoding-scoped gzip ETag, got {gz_etag}");
  assert_ne!(gz_etag, br_etag);
  assert_ne!(gz_etag, raw_etag);

  // 7. File with no precompressed sibling still emits Vary: Accept-Encoding on 200 and 304 when precompressed: true
  let plain200 = send(&server, TestRequest::get("/plain.txt")).await;
  assert_eq!(plain200.status, 200);
  assert_eq!(plain200.headers().get("vary").as_deref(), Some("Accept-Encoding"));
  let plain_etag = plain200.headers().get("etag").unwrap();
  let plain304 = send(&server, TestRequest::get("/plain.txt").header("if-none-match", &plain_etag)).await;
  assert_eq!(plain304.status, 304);
  assert_eq!(plain304.headers().get("vary").as_deref(), Some("Accept-Encoding"));

  ctx.fiber().dispose().await.unwrap();

  // 8. Vary deduplication when cfg.headers already sets Vary: Accept-Encoding or Vary: *
  for custom_vary in ["Accept-Encoding", "*"] {
    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("vary".into(), custom_vary.into());
    static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), precompressed: true, headers, fallthrough: false, ..StaticConfig::default() }).unwrap();

    let r200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
    assert_eq!(r200.status, 200);
    assert_eq!(r200.headers().get("vary").as_deref(), Some(custom_vary));
    let etag = r200.headers().get("etag").unwrap();
    let r304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &etag)).await;
    assert_eq!(r304.status, 304);
    assert_eq!(r304.headers().get("vary").as_deref(), Some(custom_vary));

    ctx.fiber().dispose().await.unwrap();
  }
}
