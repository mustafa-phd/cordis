use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

use crate::common::{HookedLocalFs, StaticApp, TempDirGuard, TestRequest, mount_static, send, start_server, write_files};
use cordis_core::Context;
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
use cordis_server::http::decode_percent_lenient;
use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};
use cordis_server::{CompressionConfig, HttpResponseData, Server, ServerConfig, ServerIntercept};
#[cfg(unix)]
use futures_util::future::join_all;

fn no_comp() -> ServerConfig {
  ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }
}

#[tokio::test]
async fn static_files_etag_range_precompressed_spa_and_security() {
  let app = StaticApp::new("cordis-static-test", &[("index.html", b"<h1>home</h1>"), ("hello.txt", b"0123456789"), ("hello.txt.gz", b"fake-gz"), (".env", b"SECRET=1")], |c| {
    c.dotfiles = DotfilesPolicy::Deny;
    c.precompressed = true;
    c.spa_fallback = Some("index.html".into());
    c.fallthrough = false;
  })
  .await;

  let r = send(&app.server, TestRequest::get("/hello.txt")).await;
  assert_eq!((r.status, r.body.as_slice()), (200, &b"0123456789"[..]));
  let etag = r.header("etag").unwrap();
  assert_eq!(send(&app.server, TestRequest::get("/hello.txt").header("if-none-match", etag)).await.status, 304);

  let r206 = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!((r206.status, r206.body.as_slice()), (206, &b"2345"[..]));
  assert_eq!(send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=99-100")).await.status, 416);

  let rgz = send(&app.server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!((rgz.status, rgz.header("content-encoding").as_deref(), rgz.body.as_slice()), (200, Some("gzip"), &b"fake-gz"[..]));

  let spa = send(&app.server, TestRequest::get("/app/route")).await;
  assert_eq!((spa.status, spa.body.as_slice()), (200, &b"<h1>home</h1>"[..]));

  assert_eq!(send(&app.server, TestRequest::get("/.env")).await.status, 403);
  assert_eq!(send(&app.server, TestRequest::get("/../etc/passwd")).await.status, 400);

  app.dispose().await;
}

#[tokio::test]
async fn static_files_confinement_hardening_and_directory_redirect() {
  let tmp = TempDirGuard::new("cordis-static-hardening");
  let base = tmp.path();
  let root = base.join("root");
  write_files(
    base,
    &[
      ("outside.txt", b"OUTSIDE_SECRET"),
      ("root/index.html", b"<h1>root</h1>"),
      ("root/.env", b"DOT_SECRET"),
      ("root/secret.txt", b"EXCLUDED_SECRET"),
      ("root/100%25.txt", b"LITERAL_PERCENT"),
      ("root/docs/index.html", b"<h1>docs</h1>"),
    ],
  );
  #[cfg(unix)]
  for link in ["escape.txt", "index.html.gz", "index.html.br"] {
    std::os::unix::fs::symlink(base.join("outside.txt"), root.join(link)).unwrap();
  }

  let (ctx, server, _m) = mount_static(&root, Arc::new(LocalFs::new()), no_comp(), |c| {
    c.dotfiles = DotfilesPolicy::Deny;
    c.exclude = vec!["secret.txt".into()];
    c.precompressed = true;
    c.redirect = true;
    c.fallthrough = false;
  })
  .await;

  let ddot = send(&server, TestRequest::get("/%252eenv")).await;
  assert!(matches!(ddot.status, 403 | 404) && !ddot.text().contains("DOT_SECRET"));
  let dexc = send(&server, TestRequest::get("/%2573ecret.txt")).await;
  assert_eq!(dexc.status, 404);
  assert!(!dexc.text().contains("EXCLUDED_SECRET"));
  assert_eq!(send(&server, TestRequest::get("/%ZZ")).await.status, 400);

  let lit = send(&server, TestRequest::get("/100%2525.txt")).await;
  assert_eq!((lit.status, lit.text().as_str()), (200, "LITERAL_PERCENT"));

  #[cfg(unix)]
  {
    let esc = send(&server, TestRequest::get("/escape.txt")).await;
    assert_eq!(esc.status, 403);
    assert!(!esc.text().contains("OUTSIDE_SECRET"));
    for enc in ["gzip", "br"] {
      let pre = send(&server, TestRequest::get("/index.html").header("accept-encoding", enc)).await;
      assert!(!pre.text().contains("OUTSIDE_SECRET"));
      assert_eq!((pre.status, pre.text().as_str()), (200, "<h1>root</h1>"));
    }
  }

  let r_dir = send(&server, TestRequest::get("/docs?page=2")).await;
  assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?page=2")));
  let r_open = send(&server, TestRequest::get("//docs")).await;
  assert_eq!((r_open.status, r_open.header("location").as_deref()), (301, Some("/docs/")));
  let r_slash = send(&server, TestRequest::get("/docs/")).await;
  assert_eq!((r_slash.status, r_slash.text().as_str()), (200, "<h1>docs</h1>"));

  // redirect: false under scoped prefix serves directory index directly with 200
  let ctx_noredir = Context::new();
  let fs2 = Fs::new();
  let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx_noredir.provide(Arc::new(fs2)).unwrap();
  let srv_noredir = start_server(&ctx_noredir, ServerConfig::default()).await;
  let scoped_ctx = ctx_noredir.intercept::<Server>(ServerIntercept { path: Some("/assets".into()) });
  static_files::register(&scoped_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
  let r_no_redir = send(&srv_noredir, TestRequest::get("/assets/docs")).await;
  assert_eq!((r_no_redir.status, r_no_redir.text().as_str()), (200, "<h1>docs</h1>"));
  ctx_noredir.fiber().dispose().await.unwrap();

  // Fail-closed realpath: provider returning Err from realpath on files must return 403
  let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_non_root_realpath());
  let (ctx_fc, srv_fc, _m_fc) = mount_static(&root, hooked, ServerConfig::default(), |c| c.fallthrough = false).await;
  assert_eq!(send(&srv_fc, TestRequest::get("/index.html")).await.status, 403);

  ctx_fc.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_head_finalizes_without_opening_stream_or_triggering_fallback() {
  let hooked = Arc::new(HookedLocalFs::new());
  let app = StaticApp::with_opts("cordis-static-head", &[("hello.txt", b"0123456789"), ("hello.txt.gz", b"fake-gz")], Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
    c.precompressed = true;
    c.fallthrough = true;
  })
  .await;
  let fb = app.server.fallback(&app.ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  let h200 = send(&app.server, TestRequest::head("/hello.txt")).await;
  assert_eq!((h200.status, h200.header("content-length").as_deref(), h200.body.is_empty()), (200, Some("10"), true));
  assert!(h200.header("etag").is_some());
  assert!(h200.header("content-type").is_some_and(|ct| ct.starts_with("text/plain")));
  assert_eq!(hooked.read_calls(), 0);

  let h206 = send(&app.server, TestRequest::head("/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!((h206.status, h206.header("content-range").as_deref(), h206.header("content-length").as_deref(), h206.body.is_empty()), (206, Some("bytes 2-5/10"), Some("4"), true));
  assert_eq!(hooked.read_calls(), 0);

  let etag = h200.header("etag").unwrap();
  let h304 = send(&app.server, TestRequest::head("/hello.txt").header("if-none-match", etag)).await;
  assert_eq!((h304.status, h304.body.is_empty(), hooked.read_calls()), (304, true, 0));

  let hgz = send(&app.server, TestRequest::head("/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!((hgz.status, hgz.header("content-encoding").as_deref(), hgz.header("content-length").as_deref(), hgz.body.is_empty(), hooked.read_calls()), (200, Some("gzip"), Some("7"), true, 0));

  fb.dispose();
  let h404 = send(&app.server, TestRequest::head("/missing.txt")).await;
  assert_eq!((h404.status, h404.body.is_empty(), hooked.read_calls()), (404, true, 0));

  let g200 = send(&app.server, TestRequest::get("/hello.txt")).await;
  assert_eq!((g200.status, g200.body.as_slice()), (200, &b"0123456789"[..]));
  assert!(hooked.read_calls() > 0);

  app.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_files_symlink_dotfile_bypass_blocked_across_policies() {
  let tmp = TempDirGuard::new("cordis-static-symlink-dotfiles");
  let root = tmp.path().join("root");
  write_files(&root, &[(".env", b"ENV_SECRET"), (".secret/token", b"TOKEN_SECRET"), (".secret/index.html", b"SECRET_INDEX"), ("hello.txt", b"PLAIN_HELLO"), (".hidden.gz", b"HIDDEN_GZ_SECRET")]);
  std::fs::create_dir_all(root.join("sub")).unwrap();
  for (target, link) in [(".env", "leak-env.txt"), (".secret/token", "leak-token.txt"), (".secret", "public-secret"), (".env", "sub/index.html"), (".hidden.gz", "hello.txt.gz")] {
    std::os::unix::fs::symlink(root.join(target), root.join(link)).unwrap();
  }

  async fn run_policy(root: &std::path::Path, policy: DotfilesPolicy, fallthrough: bool) -> (Context, Server, cordis_fs::MountGuard) {
    let (ctx, server, mount) = mount_static(root, Arc::new(LocalFs::new()), no_comp(), |c| {
      c.dotfiles = policy;
      c.precompressed = true;
      c.redirect = true;
      c.fallthrough = fallthrough;
    })
    .await;
    if fallthrough {
      server
        .all_async(&ctx, "/*path", |_, res| async move {
          res.status(200).text("fell-through");
          Ok(())
        })
        .unwrap();
    }
    (ctx, server, mount)
  }

  // 1. Deny -> 403 for all symlink-to-dotfile paths and precompressed symlink
  {
    let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Deny, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 403, "Deny must return 403 for {path}");
      assert!(!r.text().contains("SECRET"));
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(pre.status, 403);
    assert!(!pre.text().contains("SECRET"));
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Ignore (fallthrough=false -> 404; precompressed symlink skipped -> serves plain hello.txt)
  {
    let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Ignore, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 404, "Ignore must return 404 for {path}");
      assert!(!r.text().contains("SECRET"));
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((pre.status, pre.header("content-encoding"), pre.body.as_slice()), (200, None, &b"PLAIN_HELLO"[..]));
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. Ignore (fallthrough=true -> falls through to downstream route)
  {
    let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Ignore, true).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!((r.status, r.text().as_str()), (200, "fell-through"));
    }
    ctx.fiber().dispose().await.unwrap();
  }

  // 4. Allow -> serves all dotfile targets normally
  {
    let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Allow, false).await;
    for (path, expected) in [("/leak-env.txt", &b"ENV_SECRET"[..]), ("/leak-token.txt", b"TOKEN_SECRET"), ("/public-secret/", b"SECRET_INDEX"), ("/sub/", b"ENV_SECRET")] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!((r.status, r.body.as_slice()), (200, expected), "path={path}");
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((pre.status, pre.header("content-encoding").as_deref(), pre.body.as_slice()), (200, Some("gzip"), &b"HIDDEN_GZ_SECRET"[..]));
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn static_files_cached_root_policy_precompressed_redirects_spa_and_symlinks() {
  let tmp = TempDirGuard::new("cordis-static-cache");
  let base = tmp.path();
  let root = base.join("root");
  write_files(
    base,
    &[
      ("outside.txt", b"OUTSIDE_SECRET"),
      ("outside-dir/index.html", b"OUTSIDE_DIR_INDEX"),
      ("root/index.html", b"<h1>spa-root</h1>"),
      ("root/index.html.br", b"BR_INDEX"),
      ("root/app.js", b"console.log('raw');"),
      ("root/app.js.br", b"BR_APP_JS"),
      ("root/app.js.gz", b"GZ_APP_JS"),
      ("root/hello.txt", b"HELLO_IN_ROOT"),
      ("root/docs/index.html", b"<h1>docs-raw</h1>"),
      ("root/docs/index.html.br", b"BR_DOCS_INDEX"),
    ],
  );
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(root.join("hello.txt"), root.join("in_root_link.txt")).unwrap();
    std::os::unix::fs::symlink(base.join("outside.txt"), root.join("escape_file.txt")).unwrap();
    std::os::unix::fs::symlink(base.join("outside-dir"), root.join("escape_dir")).unwrap();
  }

  let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_first_root_realpath());
  let (ctx, server, _m) = mount_static(&root, Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
    c.precompressed = true;
    c.redirect = true;
    c.spa_fallback = Some("index.html".into());
    c.fallthrough = false;
  })
  .await;

  assert_eq!((send(&server, TestRequest::get("/app.js")).await.status, hooked.root_realpath_calls()), (500, 1));

  let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
  assert_eq!((r_raw.status, r_raw.body(), r_raw.header("content-encoding")), (200, &b"console.log('raw');"[..], None));
  let js_ct = r_raw.header("content-type").unwrap();
  assert!(js_ct.contains("javascript"), "expected JS content-type, got {js_ct}");
  assert_eq!(hooked.root_realpath_calls(), 2);

  let r_br = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip, br")).await;
  assert_eq!((r_br.status, r_br.body(), r_br.header("content-encoding").as_deref(), r_br.header("content-type").as_deref()), (200, &b"BR_APP_JS"[..], Some("br"), Some(js_ct.as_str())));
  assert!(r_br.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

  let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
  assert_eq!((r_gz.status, r_gz.body(), r_gz.header("content-encoding").as_deref(), r_gz.header("content-type").as_deref()), (200, &b"GZ_APP_JS"[..], Some("gzip"), Some(js_ct.as_str())));

  let r_dir = send(&server, TestRequest::get("/docs?tab=api")).await;
  assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?tab=api")));

  for (path, expected_body) in [("/docs/", &b"BR_DOCS_INDEX"[..]), ("/dashboard/settings", b"BR_INDEX")] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "br")).await;
    assert_eq!((r.status, r.body(), r.header("content-encoding").as_deref()), (200, expected_body, Some("br")));
    assert!(r.header("content-type").is_some_and(|ct| ct.contains("text/html")));
  }

  #[cfg(unix)]
  {
    let r_in = send(&server, TestRequest::get("/in_root_link.txt")).await;
    assert_eq!((r_in.status, r_in.body()), (200, &b"HELLO_IN_ROOT"[..]));
    let r_esc_file = send(&server, TestRequest::get("/escape_file.txt")).await;
    assert_eq!(r_esc_file.status, 403);
    assert!(!r_esc_file.text().contains("OUTSIDE_SECRET"));
    let r_esc_dir = send(&server, TestRequest::get("/escape_dir")).await;
    assert_eq!((r_esc_dir.status, r_esc_dir.header("location")), (403, None));
  }

  assert_eq!(hooked.root_realpath_calls(), 2, "root realpath should only run once on failed init and once on cached init");
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_staged_resolution_bounds_candidates_and_prunes_spa_fallback() {
  let tmp = TempDirGuard::new("cordis-static-batch-count");
  let base = tmp.path();
  let root = base.join("root");
  write_files(
    base,
    &[
      ("outside.txt", b"OUTSIDE"),
      ("root/index.html", b"<h1>spa</h1>"),
      ("root/index.html.br", b"BR_SPA"),
      ("root/app.js", b"console.log('raw');"),
      ("root/app.js.br", b"BR_JS"),
      ("root/about.html", b"<h1>about</h1>"),
      ("root/docs/index.html", b"<h1>docs</h1>"),
      ("root/docs/index.html.br", b"BR_DOCS"),
    ],
  );
  #[cfg(unix)]
  std::os::unix::fs::symlink(base.join("outside.txt"), root.join("escape.txt")).unwrap();

  let hooked = Arc::new(HookedLocalFs::new());
  let (ctx, server, _m) = mount_static(&root, Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
    c.precompressed = true;
    c.redirect = true;
    c.extensions = vec!["html".into()];
    c.spa_fallback = Some("index.html".into());
    c.fallthrough = false;
  })
  .await;

  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
  assert_eq!((resp.status, resp.body()), (200, &b"console.log('raw');"[..]));
  let rec = hooked.resolve_batches();
  assert_eq!((rec.len(), rec[0].len(), hooked.resolve_and_stat_calls()), (1, 1, 0));

  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br, gzip")).await;
  assert_eq!((resp.status, resp.body()), (200, &b"BR_JS"[..]));
  let rec = hooked.resolve_batches();
  assert!(rec.len() == 1 && rec[0].len() <= 3 && hooked.resolve_and_stat_calls() == 0);

  hooked.clear_batches();
  assert_eq!(send(&server, TestRequest::get("/docs").header("accept-encoding", "br")).await.status, 301);
  let rec = hooked.resolve_batches();
  assert_eq!((rec.len(), hooked.resolve_and_stat_calls()), (1, 0));
  assert!(rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));

  for (path, ae, body) in [("/docs/", "br", &b"BR_DOCS"[..]), ("/about", "identity", b"<h1>about</h1>")] {
    hooked.clear_batches();
    let r = send(&server, TestRequest::get(path).header("accept-encoding", ae)).await;
    assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, body, 0));
  }

  hooked.clear_batches();
  let resp = send(&server, TestRequest::get("/dashboard/deep/route").header("accept-encoding", "br")).await;
  assert_eq!((resp.status, resp.body(), hooked.resolve_and_stat_calls()), (200, &b"BR_SPA"[..], 0));
  let all_urls: Vec<String> = hooked.resolve_batches().into_iter().flatten().collect();
  assert!(all_urls.iter().any(|u| u.ends_with("/index.html.br") || u.ends_with("/index.html")));
  assert!(all_urls.iter().all(|u| !u.contains("/index.html/index.html") && !u.contains("/index.html.html")));

  #[cfg(unix)]
  {
    hooked.clear_batches();
    assert_eq!(send(&server, TestRequest::get("/escape.txt").header("accept-encoding", "br")).await.status, 403);
    let rec = hooked.resolve_batches();
    assert_eq!((rec.len(), hooked.resolve_and_stat_calls()), (1, 0));
    assert!(rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_localfs_path_traversal_null_bytes_backslashes_and_double_encoding() {
  let tmp = TempDirGuard::new("cordis-static-traversal");
  let root = tmp.path().join("root");
  write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET"), ("root/hello.txt", b"HELLO_INSIDE"), ("root/sub/index.html", b"<h1>sub</h1>")]);
  let root_url = url::Url::from_directory_path(&root).unwrap().to_string();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
  static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let ok = send(&server, TestRequest::get("/hello.txt")).await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "HELLO_INSIDE"));

  for path in [
    "/hello.txt%00.html", "/%00", "/sub/%00/index.html", "/..%00/outside.txt", "/hello.txt%00", "/..\\outside.txt", "/sub\\..\\..\\outside.txt", "/..%5coutside.txt", "/..%5Coutside.txt",
    "/%2e%2e%5coutside.txt", "/sub/%2e%2e%5C%2e%2e%5Coutside.txt",
  ] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!(r.status, 400, "path {path:?} must return 400");
    assert!(!r.text().contains("OUTSIDE_SECRET") && !r.text().contains("HELLO_INSIDE"));
  }

  for path in ["/%252e%252e/outside.txt", "/%252e%252e%252foutside.txt", "/sub/%252e%252e/%252e%252e/outside.txt", "/%252e%252e%255coutside.txt"] {
    let r = send(&server, TestRequest::get(path)).await;
    assert!(matches!(r.status, 400 | 403 | 404), "double-encoded {path:?} returned {}", r.status);
    assert!(!r.text().contains("OUTSIDE_SECRET"));
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
  let tmp = TempDirGuard::new("cordis-static-toctou");
  let root = tmp.path().join("root");
  let outside = tmp.path().join("outside.txt");
  write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET_TOCTOU"), ("root/swap.txt", b"INSIDE_SAFE_PAYLOAD"), ("root/.safe-src", b"INSIDE_SAFE_PAYLOAD")]);
  let root_url = url::Url::from_directory_path(&root).unwrap().to_string();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
  static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_swapper = Arc::clone(&stop);
  let (root_swap, safe_src) = (root.clone(), root.join(".safe-src"));
  let swapper = std::thread::spawn(move || {
    let (tmp_link, tmp_file, dst) = (root_swap.join(".tmp-link"), root_swap.join(".tmp-file"), root_swap.join("swap.txt"));
    let (mut iter, mut swaps) = (0u64, 0u64);
    while !stop_swapper.load(Ordering::Acquire) {
      let ok = if iter.is_multiple_of(2) {
        let _ = std::fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(&outside, &tmp_link).is_ok() && std::fs::rename(&tmp_link, &dst).is_ok()
      } else {
        let _ = std::fs::remove_file(&tmp_file);
        std::fs::hard_link(&safe_src, &tmp_file).is_ok() && std::fs::rename(&tmp_file, &dst).is_ok()
      };
      swaps += u64::from(ok);
      iter = iter.wrapping_add(1);
    }
    swaps
  });

  let (mut saw_safe, mut saw_rejected) = (0usize, 0usize);
  for _ in 0..8 {
    let responses = join_all((0..120).map(|_| {
      let srv = server.clone();
      async move { send(&srv, TestRequest::get("/swap.txt")).await }
    }))
    .await;
    for resp in responses {
      let body = resp.text();
      assert!(!body.contains("OUTSIDE_SECRET_TOCTOU"), "TOCTOU leak! status={}, body={body:?}", resp.status);
      match resp.status {
        200 => {
          assert_eq!(body, "INSIDE_SAFE_PAYLOAD");
          saw_safe += 1;
        }
        403 | 404 => saw_rejected += 1,
        other => panic!("unexpected status {other} during TOCTOU symlink-swap test"),
      }
    }
    if saw_safe > 0 && saw_rejected > 0 {
      break;
    }
  }

  stop.store(true, Ordering::Release);
  let swaps = swapper.join().expect("swapper thread joined");
  assert!(swaps > 0 && saw_safe > 0 && saw_rejected > 0, "swaps={swaps}, saw_safe={saw_safe}, saw_rejected={saw_rejected}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_exclude_blocks_unnormalized_paths_fallbacks_index_precompressed_and_symlinks() {
  let tmp = TempDirGuard::new("cordis-static-exclude");
  let root = tmp.path().join("root");
  write_files(
    &root,
    &[
      ("secret.txt", b"ROOT_SECRET"),
      ("secret.txt.gz", b"ROOT_SECRET_GZ"),
      ("secret.txt.br", b"ROOT_SECRET_BR"),
      ("nested/hidden.txt", b"NESTED_SECRET"),
      ("docs/index.html", b"EXCLUDED_INDEX"),
      ("docs/index.html.gz", b"EXCLUDED_INDEX_GZ"),
      ("private.html", b"EXCLUDED_EXT_HTML"),
      ("private.html.br", b"EXCLUDED_EXT_HTML_BR"),
      ("public.txt", b"PUBLIC_PLAIN"),
      ("public.txt.gz", b"EXCLUDED_PRECOMP_GZ"),
      ("public.txt.br", b"EXCLUDED_PRECOMP_BR"),
      ("onlycomp.txt.gz", b"ONLYCOMP_GZ_SECRET"),
      ("onlycomp.txt.br", b"ONLYCOMP_BR_SECRET"),
      ("secret_dir/index.html", b"SECRET_DIR_INDEX"),
    ],
  );
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(root.join("secret.txt"), root.join("alias.txt")).unwrap();
    std::os::unix::fs::symlink(root.join("secret_dir"), root.join("public_dir_link")).unwrap();
  }

  let (ctx, server, _m) = mount_static(&root, Arc::new(LocalFs::new()), no_comp(), |c| {
    c.index = vec!["index.html".into()];
    c.extensions = vec!["html".into()];
    c.precompressed = true;
    c.redirect = false;
    c.fallthrough = false;
    c.exclude = vec!["secret.txt".into(), "nested/hidden.txt".into(), "docs/index.html".into(), "private.html".into(), "*.gz".into(), "*.br".into(), "secret_dir/**".into()];
  })
  .await;

  let ok = send(&server, TestRequest::get("/public.txt")).await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "PUBLIC_PLAIN"));

  for path in ["/secret.txt", "/./secret.txt", "//secret.txt", "/././secret.txt", "/secret.txt/", "/nested//hidden.txt", "/nested/./hidden.txt", "//nested//./hidden.txt"] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!(r.status, 404, "path={path:?}");
    assert!(!r.text().contains("SECRET"));
  }
  for enc in ["gzip", "br", "br, gzip"] {
    for path in ["/secret.txt", "/./secret.txt", "//secret.txt"] {
      let r = send(&server, TestRequest::get(path).header("accept-encoding", enc)).await;
      assert_eq!(r.status, 404, "path={path:?} enc={enc:?}");
      assert!(!r.text().contains("SECRET"));
    }
    let pub_r = send(&server, TestRequest::get("/public.txt").header("accept-encoding", enc)).await;
    assert_eq!((pub_r.status, pub_r.header("content-encoding"), pub_r.text().as_str()), (200, None, "PUBLIC_PLAIN"));
    let only = send(&server, TestRequest::get("/onlycomp.txt").header("accept-encoding", enc)).await;
    assert_eq!(only.status, 404);
    assert!(!only.text().contains("ONLYCOMP"));
  }
  for path in ["/docs", "/docs/", "/./docs/", "//docs/", "/private", "/./private", "//private"] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip, br")).await;
    assert_eq!(r.status, 404, "path={path:?}");
    assert!(!r.text().contains("EXCLUDED_"));
  }
  #[cfg(unix)]
  for path in ["/alias.txt", "/public_dir_link/"] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!(r.status, 404, "symlink path={path:?}");
    assert!(!r.text().contains("SECRET"));
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
  assert!(matches!(decode_percent_lenient("plain-ascii"), std::borrow::Cow::Borrowed("plain-ascii")));
  assert!(matches!(decode_percent_lenient("bad%"), std::borrow::Cow::Borrowed("bad%")));
  assert!(matches!(decode_percent_lenient("bad%2"), std::borrow::Cow::Borrowed("bad%2")));
  assert!(matches!(decode_percent_lenient("bad%ZZ"), std::borrow::Cow::Borrowed("bad%ZZ")));
  for (input, expected) in [("hello%20world", "hello world"), ("a+b%20c&d=e", "a+b c&d=e"), ("caf%C3%A9%20%f0%9f%9a%80", "café 🚀"), ("bad%2gok%21", "bad%2gok!"), ("raw%FFend", "raw\u{FFFD}end")] {
    assert_eq!(decode_percent_lenient(input), expected);
  }

  let tmp = TempDirGuard::new("cordis-percent-test");
  write_files(tmp.path(), &[("hello world.txt", b"valid-percent")]);
  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let handle = static_files::register(&ctx, StaticConfig { root: tmp.path().to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();
  let ok = send(&server, TestRequest::get("/hello%20world.txt")).await;
  assert_eq!((ok.status(), ok.body()), (200, &b"valid-percent"[..]));
  for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
    assert_eq!(send(&server, TestRequest::get(bad)).await.status(), 400, "bad={bad}");
  }

  handle.dispose();
  static_files::register(&ctx, StaticConfig { root: tmp.path().to_string_lossy().into_owned(), fallthrough: true, ..StaticConfig::default() }).unwrap();
  server
    .get_async(&ctx, "/*rest", |_, res| async move {
      res.text("fell-through");
      Ok(())
    })
    .unwrap();

  let ft = send(&server, TestRequest::get("/%FF")).await;
  assert_eq!((ft.status(), ft.text().as_str()), (200, "fell-through"));
  assert_eq!(send(&server, TestRequest::get("/%ZZ")).await.status(), 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_precompressed_respects_q_values_and_q_zero() {
  let app = StaticApp::with_opts(
    "cordis-static-qval",
    &[("app.js", b"RAW_JS"), ("app.js.br", b"BR_JS"), ("app.js.gz", b"GZ_JS"), ("only_br.js", b"RAW_ONLY_BR"), ("only_br.js.br", b"BR_ONLY")],
    Arc::new(LocalFs::new()),
    no_comp(),
    |c| {
      c.precompressed = true;
      c.fallthrough = false;
    },
  )
  .await;

  for (path, ae, expected_enc, expected_body) in [
    ("/app.js", "br;q=0, gzip;q=1", Some("gzip"), &b"GZ_JS"[..]),
    ("/app.js", "br;q=0, gzip;q=0", None, b"RAW_JS"),
    ("/app.js", "br;q=0.5, gzip;q=1", Some("gzip"), b"GZ_JS"),
    ("/only_br.js", "br;q=0.5, gzip;q=1", Some("br"), b"BR_ONLY"),
  ] {
    let r = send(&app.server, TestRequest::get(path).header("accept-encoding", ae)).await;
    assert_eq!((r.status, r.header("content-encoding").as_deref(), r.body()), (200, expected_enc, expected_body), "path={path} ae={ae}");
  }

  app.dispose().await;
}

#[tokio::test]
async fn static_files_spa_fallback_probes_index_for_directory_without_trailing_slash() {
  let tmp = TempDirGuard::new("cordis-static-spa-dir");
  write_files(tmp.path(), &[("index.html", b"<h1>root-spa</h1>"), ("app/index.html", b"<h1>app-spa</h1>")]);
  std::fs::create_dir_all(tmp.path().join("empty")).unwrap();

  for (spa, paths, expected_status, expected_body) in
    [("/app", &["/app/missing", "/other/missing"][..], 200, &b"<h1>app-spa</h1>"[..]), ("", &["/app/missing"][..], 200, b"<h1>root-spa</h1>"), ("/empty", &["/app/missing"][..], 404, b"")]
  {
    let (ctx, server, _m) = mount_static(tmp.path(), Arc::new(LocalFs::new()), no_comp(), |c| {
      c.index = vec!["index.html".into()];
      c.spa_fallback = Some(spa.into());
      c.fallthrough = false;
    })
    .await;
    for &path in paths {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, expected_status, "spa={spa:?} path={path}");
      if expected_status == 200 {
        assert_eq!(r.body(), expected_body);
      }
    }
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn static_files_precompressed_304_emits_vary_and_encoding_scoped_etags() {
  let tmp = TempDirGuard::new("cordis-static-precomp-304");
  let dir = tmp.path();
  write_files(dir, &[("app.js", b"raw-bytes!"), ("app.js.br", b"br--bytes!"), ("app.js.gz", b"gz--bytes!"), ("plain.txt", b"plain-only")]);
  let fixed_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
  for name in ["app.js", "app.js.br", "app.js.gz"] {
    std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(fixed_mtime).unwrap();
  }

  let (ctx, server, _m) = mount_static(dir, Arc::new(LocalFs::new()), no_comp(), |c| {
    c.precompressed = true;
    c.fallthrough = false;
  })
  .await;

  let br200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
  assert_eq!((br200.status, br200.body(), br200.header("content-encoding").as_deref(), br200.header("vary").as_deref()), (200, &b"br--bytes!"[..], Some("br"), Some("Accept-Encoding")));
  let br_etag = br200.header("etag").unwrap();
  assert!(br_etag.ends_with("-br\""), "br_etag={br_etag}");

  let br304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &br_etag)).await;
  assert_eq!(
    (br304.status, br304.body().is_empty(), br304.header("content-encoding").as_deref(), br304.header("vary").as_deref(), br304.header("etag").as_deref()),
    (304, true, Some("br"), Some("Accept-Encoding"), Some(br_etag.as_str()))
  );

  let br206 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("range", "bytes=0-3")).await;
  assert_eq!((br206.status, br206.body(), br206.header("content-encoding").as_deref(), br206.header("vary").as_deref()), (206, &b"br--"[..], Some("br"), Some("Accept-Encoding")));

  let raw200 = send(&server, TestRequest::get("/app.js")).await;
  assert_eq!((raw200.status, raw200.body(), raw200.header("content-encoding"), raw200.header("vary").as_deref()), (200, &b"raw-bytes!"[..], None, Some("Accept-Encoding")));
  let raw_etag = raw200.header("etag").unwrap();
  assert_ne!(raw_etag, br_etag);

  let raw304 = send(&server, TestRequest::get("/app.js").header("if-none-match", &raw_etag)).await;
  assert_eq!((raw304.status, raw304.header("content-encoding"), raw304.header("vary").as_deref()), (304, None, Some("Accept-Encoding")));

  let cross = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &raw_etag)).await;
  assert_eq!((cross.status, cross.header("content-encoding").as_deref(), cross.body()), (200, Some("br"), &b"br--bytes!"[..]));

  let gz200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
  let gz_etag = gz200.header("etag").unwrap();
  assert!(gz200.status == 200 && gz_etag.ends_with("-gzip\"") && gz_etag != br_etag && gz_etag != raw_etag);

  let plain200 = send(&server, TestRequest::get("/plain.txt")).await;
  assert_eq!((plain200.status, plain200.header("vary").as_deref()), (200, Some("Accept-Encoding")));
  let plain304 = send(&server, TestRequest::get("/plain.txt").header("if-none-match", plain200.header("etag").unwrap())).await;
  assert_eq!((plain304.status, plain304.header("vary").as_deref()), (304, Some("Accept-Encoding")));
  ctx.fiber().dispose().await.unwrap();

  for custom_vary in ["Accept-Encoding", "*"] {
    let (ctx, server, _m) = mount_static(dir, Arc::new(LocalFs::new()), no_comp(), |c| {
      c.precompressed = true;
      c.fallthrough = false;
      c.headers.insert("vary".into(), custom_vary.into());
    })
    .await;
    let r200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
    assert_eq!((r200.status, r200.header("vary").as_deref()), (200, Some(custom_vary)));
    let r304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", r200.header("etag").unwrap())).await;
    assert_eq!((r304.status, r304.header("vary").as_deref()), (304, Some(custom_vary)));
    ctx.fiber().dispose().await.unwrap();
  }
}
