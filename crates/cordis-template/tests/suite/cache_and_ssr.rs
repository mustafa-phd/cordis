use std::collections::HashMap;

use cordis_ssr::{PageInfo, RenderHead, RenderOptions};
use cordis_template::{
  CacheStatus, DEFAULT_MAX_ARTIFACTS, RenderContext, TemplateCache, TemplateCompiler, TemplateConfig, TemplateError, TemplateRequest, TemplateService, TemplateValue, render_stream, render_to_string,
  render_to_string_async, render_via_ssr_document_stream_async, template_component,
};
use futures_util::StreamExt;

#[test]
fn template_cache_is_bounded_by_default_and_evicts_fifo_in_o1() {
  let mut cache = TemplateCache::new();
  assert_eq!(cache.max_artifacts(), DEFAULT_MAX_ARTIFACTS);
  assert!(cache.max_artifacts() > 0);
  assert_eq!(TemplateConfig::default().max_artifacts, DEFAULT_MAX_ARTIFACTS);

  cache.set_max_artifacts(3);
  let mut hashes = Vec::new();
  for i in 0..8 {
    let out = cache.compile_and_insert(format!("p{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
    assert_eq!(out.status, CacheStatus::Compiled);
    hashes.push(out.hash);
    assert!(cache.artifact_count() <= 3);
  }
  assert_eq!(cache.artifact_count(), 3);
  for h in &hashes[..5] {
    assert!(cache.get_by_hash(h).is_none());
  }
  for h in &hashes[5..] {
    assert!(cache.get_by_hash(h).is_some());
  }

  // Shrinking capacity evicts oldest artifacts immediately without sorting.
  cache.set_max_artifacts(1);
  assert_eq!(cache.artifact_count(), 1);
  assert!(cache.get_by_hash(&hashes[7]).is_some());

  // Capacity 0 clamps to 1.
  cache.set_max_artifacts(0);
  assert_eq!(cache.max_artifacts(), 1);
  assert!(cache.ledger().verify().is_ok());
}

#[test]
fn cache_deduplicates_skips_unchanged_and_tracks_blake3_ledger() {
  let mut cache = TemplateCache::new();
  let a = cache.compile_and_insert("a.cordis", "<p>{x}</p>").unwrap();
  assert_eq!(a.status, CacheStatus::Compiled);
  assert_eq!(cache.compile_count(), 1);

  let unchanged = cache.compile_and_insert("a.cordis", "<p>{x}</p>").unwrap();
  assert_eq!(unchanged.status, CacheStatus::Unchanged);
  assert_eq!(cache.skip_count(), 1);
  assert_eq!(cache.compile_count(), 1);

  let dedup = cache.compile_and_insert("b.cordis", "<p>{x}</p>").unwrap();
  assert_eq!(dedup.status, CacheStatus::Deduplicated);
  assert_eq!(dedup.hash, a.hash);
  assert_eq!(cache.artifact_count(), 1);
  assert!(cache.ledger().len() >= 2);
  assert!(cache.ledger().verify().is_ok());
}

#[test]
fn hmr_reverse_dependency_invalidation_and_reload() {
  let mut cache = TemplateCache::new();
  let leaf = cache.compile_and_insert("components/Badge.cordis", "<span>{label}</span>").unwrap();
  let mid = cache.compile_and_insert("components/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<div><Badge /></div>").unwrap();
  let page = cache.compile_and_insert("pages/Home.cordis", "---\nimport Card from \"../components/Card.cordis\";\n---\n<main><Card /></main>").unwrap();

  let (reloaded, affected) = cache.reload_source("components/Badge.cordis", "<b>{label}</b>").unwrap();
  assert_eq!(reloaded.status, CacheStatus::Compiled);
  assert!(affected.contains(&leaf.id));
  assert!(affected.contains(&mid.id));
  assert!(affected.contains(&page.id));
  assert!(cache.get_by_path("components/Badge.cordis").is_some());
  assert!(cache.get_by_path("components/Card.cordis").is_none());
  assert!(cache.get_by_path("pages/Home.cordis").is_none());
  assert!(cache.ledger().verify().is_ok());

  // Manual dependency graph invalidation.
  let p1 = cache.compile_and_insert("manual/a.cordis", "<p>a</p>").unwrap();
  let p2 = cache.compile_and_insert("manual/b.cordis", "<p>b</p>").unwrap();
  cache.add_dependency(p2.id, p1.id);
  let evicted = cache.invalidate_path("manual/a.cordis");
  assert_eq!(evicted, vec![p1.id, p2.id]);
  assert!(cache.get_by_id(p1.id).is_none());
  assert!(cache.get_by_id(p2.id).is_none());
}

#[tokio::test]
async fn async_slots_streaming_and_document_csp_nonce() {
  let tpl = TemplateCompiler::new().compile("<main><slot name=\"feed\">Loading...</slot></main>").unwrap();
  let ctx = RenderContext::new().with_options(RenderOptions { nonce: Some("nonce-123".into()), ..RenderOptions::default() }).with_async_slot("feed", || async { Ok("<p>Streamed</p>".to_owned()) });

  // Sync render rejects async slots.
  assert!(matches!(render_to_string(&tpl, &HashMap::new(), &ctx), Err(TemplateError::Render(_))));

  let full = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap();
  assert!(full.contains("<p>Streamed</p>"));

  let chunks: Vec<String> = render_stream(&tpl, &HashMap::new(), &ctx).unwrap().map(Result::unwrap).collect().await;
  let joined = chunks.concat();
  assert!(joined.contains("Loading...") && joined.contains("nonce=\"nonce-123\"") && joined.contains("<p>Streamed</p>"));

  let page = PageInfo::new("/", "Home");
  let doc_chunks: Vec<String> = render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &ctx, "en", &page, &RenderHead::new()).await.unwrap().map(Result::unwrap).collect().await;
  let doc = doc_chunks.concat();
  assert!(doc.to_ascii_lowercase().starts_with("<!doctype html>") && doc.contains("<title>Home</title>") && doc.contains("<p>Streamed</p>"));
}

#[tokio::test]
async fn template_service_and_callable_component_work_end_to_end() {
  let svc = TemplateService::new();
  svc.register_host_fn("greet", |args| Ok(TemplateValue::from(format!("Hello, {}", args.first().map(ToString::to_string).unwrap_or_default()))));
  svc.register_template("blog/post.cordis", "<article>{greet(author)}</article>").unwrap();
  let resp = svc.render("blog/post.cordis", &HashMap::from([("author".into(), TemplateValue::from("Grace"))])).unwrap();
  assert_eq!(resp.html, "<article>Hello, Grace</article>");

  let app = cordis_core::Context::new();
  let fiber = app.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();
  let provided = app.get_service::<TemplateService>().unwrap();
  provided.register_template("ns/hello.cordis", "<p>{name}</p>").unwrap();
  let req = TemplateRequest { path: "ns/hello.cordis".into(), props: HashMap::from([("name".into(), TemplateValue::from("Ada"))]) };
  assert_eq!(provided.call(req).unwrap().html, "<p>Ada</p>");
}

#[tokio::test]
async fn template_service_blocks_cross_namespace_path_traversal() {
  use cordis_template::TemplateInterceptMeta;

  let app = cordis_core::Context::new();
  let fiber = app.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();

  let root_svc = app.get_service::<TemplateService>().unwrap();
  root_svc.register_template("tenant_a/home.cordis", "<p>tenant-a-home</p>").unwrap();
  root_svc.register_template("tenant_a/sub/page.cordis", "<p>tenant-a-sub</p>").unwrap();
  root_svc.register_template("tenant_b/secret.cordis", "<p>tenant-b-secret</p>").unwrap();
  root_svc.register_template("/tenant_b/secret.cordis", "<p>abs-secret</p>").unwrap();

  let scoped_ctx = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let scoped_svc = scoped_ctx.get_service::<TemplateService>().unwrap();

  // Legitimate namespace-scoped lookups succeed.
  for (ok_path, expected) in [("home.cordis", "<p>tenant-a-home</p>"), ("./home.cordis", "<p>tenant-a-home</p>"), ("sub/page.cordis", "<p>tenant-a-sub</p>")] {
    let resp = scoped_svc.call(TemplateRequest { path: ok_path.into(), props: HashMap::new() }).unwrap();
    assert_eq!(resp.html, expected, "expected legitimate path `{ok_path}` to render");
  }

  // Cross-namespace traversal, leading slash, backslash, empty, and dot-only paths are blocked.
  for bad_path in
    ["../tenant_b/secret.cordis", "sub/../../tenant_b/secret.cordis", "/tenant_b/secret.cordis", "/home.cordis", "\\tenant_b\\secret.cordis", "..\\tenant_b\\secret.cordis", "..", ".", ""]
  {
    let err = scoped_svc.call(TemplateRequest { path: bad_path.into(), props: HashMap::new() }).unwrap_err();
    assert!(matches!(err, TemplateError::Cache(_)), "expected Cache error blocking `{bad_path}`, got {err:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_identifies_template_paths() {
  use std::path::Path;
  assert!(cordis_template::is_template_path(Path::new("pages/index.cordis")));
  assert!(cordis_template::is_template_path(Path::new("pages/index.astro")));
  assert!(!cordis_template::is_template_path(Path::new("pages/style.css")));
}

#[test]
fn cache_eviction_path_normalization_and_compile_error_non_leak() {
  let mut cache = TemplateCache::new();

  // Path normalization across all cache operations.
  let a = cache.compile_and_insert("./pages/../pages/./home.cordis", "<p>v1</p>").unwrap();
  assert!(cache.get_by_path("pages/home.cordis").is_some());
  assert!(cache.get_by_path("./pages/home.cordis").is_some());
  let unchanged = cache.compile_and_insert("pages/home.cordis", "<p>v1</p>").unwrap();
  assert_eq!(unchanged.status, CacheStatus::Unchanged);
  assert_eq!(unchanged.id, a.id);

  let (reloaded, _) = cache.reload_source("./pages/./home.cordis", "<p>v2</p>").unwrap();
  assert_eq!(reloaded.id, a.id);
  let inv = cache.invalidate_path("pages/../pages/home.cordis");
  assert_eq!(inv, vec![a.id]);
  assert!(cache.get_by_path("pages/home.cordis").is_none());

  // Compile errors do not leak orphan entries into path_to_id/entries.
  assert!(cache.compile_and_insert("broken.cordis", "<p>{unclosed</p>").is_err());
  assert!(cache.get_by_path("broken.cordis").is_none());
  assert!(cache.invalidate_path("broken.cordis").is_empty());
  assert!(cache.remove_path("broken.cordis").is_empty());

  // Bounded eviction on TemplateService removes oldest templates when capacity is exceeded.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 2, ..TemplateConfig::default() });
  svc.register_template("./components/BadgeV1.cordis", "<span>v1</span>").unwrap();
  svc.register_template("components/BadgeV2.cordis", "<span>v2</span>").unwrap();
  assert!(svc.get_by_path("components/BadgeV1.cordis").is_some());
  assert!(svc.get_by_path("components/BadgeV2.cordis").is_some());

  svc.register_template("p1.cordis", "<p>1</p>").unwrap();
  svc.register_template("p2.cordis", "<p>2</p>").unwrap();
  assert!(svc.get_by_path("components/BadgeV1.cordis").is_none());
  assert!(svc.get_by_path("components/BadgeV2.cordis").is_none());
  assert!(svc.get_by_path("p1.cordis").is_some());
  assert!(svc.get_by_path("p2.cordis").is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_invalidates_normalized_absolute_and_relative_paths() {
  use cordis_fs::{Fs, WatchOptions};
  use cordis_template::TemplateWatcher;
  use std::path::{Path, PathBuf};
  use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, Ordering},
  };
  use std::time::{Duration, SystemTime, UNIX_EPOCH};
  use tokio::sync::{Notify, oneshot};

  struct TempDirGuard(PathBuf);
  impl TempDirGuard {
    fn new(prefix: &str) -> Self {
      static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
      let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
      let path = std::env::temp_dir().join(format!("{prefix}-{}-{}-{nonce}", std::process::id(), NEXT_DIR.fetch_add(1, Ordering::Relaxed)));
      std::fs::create_dir_all(&path).unwrap();
      Self(path)
    }

    fn path(&self) -> &Path {
      &self.0
    }
  }
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  let dir = TempDirGuard::new("cordis-tpl-watch");
  let sub = dir.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  let file_rel = sub.join("page.cordis");
  std::fs::write(&file_rel, "<p>v1</p>").unwrap();

  let canonical_dir = std::fs::canonicalize(dir.path()).unwrap();
  let canonical_file = canonical_dir.join("sub/page.cordis");

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    // Register both relative (to watch root) and normalized absolute entries.
    c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
    c.compile_and_insert(&canonical_file, "<p>abs</p>").unwrap();
  }

  let events = Arc::new(Mutex::new(Vec::new()));
  let ev_sink = Arc::clone(&events);
  let inv_notify = Arc::new(Notify::new());
  let inv_notify_cb = Arc::clone(&inv_notify);
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let watch_url = url::Url::from_directory_path(&canonical_dir).unwrap();

  // Exercise TemplateWatcher::watch constructor as well as deterministic attach + on_ready.
  TemplateWatcher::watch(&fs, watch_url.clone(), Arc::clone(&cache), Some(10), None).unwrap().dispose();

  let fs_watcher = fs.watch(watch_url, WatchOptions { filter: None, debounce_ms: Some(10) }).unwrap();
  let (ready_tx, ready_rx) = oneshot::channel::<()>();
  let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
  let _ready_unsub = fs_watcher.on_ready(move || {
    if let Some(tx) = ready_cell.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });
  let watcher = TemplateWatcher::attach(
    fs_watcher,
    Arc::clone(&cache),
    Some(Arc::new(move |inv| {
      ev_sink.lock().unwrap().push(inv);
      inv_notify_cb.notify_one();
    })),
  );
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("timed out waiting for template watcher readiness").expect("watcher ready channel closed");

  let wait_for_eviction = |reason: &'static str| {
    let cache = Arc::clone(&cache);
    let canonical_file = canonical_file.clone();
    let inv_notify = Arc::clone(&inv_notify);
    async move {
      tokio::time::timeout(Duration::from_secs(5), async {
        loop {
          let rel_gone = cache.read().unwrap().get_by_path("sub/page.cordis").is_none();
          let abs_gone = cache.read().unwrap().get_by_path(&canonical_file).is_none();
          if rel_gone && abs_gone {
            break;
          }
          inv_notify.notified().await;
        }
      })
      .await
      .unwrap_or_else(|_| panic!("timed out waiting for template cache invalidation ({reason})"));
    }
  };

  std::fs::write(&canonical_file, "<p>v2</p>").unwrap();
  wait_for_eviction("modify").await;

  assert!(cache.read().unwrap().get_by_path("sub/page.cordis").is_none(), "relative cached entry should be invalidated");
  assert!(cache.read().unwrap().get_by_path(&canonical_file).is_none(), "absolute cached entry should be invalidated");
  assert!(!events.lock().unwrap().is_empty());

  // Re-insert and verify RemoveDir removes both relative and absolute entries under the removed subdirectory.
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("sub/page.cordis", "<p>rel2</p>").unwrap();
    c.compile_and_insert(&canonical_file, "<p>abs2</p>").unwrap();
  }
  std::fs::remove_dir_all(&sub).unwrap();
  wait_for_eviction("remove_dir").await;
  assert!(cache.read().unwrap().get_by_path("sub/page.cordis").is_none(), "relative cached entry should be removed on RemoveDir");
  assert!(cache.read().unwrap().get_by_path(&canonical_file).is_none(), "absolute cached entry should be removed on RemoveDir");

  watcher.dispose();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_route_helpers_mount_buffered_and_streaming_routes() {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route, template_component_with_config};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  let cfg = TemplateConfig { render_options: RenderOptions::new().with_nonce("srv-nonce"), ..TemplateConfig::default() };
  cfg.render_options.response.set_status(418);
  cfg.render_options.response.insert_header("x-leaked", "from-config");

  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  fiber.await_active().await.unwrap();

  let svc = ctx.get_service::<TemplateService>().unwrap();
  svc.register_template("home.cordis", "<h1>{title}</h1>").unwrap();

  let counter = Arc::new(AtomicUsize::new(0));
  let counter_stream = Arc::clone(&counter);
  let _r1 = mount_template_route(&ctx, "/home", "home.cordis", |_| HashMap::from([("title".into(), TemplateValue::from("Buffered"))])).unwrap();
  let _r2 = mount_template_stream_route(&ctx, "/stream", "home.cordis", move |_| {
    let n = counter_stream.fetch_add(1, Ordering::SeqCst) + 1;
    HashMap::from([("title".into(), TemplateValue::from(format!("Streamed-{n}")))])
  })
  .unwrap();

  // Dispatch buffered route via Server::inject.
  let buffered_resp = server.inject(Request::new("GET", "/home", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(buffered_resp.status, 200);
  assert_eq!(buffered_resp.headers.get("x-leaked"), None);
  let FinalizedBody::Bytes(buffered_bytes) = buffered_resp.body else {
    panic!("expected buffered bytes body");
  };
  assert_eq!(std::str::from_utf8(&buffered_bytes).unwrap(), "<h1>Buffered</h1>");

  // Dispatch multiple streaming requests and verify ResponseMeta neither leaks nor seals across requests.
  for expected in ["<h1>Streamed-1</h1>", "<h1>Streamed-2</h1>"] {
    let resp = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get("x-leaked"), None);
    let FinalizedBody::Stream { stream, .. } = resp.body else {
      panic!("expected streaming body");
    };
    let mut s = stream.into_inner().unwrap();
    let mut body = Vec::new();
    while let Some(chunk) = s.next().await {
      body.extend_from_slice(&chunk.expect("stream chunk ok"));
    }
    assert_eq!(std::str::from_utf8(&body).unwrap(), expected);

    // Subsequent render_context() must still have a fresh, unsealed ResponseMeta while preserving config nonce.
    let rc = svc.render_context();
    assert_eq!(rc.options.nonce.as_deref(), Some("srv-nonce"));
    assert!(!rc.options.response.is_sealed());
    assert_eq!(rc.options.response.status(), None);
    assert!(rc.options.response.headers().is_empty());
    assert!(rc.options.response.set_status(201));
    assert!(rc.options.response.insert_header("x-req-only", "isolated"));
    rc.options.response.seal();
  }

  let next_rc = svc.render_context();
  assert!(!next_rc.options.response.is_sealed());
  assert_eq!(next_rc.options.response.status(), None);
  assert!(next_rc.options.response.headers().is_empty());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn template_service_renders_imported_child_and_nested_components() {
  let svc = TemplateService::new();
  svc.register_template("components/Badge.cordis", "<span class=\"badge\">{label}</span>").unwrap();
  svc.register_template("components/AltBadge.cordis", "<em class=\"alt\">{label}</em>").unwrap();
  svc
    .register_template(
      "components/Card.cordis",
      "---\nimport Badge from \"./Badge.cordis\";\n---\n<article><header><slot name=\"header\"><h2>{title}</h2></slot><Badge label={tag} /></header><div class=\"body\"><slot>empty</slot></div></article>",
    )
    .unwrap();
  svc
    .register_template(
      "pages/Home.cordis",
      "---\nimport Card from \"../components/Card.cordis\";\nimport Badge from \"../components/AltBadge.cordis\";\n---\n<main><Badge label=\"top\" /><Card title={heading} tag=\"new\"><p>Hello {user}</p></Card></main>",
    )
    .unwrap();

  let props = HashMap::from([("heading".into(), TemplateValue::from("News")), ("user".into(), TemplateValue::from("Ada"))]);
  let expected = "<main><em class=\"alt\">top</em><article><header><h2>News</h2><span class=\"badge\">new</span></header><div class=\"body\"><p>Hello Ada</p></div></article></main>";

  // Buffered TemplateService::render resolves nested & shadowed relative imports cleanly.
  let resp = svc.render("pages/Home.cordis", &props).unwrap();
  assert_eq!(resp.html, expected);

  // Streaming TemplateService::render_stream produces identical HTML.
  let streamed = svc.render_stream("pages/Home.cordis", &props).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(streamed, expected);

  // TemplateService::render_context() + render_to_string also resolves cached components.
  let tpl = svc.get_by_path("pages/Home.cordis").unwrap();
  assert_eq!(render_to_string(&tpl, &props, &svc.render_context()).unwrap(), expected);

  // Reloading a leaf component invalidates dependents; re-registering renders updated child markup.
  {
    let cache_lock = svc.cache();
    let mut cache = cache_lock.write().unwrap();
    let (_, affected) = cache.reload_source("components/Badge.cordis", "<strong class=\"badge\">{label}</strong>").unwrap();
    assert!(affected.len() >= 3);
  }
  assert!(matches!(svc.render("pages/Home.cordis", &props), Err(TemplateError::Cache(_))));
  svc.register_template("components/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<article><Badge label={tag} /><slot /></article>").unwrap();
  svc.register_template("pages/Home.cordis", "---\nimport Card from \"../components/Card.cordis\";\n---\n<Card tag=\"v2\"><b>{user}</b></Card>").unwrap();
  assert_eq!(svc.render("pages/Home.cordis", &props).unwrap().html, "<article><strong class=\"badge\">v2</strong><b>Ada</b></article>");

  // Missing imported component fails with a Render error.
  svc.register_template("pages/Missing.cordis", "---\nimport Ghost from \"../components/Ghost.cordis\";\n---\n<Ghost />").unwrap();
  let missing_err = svc.render("pages/Missing.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(missing_err, TemplateError::Render(ref m) if m.contains("Ghost")), "expected missing component error, got {missing_err:?}");

  // Child component cannot accidentally access an unimported parent component.
  svc.register_template("components/UnimportedCaller.cordis", "<Badge label=\"leak\" />").unwrap();
  svc
    .register_template(
      "pages/NoLeak.cordis", "---\nimport Badge from \"../components/Badge.cordis\";\nimport UnimportedCaller from \"../components/UnimportedCaller.cordis\";\n---\n<UnimportedCaller />",
    )
    .unwrap();
  let leak_err = svc.render("pages/NoLeak.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(leak_err, TemplateError::Render(ref m) if m.contains("Badge")), "expected unimported child error, got {leak_err:?}");

  // Cyclic imports (A -> B -> A) do not hang graph collection and fail cleanly at max_component_depth.
  svc.register_template("cycle/A.cordis", "---\nimport B from \"./B.cordis\";\n---\n<div><B /></div>").unwrap();
  svc.register_template("cycle/B.cordis", "---\nimport A from \"./A.cordis\";\n---\n<span><A /></span>").unwrap();
  let cycle_err = svc.render("cycle/A.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(cycle_err, TemplateError::Render(ref m) if m.contains("nesting depth")), "expected depth error for cycle, got {cycle_err:?}");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_routes_render_templates_with_nested_child_components() {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route};

  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let fiber = ctx.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();

  let svc = ctx.get_service::<TemplateService>().unwrap();
  svc.register_template("components/Tag.cordis", "<span>[{text}]</span>").unwrap();
  svc.register_template("components/Panel.cordis", "---\nimport Tag from \"./Tag.cordis\";\n---\n<section><h1>{title}</h1><Tag text={badge} /><slot /></section>").unwrap();
  svc.register_template("pages/Dash.cordis", "---\nimport Panel from \"../components/Panel.cordis\";\n---\n<Panel title={title} badge=\"live\"><p>Hi {who}</p></Panel>").unwrap();

  let _r1 = mount_template_route(&ctx, "/dash", "pages/Dash.cordis", |_| HashMap::from([("title".into(), TemplateValue::from("Buffered")), ("who".into(), TemplateValue::from("Grace"))])).unwrap();
  let _r2 =
    mount_template_stream_route(&ctx, "/dash-stream", "pages/Dash.cordis", |_| HashMap::from([("title".into(), TemplateValue::from("Streamed")), ("who".into(), TemplateValue::from("Ada"))])).unwrap();

  let buffered = server.inject(Request::new("GET", "/dash", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(buffered.status, 200);
  let FinalizedBody::Bytes(bytes) = buffered.body else {
    panic!("expected buffered bytes body");
  };
  assert_eq!(std::str::from_utf8(&bytes).unwrap(), "<section><h1>Buffered</h1><span>[live]</span><p>Hi Grace</p></section>");

  let streamed = server.inject(Request::new("GET", "/dash-stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(streamed.status, 200);
  let FinalizedBody::Stream { stream, .. } = streamed.body else {
    panic!("expected streaming body");
  };
  let mut s = stream.into_inner().unwrap();
  let mut body = Vec::new();
  while let Some(chunk) = s.next().await {
    body.extend_from_slice(&chunk.expect("stream chunk ok"));
  }
  assert_eq!(std::str::from_utf8(&body).unwrap(), "<section><h1>Streamed</h1><span>[live]</span><p>Hi Ada</p></section>");

  ctx.fiber().dispose().await.unwrap();
}
