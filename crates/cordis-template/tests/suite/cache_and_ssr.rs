use std::collections::HashMap;

use cordis_ssr::{PageInfo, RenderHead, RenderOptions};
use cordis_template::{
  CacheStatus, DEFAULT_MAX_ARTIFACTS, RenderContext, TemplateCache, TemplateConfig, TemplateError, TemplateInterceptMeta, TemplateRequest, TemplateService, TemplateValue, render_stream,
  render_to_string, render_to_string_async, render_via_ssr_document_stream_async,
};

use crate::{collect_stream, compile, props, start_template_service};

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
  assert!(hashes[..5].iter().all(|h| cache.get_by_hash(h).is_none()));
  assert!(hashes[5..].iter().all(|h| cache.get_by_hash(h).is_some()));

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
  assert!(affected.contains(&leaf.id) && affected.contains(&mid.id) && affected.contains(&page.id));
  assert!(cache.get_by_path("components/Badge.cordis").is_some());
  assert!(cache.get_by_path("components/Card.cordis").is_none());
  assert!(cache.get_by_path("pages/Home.cordis").is_none());
  assert!(cache.ledger().verify().is_ok());

  // Manual dependency graph invalidation.
  let p1 = cache.compile_and_insert("manual/a.cordis", "<p>a</p>").unwrap();
  let p2 = cache.compile_and_insert("manual/b.cordis", "<p>b</p>").unwrap();
  cache.add_dependency(p2.id, p1.id);
  assert_eq!(cache.invalidate_path("manual/a.cordis"), vec![p1.id, p2.id]);
  assert!(cache.get_by_id(p1.id).is_none() && cache.get_by_id(p2.id).is_none());
}

#[tokio::test]
async fn async_slots_streaming_and_document_csp_nonce() {
  let tpl = compile("<main><slot name=\"feed\">Loading...</slot></main>");
  let ctx = RenderContext::new().with_options(RenderOptions { nonce: Some("nonce-123".into()), ..RenderOptions::default() }).with_async_slot("feed", || async { Ok("<p>Streamed</p>".to_owned()) });

  // Sync render rejects async slots.
  assert!(matches!(render_to_string(&tpl, &HashMap::new(), &ctx), Err(TemplateError::Render(_))));

  let full = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap();
  assert!(full.contains("<p>Streamed</p>"));

  let joined = collect_stream(render_stream(&tpl, &HashMap::new(), &ctx).unwrap()).await;
  assert!(joined.contains("Loading...") && joined.contains("nonce=\"nonce-123\"") && joined.contains("<p>Streamed</p>"));

  let page = PageInfo::new("/", "Home");
  let doc = collect_stream(render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &ctx, "en", &page, &RenderHead::new()).await.unwrap()).await;
  assert!(doc.to_ascii_lowercase().starts_with("<!doctype html>") && doc.contains("<title>Home</title>") && doc.contains("<p>Streamed</p>"));
}

#[tokio::test]
async fn template_service_and_callable_component_work_end_to_end() {
  let svc = TemplateService::new();
  svc.register_host_fn("greet", |args| Ok(TemplateValue::from(format!("Hello, {}", args.first().map(ToString::to_string).unwrap_or_default()))));
  svc.register_template("blog/post.cordis", "<article>{greet(author)}</article>").unwrap();
  let resp = svc.render("blog/post.cordis", &props([("author", TemplateValue::from("Grace"))])).unwrap();
  assert_eq!(resp.html, "<article>Hello, Grace</article>");

  let (_app, provided) = start_template_service().await;
  provided.register_template("ns/hello.cordis", "<p>{name}</p>").unwrap();
  let req = TemplateRequest { path: "ns/hello.cordis".into(), props: props([("name", TemplateValue::from("Ada"))]) };
  assert_eq!(provided.call(req).unwrap().html, "<p>Ada</p>");
}

#[tokio::test]
async fn template_service_blocks_cross_namespace_path_traversal() {
  let (app, root_svc) = start_template_service().await;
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
  assert_eq!(cache.invalidate_path("pages/../pages/home.cordis"), vec![a.id]);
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
  assert!(svc.get_by_path("components/BadgeV1.cordis").is_some() && svc.get_by_path("components/BadgeV2.cordis").is_some());

  svc.register_template("p1.cordis", "<p>1</p>").unwrap();
  svc.register_template("p2.cordis", "<p>2</p>").unwrap();
  assert!(svc.get_by_path("components/BadgeV1.cordis").is_none() && svc.get_by_path("components/BadgeV2.cordis").is_none());
  assert!(svc.get_by_path("p1.cordis").is_some() && svc.get_by_path("p2.cordis").is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_invalidates_normalized_absolute_and_relative_paths() {
  use std::sync::{Arc, Mutex, RwLock};
  use std::time::Duration;

  use cordis_fs::Fs;
  use cordis_template::TemplateWatcher;
  use tokio::sync::Notify;

  use crate::{TempDirGuard, attach_ready_watcher};

  let dir = TempDirGuard::new("cordis-tpl-watch");
  let sub = dir.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::write(sub.join("page.cordis"), "<p>v1</p>").unwrap();

  let canonical_dir = std::fs::canonicalize(dir.path()).unwrap();
  let canonical_file = canonical_dir.join("sub/page.cordis");

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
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

  let watcher = attach_ready_watcher(
    &fs,
    watch_url,
    Arc::clone(&cache),
    Arc::new(move |inv| {
      ev_sink.lock().unwrap().push(inv);
      inv_notify_cb.notify_one();
    }),
    "template watcher",
  )
  .await;

  let wait_for_eviction = |reason: &'static str| {
    let cache = Arc::clone(&cache);
    let canonical_file = canonical_file.clone();
    let inv_notify = Arc::clone(&inv_notify);
    async move {
      tokio::time::timeout(Duration::from_secs(5), async {
        loop {
          let notified = inv_notify.notified();
          tokio::pin!(notified);
          notified.as_mut().enable();
          let gone = {
            let c = cache.read().unwrap();
            c.get_by_path("sub/page.cordis").is_none() && c.get_by_path(&canonical_file).is_none()
          };
          if gone {
            break;
          }
          notified.await;
        }
      })
      .await
      .unwrap_or_else(|_| panic!("timed out waiting for template cache invalidation ({reason})"));
    }
  };

  std::fs::write(&canonical_file, "<p>v2</p>").unwrap();
  wait_for_eviction("modify").await;
  assert!(!events.lock().unwrap().is_empty());

  // Re-insert and verify RemoveDir removes both relative and absolute entries under the removed subdirectory.
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("sub/page.cordis", "<p>rel2</p>").unwrap();
    c.compile_and_insert(&canonical_file, "<p>abs2</p>").unwrap();
  }
  std::fs::remove_dir_all(&sub).unwrap();
  wait_for_eviction("remove_dir").await;

  watcher.dispose();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_route_helpers_mount_buffered_and_streaming_routes() {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  use cordis_template::{mount_template_route, mount_template_stream_route};

  use crate::{extract_csp_nonce, inject_bytes, inject_stream, start_server_with_templates};

  let cfg = TemplateConfig { render_options: RenderOptions::new().with_nonce("srv-nonce"), ..TemplateConfig::default() };
  cfg.render_options.response.set_status(418);
  cfg.render_options.response.insert_header("x-leaked", "from-config");

  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_template("home.cordis", "<h1>{title}</h1>").unwrap();

  let counter = Arc::new(AtomicUsize::new(0));
  let counter_stream = Arc::clone(&counter);
  let _r1 = mount_template_route(&ctx, "/home", "home.cordis", |_| props([("title", TemplateValue::from("Buffered"))])).unwrap();
  let _r2 = mount_template_stream_route(&ctx, "/stream", "home.cordis", move |_| {
    let n = counter_stream.fetch_add(1, Ordering::SeqCst) + 1;
    props([("title", TemplateValue::from(format!("Streamed-{n}")))])
  })
  .unwrap();

  let (status, headers, body) = inject_bytes(&server, "/home").await;
  assert_eq!(status, 200);
  assert_eq!(headers.get("x-leaked"), None);
  assert_eq!(body, "<h1>Buffered</h1>");

  let mut seen_nonces = Vec::new();
  // Dispatch multiple streaming requests and verify ResponseMeta neither leaks nor seals across requests,
  // while nonces rotate fresh per request instead of reusing static "srv-nonce".
  for expected in ["<h1>Streamed-1</h1>", "<h1>Streamed-2</h1>"] {
    let (status, headers, body) = inject_stream(&server, "/stream").await;
    assert_eq!(status, 200);
    assert_eq!(headers.get("x-leaked"), None);
    let csp = headers.get("content-security-policy").expect("streaming route must emit CSP header");
    let header_nonce = extract_csp_nonce(&csp);
    assert_ne!(header_nonce, "srv-nonce");
    seen_nonces.push(header_nonce.clone());
    assert_eq!(body, expected);

    // Subsequent render_context() must have a fresh, unsealed ResponseMeta and a rotated per-request nonce.
    let rc = svc.render_context();
    let rc_nonce = rc.options.nonce.as_deref().expect("rotated nonce");
    assert_ne!(rc_nonce, "srv-nonce");
    assert_ne!(rc_nonce, header_nonce);
    assert!(!rc.options.response.is_sealed());
    assert_eq!(rc.options.response.status(), None);
    assert!(rc.options.response.headers().is_empty());
    assert!(rc.options.response.set_status(201));
    assert!(rc.options.response.insert_header("x-req-only", "isolated"));
    rc.options.response.seal();
  }
  assert_ne!(seen_nonces[0], seen_nonces[1]);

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

  let p = props([("heading", TemplateValue::from("News")), ("user", TemplateValue::from("Ada"))]);
  let expected = "<main><em class=\"alt\">top</em><article><header><h2>News</h2><span class=\"badge\">new</span></header><div class=\"body\"><p>Hello Ada</p></div></article></main>";

  // Buffered, streaming, and render_context() paths resolve nested & shadowed relative imports cleanly.
  assert_eq!(svc.render("pages/Home.cordis", &p).unwrap().html, expected);
  assert_eq!(collect_stream(svc.render_stream("pages/Home.cordis", &p).unwrap()).await, expected);
  assert_eq!(render_to_string(&svc.get_by_path("pages/Home.cordis").unwrap(), &p, &svc.render_context()).unwrap(), expected);

  // Reloading a leaf component invalidates dependents; re-registering renders updated child markup.
  {
    let cache_lock = svc.cache();
    let mut cache = cache_lock.write().unwrap();
    let (_, affected) = cache.reload_source("components/Badge.cordis", "<strong class=\"badge\">{label}</strong>").unwrap();
    assert!(affected.len() >= 3);
  }
  assert!(matches!(svc.render("pages/Home.cordis", &p), Err(TemplateError::Cache(_))));
  svc.register_template("components/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<article><Badge label={tag} /><slot /></article>").unwrap();
  svc.register_template("pages/Home.cordis", "---\nimport Card from \"../components/Card.cordis\";\n---\n<Card tag=\"v2\"><b>{user}</b></Card>").unwrap();
  assert_eq!(svc.render("pages/Home.cordis", &p).unwrap().html, "<article><strong class=\"badge\">v2</strong><b>Ada</b></article>");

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
  use cordis_template::{mount_template_route, mount_template_stream_route};

  use crate::{inject_bytes, inject_stream, start_server_with_templates};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("components/Tag.cordis", "<span>[{text}]</span>").unwrap();
  svc.register_template("components/Panel.cordis", "---\nimport Tag from \"./Tag.cordis\";\n---\n<section><h1>{title}</h1><Tag text={badge} /><slot /></section>").unwrap();
  svc.register_template("pages/Dash.cordis", "---\nimport Panel from \"../components/Panel.cordis\";\n---\n<Panel title={title} badge=\"live\"><p>Hi {who}</p></Panel>").unwrap();

  let _r1 = mount_template_route(&ctx, "/dash", "pages/Dash.cordis", |_| props([("title", TemplateValue::from("Buffered")), ("who", TemplateValue::from("Grace"))])).unwrap();
  let _r2 = mount_template_stream_route(&ctx, "/dash-stream", "pages/Dash.cordis", |_| props([("title", TemplateValue::from("Streamed")), ("who", TemplateValue::from("Ada"))])).unwrap();

  let (status, _, body) = inject_bytes(&server, "/dash").await;
  assert_eq!(status, 200);
  assert_eq!(body, "<section><h1>Buffered</h1><span>[live]</span><p>Hi Grace</p></section>");

  let (status, _, body) = inject_stream(&server, "/dash-stream").await;
  assert_eq!(status, 200);
  assert_eq!(body, "<section><h1>Streamed</h1><span>[live]</span><p>Hi Ada</p></section>");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cached_component_graph_reuses_arc_in_steady_state_and_invalidates_on_mutations() {
  use std::sync::Arc;

  let svc = TemplateService::new();
  svc.register_template("components/Chip.cordis", "<i>{label}</i>").unwrap();
  svc.register_template("components/Panel.cordis", "---\nimport Chip from \"./Chip.cordis\";\n---\n<div><Chip label={tag} /><slot /></div>").unwrap();
  svc.register_template("pages/App.cordis", "---\nimport Panel from \"../components/Panel.cordis\";\n---\n<main><Panel tag={tag}>{body}</Panel></main>").unwrap();
  svc.register_template("pages/Standalone.cordis", "<p>{body}</p>").unwrap();

  let p = props([("tag", TemplateValue::from("v1")), ("body", TemplateValue::from("hi"))]);

  // Steady-state cached graph reuse across repeated buffered, streaming, and render_context calls.
  let rc1 = svc.render_context_for("pages/App.cordis");
  let rc2 = svc.render_context_for("pages/App.cordis");
  assert!(Arc::ptr_eq(&rc1.components, &rc2.components), "steady-state render_context_for should reuse cached Arc<ComponentLibrary>");

  let all1 = svc.render_context();
  let all2 = svc.render_context();
  assert!(Arc::ptr_eq(&all1.components, &all2.components), "steady-state render_context should reuse cached Arc<ComponentLibrary>");

  let standalone_rc1 = svc.render_context_for("pages/Standalone.cordis");
  for _ in 0..5 {
    assert_eq!(svc.render("pages/App.cordis", &p).unwrap().html, "<main><div><i>v1</i>hi</div></main>");
    assert_eq!(collect_stream(svc.render_stream("pages/App.cordis", &p).unwrap()).await, "<main><div><i>v1</i>hi</div></main>");
  }

  // Updating a transitive component via register_template invalidates App's graph but preserves unrelated Standalone.
  svc.register_template("components/Chip.cordis", "<b>{label}</b>").unwrap();
  let rc3 = svc.render_context_for("pages/App.cordis");
  assert!(!Arc::ptr_eq(&rc1.components, &rc3.components), "modifying transitive component must invalidate cached graph");
  let standalone_rc2 = svc.render_context_for("pages/Standalone.cordis");
  assert!(Arc::ptr_eq(&standalone_rc1.components, &standalone_rc2.components), "unrelated template graph should remain cached");
  assert_eq!(svc.render("pages/App.cordis", &p).unwrap().html, "<main><div><b>v1</b>hi</div></main>");
  assert_eq!(collect_stream(svc.render_stream("pages/App.cordis", &p).unwrap()).await, "<main><div><b>v1</b>hi</div></main>");

  // Adding a previously missing imported component invalidates its importer's cached graph.
  svc.register_template("pages/Late.cordis", "---\nimport LateChild from \"../components/LateChild.cordis\";\n---\n<LateChild />").unwrap();
  assert!(matches!(svc.render("pages/Late.cordis", &HashMap::new()), Err(TemplateError::Render(_))));
  svc.register_template("components/LateChild.cordis", "<span>arrived</span>").unwrap();
  assert_eq!(svc.render("pages/Late.cordis", &HashMap::new()).unwrap().html, "<span>arrived</span>");
  assert_eq!(collect_stream(svc.render_stream("pages/Late.cordis", &HashMap::new()).unwrap()).await, "<span>arrived</span>");

  // Reloading a transitive component invalidates dependents; re-registering renders updated markup.
  {
    let cache_lock = svc.cache();
    let mut cache = cache_lock.write().unwrap();
    let (_, affected) = cache.reload_source("components/Chip.cordis", "<em>{label}</em>").unwrap();
    assert!(affected.len() >= 3);
  }
  assert!(matches!(svc.render("pages/App.cordis", &p), Err(TemplateError::Cache(_))));
  svc.register_template("components/Panel.cordis", "---\nimport Chip from \"./Chip.cordis\";\n---\n<div><Chip label={tag} /><slot /></div>").unwrap();
  svc.register_template("pages/App.cordis", "---\nimport Panel from \"../components/Panel.cordis\";\n---\n<main><Panel tag={tag}>{body}</Panel></main>").unwrap();
  assert_eq!(svc.render("pages/App.cordis", &p).unwrap().html, "<main><div><em>v1</em>hi</div></main>");

  // Removing a transitive component invalidates its dependents so stale markup is never rendered.
  {
    let cache_lock = svc.cache();
    let mut cache = cache_lock.write().unwrap();
    assert!(!cache.remove_path("components/Chip.cordis").is_empty());
  }
  assert!(matches!(svc.render("pages/App.cordis", &p), Err(TemplateError::Cache(_))));

  // FIFO eviction of a transitive component invalidates dependent cached graphs.
  let bounded = TemplateService::with_config(TemplateConfig { max_artifacts: 3, ..TemplateConfig::default() });
  bounded.register_template("c/Leaf.cordis", "<span>leaf</span>").unwrap();
  bounded.register_template("c/Mid.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf /></div>").unwrap();
  bounded.register_template("p/Root.cordis", "---\nimport Mid from \"../c/Mid.cordis\";\n---\n<main><Mid /></main>").unwrap();
  assert_eq!(bounded.render("p/Root.cordis", &HashMap::new()).unwrap().html, "<main><div><span>leaf</span></div></main>");

  // Inserting a 4th artifact evicts c/Leaf.cordis (oldest). Root's cached graph must be invalidated.
  bounded.register_template("p/Other.cordis", "<p>other</p>").unwrap();
  assert!(bounded.get_by_path("c/Leaf.cordis").is_none());
  assert!(matches!(bounded.render("p/Root.cordis", &HashMap::new()), Err(TemplateError::Render(_))));
}

#[test]
fn cache_releases_prior_artifact_before_insert_and_prunes_transitive_stubs() {
  use std::collections::HashSet;

  // 1. Re-compiling the sole entry at max_artifacts = 1 keeps the path live with its new artifact.
  let mut cache1 = TemplateCache::new();
  cache1.set_max_artifacts(1);
  let v1 = cache1.compile_and_insert("a.cordis", "<p>v1</p>").unwrap();
  let v2 = cache1.compile_and_insert("a.cordis", "<p>v2</p>").unwrap();
  assert_eq!(cache1.artifact_count(), 1);
  assert!(cache1.get_by_hash(&v1.hash).is_none());
  assert_eq!(cache1.get_by_path("a.cordis").unwrap().hash, v2.hash);
  assert_eq!(cache1.get_by_id(v2.id).unwrap().hash, v2.hash);

  // 2. Re-compiling at max_artifacts = 2 releases the old artifact before inserting so unrelated live entries survive.
  let mut cache2 = TemplateCache::new();
  cache2.set_max_artifacts(2);
  let keep = cache2.compile_and_insert("keep.cordis", "<p>keep</p>").unwrap();
  cache2.compile_and_insert("a.cordis", "<p>v1</p>").unwrap();
  let a2 = cache2.compile_and_insert("a.cordis", "<p>v2</p>").unwrap();
  assert_eq!(cache2.artifact_count(), 2);
  assert_eq!(cache2.get_by_path("keep.cordis").unwrap().hash, keep.hash);
  assert_eq!(cache2.get_by_path("a.cordis").unwrap().hash, a2.hash);

  // 3. Transitive unhashed stub pruning detaches downstream rdeps and attaches new deps before pruning.
  let mut graph = TemplateCache::new();
  let a = graph.compile_and_insert("a.cordis", "<p>a</p>").unwrap().id;
  let b = graph.intern_path("b.cordis");
  let c = graph.intern_path("c.cordis");
  let d = graph.intern_path("d.cordis");
  graph.set_dependencies(a, HashSet::from([b]));
  graph.set_dependencies(b, HashSet::from([c]));
  graph.set_dependencies(c, HashSet::from([d]));

  // Switching a -> d directly prunes unhashed stubs b and c while keeping d alive.
  graph.set_dependencies(a, HashSet::from([d]));
  assert!(graph.invalidate_path("b.cordis").is_empty());
  assert!(graph.invalidate_path("c.cordis").is_empty());
  let inv_d = graph.invalidate_path("d.cordis");
  assert!(inv_d.contains(&d) && inv_d.contains(&a));

  // Clearing a's deps now prunes d as well.
  graph.set_dependencies(a, HashSet::new());
  assert!(graph.invalidate_path("d.cordis").is_empty());

  // Cycle involving an unhashed stub (a -> stub -> a) prunes stub without pruning a.
  let a_live = graph.compile_and_insert("a.cordis", "<p>a2</p>").unwrap().id;
  let stub = graph.intern_path("stub.cordis");
  graph.set_dependencies(a_live, HashSet::from([stub]));
  graph.set_dependencies(stub, HashSet::from([a_live]));
  graph.set_dependencies(a_live, HashSet::new());
  assert!(graph.invalidate_path("stub.cordis").is_empty());
  assert!(graph.get_by_id(a_live).is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn template_watcher_root_remove_dir_evicts_relative_keys_and_preserves_shared_watcher() {
  use std::sync::{Arc, RwLock};

  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  let root_url = url::Url::parse("file:///templates").unwrap();
  let file_url = url::Url::parse("file:///templates/page.cordis").unwrap();
  let shared = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));

  let cache1 = Arc::new(RwLock::new(TemplateCache::new()));
  let cache2 = Arc::new(RwLock::new(TemplateCache::new()));
  for cache in [&cache1, &cache2] {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("page.cordis", "<p>rel</p>").unwrap();
    c.compile_and_insert("sub/child.cordis", "<p>sub</p>").unwrap();
    c.compile_and_insert("/templates/page.cordis", "<p>abs</p>").unwrap();
    c.compile_and_insert("/other/outside.cordis", "<p>out</p>").unwrap();
  }

  let w1 = TemplateWatcher::attach(Arc::clone(&shared), Arc::clone(&cache1), None);
  let w2 = TemplateWatcher::attach(Arc::clone(&shared), Arc::clone(&cache2), None);

  // Disposing w1 unsubscribes w1 without disposing the shared Watcher.
  w1.dispose();
  assert!(!shared.is_closed());
  shared.emit_event(WatchEvent { url: file_url, kind: WatchEventKind::Modify });
  assert!(cache1.read().unwrap().get_by_path("page.cordis").is_some());
  assert!(cache2.read().unwrap().get_by_path("page.cordis").is_none());
  assert!(cache2.read().unwrap().get_by_path("/templates/page.cordis").is_none());

  // RemoveDir on the watched root evicts all relative keys and in-root absolute keys while preserving unrelated absolute keys.
  cache2.write().unwrap().compile_and_insert("page.cordis", "<p>rel2</p>").unwrap();
  cache2.write().unwrap().compile_and_insert("/templates/page.cordis", "<p>abs2</p>").unwrap();
  shared.emit_event(WatchEvent { url: root_url, kind: WatchEventKind::RemoveDir });
  {
    let c2 = cache2.read().unwrap();
    assert!(c2.get_by_path("page.cordis").is_none());
    assert!(c2.get_by_path("sub/child.cordis").is_none());
    assert!(c2.get_by_path("/templates/page.cordis").is_none());
    assert!(c2.get_by_path("/other/outside.cordis").is_some());
  }

  drop(w2);
  assert!(!shared.is_closed());
  shared.dispose();
}

#[tokio::test]
async fn root_slots_resolve_global_components_while_children_stay_strictly_scoped() {
  use std::sync::Arc;

  let svc = TemplateService::new();
  svc.register_template("components/GlobalBadge.cordis", "<span class=\"global\">{label}</span>").unwrap();
  svc.register_template("components/LocalBadge.cordis", "<span class=\"local\">{label}</span>").unwrap();
  svc.register_template("components/Inner.cordis", "<div class=\"inner\"><slot><GlobalBadge label=\"child-fb\" /></slot></div>").unwrap();
  svc.register_template("components/Outer.cordis", "---\nimport Inner from \"./Inner.cordis\";\n---\n<section><Inner><slot /></Inner></section>").unwrap();
  svc
    .register_template(
      "pages/ShadowSlotPage.cordis",
      "---\nimport Outer from \"../components/Outer.cordis\";\nimport GlobalBadge from \"../components/LocalBadge.cordis\";\n---\n<Outer><GlobalBadge label=\"shadowed\" /></Outer>",
    )
    .unwrap();
  svc.register_template("components/Importer.cordis", "---\nimport GlobalBadge from \"./GlobalBadge.cordis\";\n---\n<GlobalBadge label=\"reg\" />").unwrap();
  svc.register_template("pages/SlotPage.cordis", "---\nimport Outer from \"../components/Outer.cordis\";\n---\n<Outer><GlobalBadge label=\"from-root-slot\" /></Outer>").unwrap();
  svc.register_template("pages/ChildFallbackLeak.cordis", "---\nimport Inner from \"../components/Inner.cordis\";\n---\n<Inner />").unwrap();

  let slot_tpl = svc.get_by_path("pages/SlotPage.cordis").unwrap();
  let shadow_tpl = svc.get_by_path("pages/ShadowSlotPage.cordis").unwrap();
  let leak_tpl = svc.get_by_path("pages/ChildFallbackLeak.cordis").unwrap();

  // 1. render_context() resolves global components inside nested root slots.
  let all_rc = svc.render_context();
  assert_eq!(render_to_string(&slot_tpl, &HashMap::new(), &all_rc).unwrap(), "<section><div class=\"inner\"><span class=\"global\">from-root-slot</span></div></section>");
  assert_eq!(collect_stream(render_stream(&slot_tpl, &HashMap::new(), &all_rc).unwrap()).await, "<section><div class=\"inner\"><span class=\"global\">from-root-slot</span></div></section>");

  // 2. Explicit relative imports on the root still shadow global components inside root slots.
  assert_eq!(render_to_string(&shadow_tpl, &HashMap::new(), &all_rc).unwrap(), "<section><div class=\"inner\"><span class=\"local\">shadowed</span></div></section>");

  // 3. render_context_for() with an extra global component on ctx.components also resolves inside root slots.
  let mut scoped_rc = svc.render_context_for("pages/SlotPage.cordis");
  Arc::make_mut(&mut scoped_rc.components).insert("GlobalBadge".into(), svc.get_by_path("components/GlobalBadge.cordis").unwrap());
  assert_eq!(render_to_string(&slot_tpl, &HashMap::new(), &scoped_rc).unwrap(), "<section><div class=\"inner\"><span class=\"global\">from-root-slot</span></div></section>");

  // 4. Child component `<slot>` fallback does NOT leak global components when unimported by the child.
  let fb_err = render_to_string(&leak_tpl, &HashMap::new(), &all_rc).unwrap_err();
  assert!(matches!(fb_err, TemplateError::Render(ref m) if m.contains("GlobalBadge")), "expected unimported child slot fallback error, got {fb_err:?}");

  // 5. Unimported child component call still fails under render_context().
  svc.register_template("components/BadChild.cordis", "<GlobalBadge label=\"no\" />").unwrap();
  svc.register_template("pages/BadRoot.cordis", "---\nimport BadChild from \"../components/BadChild.cordis\";\n---\n<BadChild />").unwrap();
  let child_err = render_to_string(&svc.get_by_path("pages/BadRoot.cordis").unwrap(), &HashMap::new(), &svc.render_context()).unwrap_err();
  assert!(matches!(child_err, TemplateError::Render(ref m) if m.contains("GlobalBadge")), "expected unimported child error, got {child_err:?}");
}

#[test]
fn cache_evicts_cyclic_stubs_bounds_dedup_paths_protects_hot_entries_and_isolates_colliding_siblings() {
  // 1. Evicting a cyclic pair (A <-> B) clears outgoing deps unconditionally and leaves zero dead stubs.
  let mut cyc = TemplateCache::new();
  cyc.set_max_artifacts(2);
  cyc.compile_and_insert("cyc/A.cordis", "---\nimport B from \"./B.cordis\";\n---\n<div><B /></div>").unwrap();
  cyc.compile_and_insert("cyc/B.cordis", "---\nimport A from \"./A.cordis\";\n---\n<span><A /></span>").unwrap();
  cyc.compile_and_insert("cyc/C.cordis", "<p>c</p>").unwrap();
  cyc.compile_and_insert("cyc/D.cordis", "<p>d</p>").unwrap();
  assert!(cyc.get_by_path("cyc/A.cordis").is_none());
  assert!(cyc.get_by_path("cyc/B.cordis").is_none());
  assert!(cyc.invalidate_path("cyc/A.cordis").is_empty(), "evicted cyclic stub A must be fully pruned");
  assert!(cyc.invalidate_path("cyc/B.cordis").is_empty(), "evicted cyclic stub B must be fully pruned");

  // 2. Deduplicated paths are strictly bounded by max_artifacts, including at capacity 1 and on shrink.
  let mut dedup = TemplateCache::new();
  dedup.set_max_artifacts(3);
  for i in 0..8 {
    let out = dedup.compile_and_insert(format!("dup/p{i}.cordis"), "<p>same</p>").unwrap();
    assert_eq!(out.status, if i == 0 { CacheStatus::Compiled } else { CacheStatus::Deduplicated });
    assert_eq!(dedup.artifact_count(), 1);
  }
  assert_eq!(dedup.compile_count(), 1);
  for i in 0..5 {
    assert!(dedup.get_by_path(format!("dup/p{i}.cordis")).is_none(), "old dedup path p{i} should be evicted");
  }
  for i in 5..8 {
    assert!(dedup.get_by_path(format!("dup/p{i}.cordis")).is_some(), "recent dedup path p{i} should remain bound");
  }
  dedup.set_max_artifacts(1);
  assert_eq!(dedup.artifact_count(), 1);
  assert!(dedup.get_by_path("dup/p5.cordis").is_none());
  assert!(dedup.get_by_path("dup/p6.cordis").is_none());
  assert!(dedup.get_by_path("dup/p7.cordis").is_some());

  // Inserting another deduplicated path at max_artifacts = 1 evicts the old path and keeps the new path live.
  let single = dedup.compile_and_insert("dup/p8.cordis", "<p>same</p>").unwrap();
  assert_eq!(single.status, CacheStatus::Deduplicated);
  assert_eq!(dedup.artifact_count(), 1);
  assert!(dedup.get_by_path("dup/p7.cordis").is_none());
  assert!(dedup.get_by_path("dup/p8.cordis").is_some());

  // 3. Second-chance eviction protects hot shared components over cold entries (including via resolved.by_id cache hits).
  let hot_svc = TemplateService::with_config(TemplateConfig { max_artifacts: 3, ..TemplateConfig::default() });
  hot_svc.register_template("shared/Leaf.cordis", "<b>hot</b>").unwrap();
  hot_svc.register_template("cold/Unused.cordis", "<p>cold</p>").unwrap();
  hot_svc.register_template("pages/Hot.cordis", "---\nimport Leaf from \"../shared/Leaf.cordis\";\n---\n<main><Leaf /></main>").unwrap();
  // First render populates resolved.by_id; second render hits resolved.by_id and must still refresh hot bits.
  assert_eq!(hot_svc.render("pages/Hot.cordis", &HashMap::new()).unwrap().html, "<main><b>hot</b></main>");
  assert_eq!(hot_svc.render("pages/Hot.cordis", &HashMap::new()).unwrap().html, "<main><b>hot</b></main>");
  // Inserting a 4th template evicts cold/Unused.cordis while preserving shared/Leaf.cordis and pages/Hot.cordis.
  hot_svc.register_template("cold/New.cordis", "<p>new</p>").unwrap();
  assert!(hot_svc.get_by_path("cold/Unused.cordis").is_none());
  assert!(hot_svc.get_by_path("shared/Leaf.cordis").is_some());
  assert_eq!(hot_svc.render("pages/Hot.cordis", &HashMap::new()).unwrap().html, "<main><b>hot</b></main>");

  // 4. Identical templates in separate directories resolve their own siblings without hash-to-path collisions.
  let scoped = TemplateService::new();
  scoped.register_template("dir_a/Leaf.cordis", "<span>A</span>").unwrap();
  scoped.register_template("dir_b/Leaf.cordis", "<span>B</span>").unwrap();
  let shared_wrap = "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf /></div>";
  let a_out = scoped.register_template("dir_a/Wrap.cordis", shared_wrap).unwrap();
  let b_out = scoped.register_template("dir_b/Wrap.cordis", shared_wrap).unwrap();
  assert_eq!(a_out.hash, b_out.hash);
  assert_eq!(b_out.status, CacheStatus::Deduplicated);

  assert_eq!(scoped.render("dir_a/Wrap.cordis", &HashMap::new()).unwrap().html, "<div><span>A</span></div>");
  assert_eq!(scoped.render("dir_b/Wrap.cordis", &HashMap::new()).unwrap().html, "<div><span>B</span></div>");

  // In render_context(), distinct fallback names keyed via flat_paths resolve each colliding Wrap's own directory.
  scoped.register_template("pages/UseA.cordis", "---\nimport WrapA from \"../dir_a/Wrap.cordis\";\n---\n<WrapA />").unwrap();
  scoped.register_template("pages/UseB.cordis", "---\nimport WrapB from \"../dir_b/Wrap.cordis\";\n---\n<WrapB />").unwrap();
  let all_rc = scoped.render_context();
  assert_eq!(render_to_string(&compile("<WrapA /><WrapB />"), &HashMap::new(), &all_rc).unwrap(), "<div><span>A</span></div><div><span>B</span></div>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_template_routes_redact_errors_rotate_csp_nonces_and_preserve_custom_csp() {
  use std::sync::Arc;

  use cordis_server::{ErrorFormat, RouteOptions, Server, ServerConfig, ServerRequestEvent};
  use cordis_template::{mount_template_route, mount_template_stream_route, render_to_ssr_html, template_component};

  use crate::{extract_csp_nonce, inject_bytes, inject_stream, observe_server_errors};

  // 1. 404 cache-miss redaction & 500 host/eval redaction in both Legacy and ProblemDetails formats,
  //    while ServerErrorEvent receives full diagnostics.
  for format in [ErrorFormat::Legacy, ErrorFormat::ProblemDetails] {
    let ctx = cordis_core::Context::new();
    let observed = observe_server_errors(&ctx);

    let server = Server::new_in_memory(&ctx, ServerConfig { error_format: format, ..ServerConfig::default() }).unwrap();
    let fiber = ctx.use_component(template_component()).unwrap();
    fiber.await_active().await.unwrap();
    let svc = ctx.get_service::<TemplateService>().unwrap();

    svc.register_host_fn("boom", |_| Err("secret-host-stack-trace".into()));
    svc.register_template("broken.cordis", "---\nconst x = boom();\n---\n<p>{x}</p>").unwrap();

    let _missing = mount_template_route(&ctx, "/missing", "/var/private/templates/secret-id.cordis", |_| HashMap::new()).unwrap();
    let _broken = mount_template_route(&ctx, "/broken", "broken.cordis", |_| HashMap::new()).unwrap();

    let (status_404, _, body_404) = inject_bytes(&server, "/missing").await;
    assert_eq!(status_404, 404);
    assert!(body_404.contains("Not Found"), "missing 404 message in {format:?}: {body_404}");
    assert!(body_404.contains("TEMPLATE_NOT_FOUND"), "missing TEMPLATE_NOT_FOUND in {format:?}: {body_404}");
    assert!(!body_404.contains("/var/private"), "leaked filesystem path in {format:?}: {body_404}");
    assert!(!body_404.contains("secret-id.cordis"), "leaked template ID in {format:?}: {body_404}");

    let (status_500, _, body_500) = inject_bytes(&server, "/broken").await;
    assert_eq!(status_500, 500);
    assert!(body_500.contains("Internal Server Error"), "missing generic 500 in {format:?}: {body_500}");
    assert!(!body_500.contains("secret-host-stack-trace"), "leaked host error in {format:?}: {body_500}");

    let seen = observed.lock().unwrap().clone();
    assert!(seen.iter().any(|m| m == "template eval error: host call failed"), "ServerErrorEvent missing redacted host diagnostic: {seen:?}");
    assert!(seen.iter().all(|m| !m.contains("secret-host-stack-trace")), "ServerErrorEvent must not leak raw host stack trace: {seen:?}");

    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Consecutive requests to mount_template_route and mount_template_stream_route rotate 128-bit CSP nonces,
  //    streaming Suspense inline <script nonce="..."> tags match the response CSP header,
  //    and upstream middleware CSP headers are preserved without overwriting.
  let ctx = cordis_core::Context::new();
  ctx
    .events()
    .on_cascade_async::<ServerRequestEvent, _>(
      |p, next| {
        Box::pin(async move {
          if p.req.path() == "/custom-csp" {
            p.res.set_header("content-security-policy", "default-src 'self'; script-src 'strict-dynamic'");
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();

  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let fiber = ctx.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();
  svc.register_template("page.cordis", "<main><h1>{title}</h1></main>").unwrap();
  svc.register_template("suspense.cordis", "<div><slot name=\"feed\" defer>Loading...</slot></div>").unwrap();

  let _r_buf = mount_template_route(&ctx, "/buf", "page.cordis", |_| props([("title", TemplateValue::from("Buf"))])).unwrap();
  let _r_stream = mount_template_stream_route(&ctx, "/stream", "page.cordis", |_| props([("title", TemplateValue::from("Stream"))])).unwrap();
  let _r_custom = mount_template_route(&ctx, "/custom-csp", "page.cordis", |_| props([("title", TemplateValue::from("Custom"))])).unwrap();

  let svc_susp = svc.clone();
  server
    .get(
      &ctx,
      "/suspense-stream",
      Arc::new(move |_req, res, _| {
        let svc_susp = svc_susp.clone();
        Box::pin(async move {
          let tpl = svc_susp.get_by_path("suspense.cordis").unwrap();
          let rc = svc_susp.render_context().with_async_slot("feed", || async { Ok("<p>Async Live</p>".to_owned()) });
          let html = render_to_ssr_html(&tpl, &HashMap::new(), &rc).unwrap();
          res.set_html_stream_with_options(html, rc.options);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let (s1, h1, _) = inject_bytes(&server, "/buf").await;
  let (s2, h2, _) = inject_bytes(&server, "/buf").await;
  assert_eq!((s1, s2), (200, 200));
  let b1 = extract_csp_nonce(&h1.get("content-security-policy").expect("buf CSP 1"));
  let b2 = extract_csp_nonce(&h2.get("content-security-policy").expect("buf CSP 2"));
  assert_ne!(b1, b2, "buffered template routes must rotate CSP nonces");

  let (ss1, hs1, _) = inject_stream(&server, "/stream").await;
  let (ss2, hs2, _) = inject_stream(&server, "/stream").await;
  assert_eq!((ss1, ss2), (200, 200));
  let st1 = extract_csp_nonce(&hs1.get("content-security-policy").expect("stream CSP 1"));
  let st2 = extract_csp_nonce(&hs2.get("content-security-policy").expect("stream CSP 2"));
  assert_ne!(st1, st2, "streaming template routes must rotate CSP nonces");

  let (su_s, su_h, su_body) = inject_stream(&server, "/suspense-stream").await;
  assert_eq!(su_s, 200);
  let su_nonce = extract_csp_nonce(&su_h.get("content-security-policy").expect("suspense CSP"));
  let expected_script = format!("<script nonce=\"{su_nonce}\">");
  let script_count = su_body.matches("<script").count();
  assert!(script_count >= 2, "expected Suspense runtime and swap scripts in {su_body}");
  assert_eq!(su_body.matches(&expected_script).count(), script_count, "all inline scripts must match CSP nonce in {su_body}");
  assert!(su_body.contains("<p>Async Live</p>"));

  let (sc, hc, _) = inject_bytes(&server, "/custom-csp").await;
  assert_eq!(sc, 200);
  assert_eq!(hc.get("content-security-policy").as_deref(), Some("default-src 'self'; script-src 'strict-dynamic'"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn scoped_graph_resolution_blocks_transitive_cross_namespace_imports_and_prevents_cache_poisoning() {
  let (app, root_svc) = start_template_service().await;
  // Tenant B secret component.
  root_svc.register_template("tenant_b/Secret.cordis", "<p>tenant-b-secret</p>").unwrap();
  // Tenant A legitimate intra-namespace components & page.
  root_svc.register_template("tenant_a/components/Badge.cordis", "<span>{label}</span>").unwrap();
  root_svc.register_template("tenant_a/components/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<article><Badge label={tag} /><slot /></article>").unwrap();
  root_svc.register_template("tenant_a/pages/Home.cordis", "---\nimport Card from \"../components/Card.cordis\";\n---\n<main><Card tag=\"ok\"><b>{user}</b></Card></main>").unwrap();
  // Tenant A transitive cross-namespace import (pages/Leak -> components/Bridge -> ../../tenant_b/Secret).
  root_svc.register_template("tenant_a/components/Bridge.cordis", "---\nimport Secret from \"../../tenant_b/Secret.cordis\";\n---\n<div><Secret /></div>").unwrap();
  root_svc.register_template("tenant_a/pages/Leak.cordis", "---\nimport Bridge from \"../components/Bridge.cordis\";\n---\n<section><Bridge /></section>").unwrap();
  // Direct invalid import specifiers inside namespace (leading slash, backslash, NUL, sibling-prefix, namespace root itself).
  root_svc.register_template("tenant_a_other/Secret.cordis", "<p>sibling-secret</p>").unwrap();
  root_svc.register_template("tenant_a/pages/AbsImport.cordis", "---\nimport S from \"/tenant_b/Secret.cordis\";\n---\n<S />").unwrap();
  root_svc.register_template("tenant_a/pages/BackslashImport.cordis", "---\nimport S from \"..\\\\tenant_b\\\\Secret.cordis\";\n---\n<S />").unwrap();
  root_svc.register_template("tenant_a/pages/NulImport.cordis", "---\nimport S from \"../components/Badge.cordis\0\";\n---\n<S />").unwrap();
  root_svc.register_template("tenant_a/pages/SiblingImport.cordis", "---\nimport S from \"../../tenant_a_other/Secret.cordis\";\n---\n<S />").unwrap();
  root_svc.register_template("tenant_a/pages/RootImport.cordis", "---\nimport R from \"../\";\n---\n<p>root</p>").unwrap();
  // Identical content in tenant_a and tenant_b still deduplicates in TemplateCache::artifacts.
  let dup_a = root_svc.register_template("tenant_a/pages/Shared.cordis", "<p>shared-body</p>").unwrap();
  let dup_b = root_svc.register_template("tenant_b/pages/Shared.cordis", "<p>shared-body</p>").unwrap();
  assert_eq!(dup_a.hash, dup_b.hash);
  assert_eq!(dup_b.status, CacheStatus::Deduplicated);

  // Unscoped caller renders tenant_a/pages/Leak.cordis first, populating ResolvedCache::by_id for None namespace.
  let unscoped_resp = root_svc.render("tenant_a/pages/Leak.cordis", &HashMap::new()).unwrap();
  assert_eq!(unscoped_resp.html, "<section><div><p>tenant-b-secret</p></div></section>");

  let scoped_ctx = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let scoped_svc = scoped_ctx.get_service::<TemplateService>().unwrap();

  // Legitimate intra-namespace relative imports (../components/Card.cordis -> ./Badge.cordis) succeed.
  let ok_resp = scoped_svc.call(TemplateRequest { path: "pages/Home.cordis".into(), props: props([("user", TemplateValue::from("Ada"))]) }).unwrap();
  assert_eq!(ok_resp.html, "<main><article><span>ok</span><b>Ada</b></article></main>");

  // Deduplicated template still renders cleanly under namespace scope.
  let shared_resp = scoped_svc.call(TemplateRequest { path: "pages/Shared.cordis".into(), props: HashMap::new() }).unwrap();
  assert_eq!(shared_resp.html, "<p>shared-body</p>");

  // Transitive cross-namespace import is rejected even after unscoped render cached the graph.
  for bad_entry in ["pages/Leak.cordis", "pages/AbsImport.cordis", "pages/BackslashImport.cordis", "pages/NulImport.cordis", "pages/SiblingImport.cordis", "pages/RootImport.cordis"] {
    let err = scoped_svc.call(TemplateRequest { path: bad_entry.into(), props: HashMap::new() }).unwrap_err();
    assert!(matches!(err, TemplateError::Cache(_)), "expected Cache error for `{bad_entry}`, got {err:?}");
  }

  // Unscoped caller continues to work unaffected.
  assert_eq!(root_svc.render("tenant_a/pages/Leak.cordis", &HashMap::new()).unwrap().html, "<section><div><p>tenant-b-secret</p></div></section>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn scoped_server_routes_enforce_namespace_bounds_at_mount_and_render() {
  use cordis_template::{mount_template_route, mount_template_stream_route};

  use crate::{inject_bytes, inject_stream, start_server_with_templates};

  let (ctx, server, root_svc) = start_server_with_templates(None).await;
  root_svc.register_template("tenant_b/Secret.cordis", "<p>secret</p>").unwrap();
  root_svc.register_template("tenant_a/components/Tag.cordis", "<span>{text}</span>").unwrap();
  root_svc.register_template("tenant_a/pages/Home.cordis", "---\nimport Tag from \"../components/Tag.cordis\";\n---\n<h1><Tag text={title} /></h1>").unwrap();
  root_svc.register_template("tenant_a/components/Escape.cordis", "---\nimport Secret from \"../../tenant_b/Secret.cordis\";\n---\n<div><Secret /></div>").unwrap();
  root_svc.register_template("tenant_a/pages/EscapePage.cordis", "---\nimport Escape from \"../components/Escape.cordis\";\n---\n<main><Escape /></main>").unwrap();

  // Warm unscoped resolved cache for EscapePage.cordis before scoped route requests.
  assert_eq!(root_svc.render("tenant_a/pages/EscapePage.cordis", &HashMap::new()).unwrap().html, "<main><div><p>secret</p></div></main>");

  let scoped_ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });

  // Escaping template_id is rejected immediately at mount time for both buffered and streaming routes.
  for bad_id in ["../tenant_b/Secret.cordis", "/tenant_b/Secret.cordis", "..\\tenant_b\\Secret.cordis", ""] {
    assert!(matches!(mount_template_route(&scoped_ctx, "/bad-buf", bad_id, |_| HashMap::new()), Err(TemplateError::Cache(_))));
    assert!(matches!(mount_template_stream_route(&scoped_ctx, "/bad-stream", bad_id, |_| HashMap::new()), Err(TemplateError::Cache(_))));
  }

  // Legitimate namespace-relative template IDs mount and render via both buffered and streaming routes.
  let _r_ok_buf = mount_template_route(&scoped_ctx, "/ok-buf", "pages/Home.cordis", |_| props([("title", TemplateValue::from("ScopedBuf"))])).unwrap();
  let _r_ok_stream = mount_template_stream_route(&scoped_ctx, "/ok-stream", "pages/Home.cordis", |_| props([("title", TemplateValue::from("ScopedStream"))])).unwrap();

  // Mounted templates whose transitive imports escape the namespace return 404 TEMPLATE_NOT_FOUND on render.
  let _r_esc_buf = mount_template_route(&scoped_ctx, "/esc-buf", "pages/EscapePage.cordis", |_| HashMap::new()).unwrap();
  let _r_esc_stream = mount_template_stream_route(&scoped_ctx, "/esc-stream", "pages/EscapePage.cordis", |_| HashMap::new()).unwrap();

  let (s_buf, _, body_buf) = inject_bytes(&server, "/ok-buf").await;
  assert_eq!(s_buf, 200);
  assert_eq!(body_buf, "<h1><span>ScopedBuf</span></h1>");

  let (s_stream, _, body_stream) = inject_stream(&server, "/ok-stream").await;
  assert_eq!(s_stream, 200);
  assert_eq!(body_stream, "<h1><span>ScopedStream</span></h1>");

  let (s_esc_buf, _, body_esc_buf) = inject_bytes(&server, "/esc-buf").await;
  assert_eq!(s_esc_buf, 404);
  assert!(body_esc_buf.contains("TEMPLATE_NOT_FOUND"));
  assert!(!body_esc_buf.contains("secret"));

  let (s_esc_stream, _, body_esc_stream) = inject_bytes(&server, "/esc-stream").await;
  assert_eq!(s_esc_stream, 404);
  assert!(body_esc_stream.contains("TEMPLATE_NOT_FOUND"));
  assert!(!body_esc_stream.contains("secret"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
#[tokio::test]
async fn template_watcher_canonicalizes_symlink_root_and_scopes_overflow_eviction() {
  use std::os::unix::fs::symlink;
  use std::sync::{Arc, RwLock};
  use std::time::Duration;

  use cordis_fs::{Fs, WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;
  use tokio::sync::Notify;

  use crate::{TempDirGuard, attach_ready_watcher};

  let dir = TempDirGuard::new("cordis-tpl-symlink");
  let real_root = dir.path().join("real");
  let real_sub = real_root.join("sub");
  let other_root = dir.path().join("other");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::create_dir_all(&other_root).unwrap();
  std::fs::write(real_sub.join("page.cordis"), "<p>v1</p>").unwrap();

  let link_root = dir.path().join("link");
  symlink(&real_root, &link_root).unwrap();

  let canonical_root = std::fs::canonicalize(&real_root).unwrap();
  let canonical_file = canonical_root.join("sub/page.cordis");
  let symlink_file = link_root.join("sub/page.cordis");
  let unrelated_file = other_root.join("keep.cordis");

  // 1. Live LocalFs watcher attached to the uncanonicalized symlink root invalidates relative,
  //    symlinked, and canonicalized cache keys while preserving unrelated cached roots.
  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
    c.compile_and_insert(&symlink_file, "<p>link</p>").unwrap();
    c.compile_and_insert(&canonical_file, "<p>canon</p>").unwrap();
    c.compile_and_insert(&unrelated_file, "<p>keep</p>").unwrap();
  }

  let inv_notify = Arc::new(Notify::new());
  let inv_notify_cb = Arc::clone(&inv_notify);
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let link_url = url::Url::from_directory_path(&link_root).unwrap();

  let watcher = attach_ready_watcher(
    &fs,
    link_url.clone(),
    Arc::clone(&cache),
    Arc::new(move |_| {
      inv_notify_cb.notify_one();
    }),
    "symlink watcher",
  )
  .await;

  std::fs::write(&canonical_file, "<p>v2</p>").unwrap();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let notified = inv_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let gone = {
        let c = cache.read().unwrap();
        c.get_by_path("sub/page.cordis").is_none() && c.get_by_path(&symlink_file).is_none() && c.get_by_path(&canonical_file).is_none()
      };
      if gone {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("timed out waiting for symlinked watcher root invalidation");
  assert!(cache.read().unwrap().get_by_path(&unrelated_file).is_some(), "unrelated root must survive symlinked file invalidation");
  watcher.dispose();

  // 2. WatchEventKind::Any overflow on the watched root (both raw symlink URL and canonical URL)
  //    evicts only entries under the watched root and relative keys, preserving unrelated roots.
  let overflow_watcher = Arc::new(Watcher::new(link_url.clone(), WatchOptions::default()));
  let _overflow_tpl_watcher = TemplateWatcher::attach(Arc::clone(&overflow_watcher), Arc::clone(&cache), None);
  for event_url in [link_url, url::Url::from_directory_path(&canonical_root).unwrap()] {
    {
      let mut c = cache.write().unwrap();
      c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
      c.compile_and_insert(&symlink_file, "<p>link</p>").unwrap();
      c.compile_and_insert(&canonical_file, "<p>canon</p>").unwrap();
      c.compile_and_insert(&unrelated_file, "<p>keep</p>").unwrap();
    }
    overflow_watcher.emit_event(WatchEvent { url: event_url, kind: WatchEventKind::Any });
    let c = cache.read().unwrap();
    assert!(c.get_by_path("sub/page.cordis").is_none(), "relative key must be evicted on overflow");
    assert!(c.get_by_path(&symlink_file).is_none(), "raw symlink key must be evicted on overflow");
    assert!(c.get_by_path(&canonical_file).is_none(), "canonical key must be evicted on overflow");
    assert!(c.get_by_path(&unrelated_file).is_some(), "unrelated cached root must be preserved on overflow");
  }
  // 3. Non-file virtual scheme (MemoryFs) falls back cleanly to normalized raw root without host canonicalization
  //    and scopes WatchEventKind::Any overflow to the virtual root + relative keys.
  let mem_root = url::Url::parse("mem:///tmp/virtual_templates").unwrap();
  let mem_file = url::Url::parse("mem:///tmp/virtual_templates/sub/page.cordis").unwrap();
  let mem_watcher = Arc::new(Watcher::new(mem_root.clone(), WatchOptions::default()));
  let mem_cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = mem_cache.write().unwrap();
    c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
    c.compile_and_insert("/tmp/virtual_templates/sub/page.cordis", "<p>abs</p>").unwrap();
    c.compile_and_insert("/other/keep.cordis", "<p>keep</p>").unwrap();
  }
  let _mem_tpl_watcher = TemplateWatcher::attach(Arc::clone(&mem_watcher), Arc::clone(&mem_cache), None);
  mem_watcher.emit_event(WatchEvent { url: mem_file, kind: WatchEventKind::Modify });
  {
    let c = mem_cache.read().unwrap();
    assert!(c.get_by_path("sub/page.cordis").is_none());
    assert!(c.get_by_path("/tmp/virtual_templates/sub/page.cordis").is_none());
    assert!(c.get_by_path("/other/keep.cordis").is_some());
  }
  {
    let mut c = mem_cache.write().unwrap();
    c.compile_and_insert("sub/page.cordis", "<p>rel2</p>").unwrap();
    c.compile_and_insert("/tmp/virtual_templates/sub/page.cordis", "<p>abs2</p>").unwrap();
  }
  mem_watcher.emit_event(WatchEvent { url: mem_root, kind: WatchEventKind::Any });
  {
    let c = mem_cache.read().unwrap();
    assert!(c.get_by_path("sub/page.cordis").is_none());
    assert!(c.get_by_path("/tmp/virtual_templates/sub/page.cordis").is_none());
    assert!(c.get_by_path("/other/keep.cordis").is_some());
  }
  mem_watcher.dispose();
  overflow_watcher.dispose();
}

#[test]
fn eviction_epoch_preserves_hot_transitive_deps_across_sweeps_and_keeps_hits_o1() {
  use std::fmt::Write as _;
  use std::sync::Arc;
  use std::time::Instant;

  // 1. Hot root + multi-hop transitive deps survive repeated second-chance eviction sweeps via epoch-gated touch_resolved.
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_artifacts: 4, ..TemplateConfig::default() }));
  svc.register_template("c/Leaf.cordis", "<i>ok</i>").unwrap();
  svc.register_template("c/Mid.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<span><Leaf /></span>").unwrap();
  svc.register_template("p/Cold0.cordis", "<p>cold0</p>").unwrap();
  svc.register_template("p/Root.cordis", "---\nimport Mid from \"../c/Mid.cordis\";\n---\n<main><Mid /></main>").unwrap();

  // Populate ResolvedCache and hit it in steady state.
  for _ in 0..3 {
    assert_eq!(svc.render("p/Root.cordis", &HashMap::new()).unwrap().html, "<main><span><i>ok</i></span></main>");
  }

  // Wave 1: inserting Cold1 clears referenced flags on Leaf/Mid (advancing eviction_epoch) and evicts Cold0.
  // Do NOT call get_by_path on Leaf/Mid here so only epoch-gated touch_resolved can refresh their referenced flags.
  svc.register_template("p/Cold1.cordis", "<p>cold1</p>").unwrap();
  assert!(svc.get_by_path("p/Cold0.cordis").is_none());

  // Concurrent renders on ResolvedCache hit detect epoch mismatch and refresh Root + transitive deps once.
  let mut handles = Vec::new();
  for _ in 0..4 {
    let svc_c = Arc::clone(&svc);
    handles.push(std::thread::spawn(move || {
      for _ in 0..16 {
        assert_eq!(svc_c.render("p/Root.cordis", &HashMap::new()).unwrap().html, "<main><span><i>ok</i></span></main>");
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }

  // Wave 2: inserting Cold2 must evict Cold1 while keeping Root, Mid, and Leaf alive.
  svc.register_template("p/Cold2.cordis", "<p>cold2</p>").unwrap();
  assert!(svc.get_by_path("p/Cold1.cordis").is_none());
  assert!(svc.get_by_path("c/Leaf.cordis").is_some());
  assert!(svc.get_by_path("c/Mid.cordis").is_some());
  assert_eq!(svc.render("p/Root.cordis", &HashMap::new()).unwrap().html, "<main><span><i>ok</i></span></main>");

  // 2. Steady-state ResolvedCache hits stay O(1) even with a wide transitive dependency graph.
  const DEPS: usize = 128;
  let wide = TemplateService::new();
  let mut root_fm = String::from("---\n");
  for i in 0..DEPS {
    wide.register_template(format!("w/D{i}.cordis"), &format!("<span>{i}</span>")).unwrap();
    let _ = writeln!(root_fm, "import D{i} from \"./D{i}.cordis\";");
  }
  root_fm.push_str("---\n<div><D0 /><D127 /></div>");
  wide.register_template("w/Root.cordis", &root_fm).unwrap();

  // Warm the resolved graph and verify steady-state Arc reuse.
  let rc1 = wide.render_context_for("w/Root.cordis");
  let rc2 = wide.render_context_for("w/Root.cordis");
  assert!(Arc::ptr_eq(&rc1.components, &rc2.components));

  let start = Instant::now();
  for _ in 0..2_000 {
    assert_eq!(wide.render("w/Root.cordis", &HashMap::new()).unwrap().html, "<div><span>0</span><span>127</span></div>");
  }
  let elapsed = start.elapsed();
  assert!(elapsed.as_secs() < 5, "steady-state cached renders took too long ({elapsed:?}), expected O(1) touch");
}

#[tokio::test]
async fn arcswap_snapshot_concurrent_renders_live_invalidation_scoped_lookups_and_csp_nonce_rotation() {
  use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
  };

  use cordis_core::lock;

  let (app, svc) = start_template_service().await;
  svc.register_host_fn("tag", |args| Ok(TemplateValue::from(format!("[{}]", args[0]))));
  svc.register_template("shared/Leaf.cordis", "<em>v1</em>").unwrap();
  svc.register_template("pages/home.cordis", "---\nimport Leaf from \"../shared/Leaf.cordis\";\n---\n<div>{tag(name)}:<Leaf /></div>").unwrap();
  svc.register_template("ns_a/Leaf.cordis", "<b>A1</b>").unwrap();
  svc.register_template("ns_a/page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<a-view><Leaf /></a-view>").unwrap();
  svc.register_template("ns_b/Leaf.cordis", "<b>B1</b>").unwrap();
  svc.register_template("ns_b/page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<b-view><Leaf /></b-view>").unwrap();

  let scoped_a = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("ns_a".into()) }).get_service::<TemplateService>().unwrap();
  let scoped_b = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("ns_b".into()) }).get_service::<TemplateService>().unwrap();

  // Warm unscoped and scoped ArcSwap snapshots.
  let p = props([("name", TemplateValue::from("ok"))]);
  assert_eq!(svc.render("pages/home.cordis", &p).unwrap().html, "<div>[ok]:<em>v1</em></div>");
  assert_eq!(svc.call(TemplateRequest { path: "pages/home.cordis".into(), props: p.clone() }).unwrap().html, "<div>[ok]:<em>v1</em></div>");
  assert_eq!(scoped_a.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }).unwrap().html, "<a-view><b>A1</b></a-view>");
  assert_eq!(scoped_b.call(TemplateRequest { path: "./page.cordis".into(), props: HashMap::new() }).unwrap().html, "<b-view><b>B1</b></b-view>");

  // Concurrent multi-thread renders alongside live svc.cache() mutations and host registration.
  let done = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(5));
  let mut handles = Vec::new();
  for t in 0..4 {
    let svc_c = svc.clone();
    let scoped_a_c = scoped_a.clone();
    let done_c = Arc::clone(&done);
    let bar_c = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      let p_local = props([("name", TemplateValue::from("ok"))]);
      bar_c.wait();
      while !done_c.load(Ordering::Acquire) {
        if t % 2 == 0 {
          match svc_c.render("pages/home.cordis", &p_local) {
            Ok(resp) => assert!(resp.html == "<div>[ok]:<em>v1</em></div>" || resp.html == "<div>[ok]:<em>v2</em></div>", "unexpected html: {}", resp.html),
            Err(TemplateError::Cache(_)) => {}
            Err(e) => panic!("unexpected render error: {e}"),
          }
        } else {
          match scoped_a_c.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }) {
            Ok(resp) => assert!(resp.html == "<a-view><b>A1</b></a-view>" || resp.html == "<a-view><b>A2</b></a-view>", "unexpected scoped html: {}", resp.html),
            Err(TemplateError::Cache(_)) => {}
            Err(e) => panic!("unexpected scoped error: {e}"),
          }
        }
      }
    }));
  }

  let cache_arc = svc.cache();
  barrier.wait();
  for round in 0..8 {
    let v = if round % 2 == 0 { "v2" } else { "v1" };
    let a = if round % 2 == 0 { "A2" } else { "A1" };
    {
      let mut cache = lock::write(&cache_arc);
      cache.reload_source("shared/Leaf.cordis", &format!("<em>{v}</em>")).unwrap();
      cache.compile_and_insert("pages/home.cordis", "---\nimport Leaf from \"../shared/Leaf.cordis\";\n---\n<div>{tag(name)}:<Leaf /></div>").unwrap();
      cache.reload_source("ns_a/Leaf.cordis", &format!("<b>{a}</b>")).unwrap();
      cache.compile_and_insert("ns_a/page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<a-view><Leaf /></a-view>").unwrap();
    }
    std::thread::yield_now();
  }
  // Final state: v2 and A2 via direct svc.cache() writes.
  {
    let mut cache = lock::write(&cache_arc);
    cache.invalidate_path("shared/Leaf.cordis");
    cache.compile_and_insert("shared/Leaf.cordis", "<em>v2</em>").unwrap();
    cache.compile_and_insert("pages/home.cordis", "---\nimport Leaf from \"../shared/Leaf.cordis\";\n---\n<div>{tag(name)}:<Leaf /></div>").unwrap();
    cache.invalidate_path("ns_a/Leaf.cordis");
    cache.compile_and_insert("ns_a/Leaf.cordis", "<b>A2</b>").unwrap();
    cache.compile_and_insert("ns_a/page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<a-view><Leaf /></a-view>").unwrap();
  }
  done.store(true, Ordering::Release);
  for h in handles {
    h.join().unwrap();
  }

  // Readers immediately observe updated snapshots after direct cache writes, and host updates are visible.
  assert_eq!(svc.render("pages/home.cordis", &p).unwrap().html, "<div>[ok]:<em>v2</em></div>");
  assert_eq!(scoped_a.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }).unwrap().html, "<a-view><b>A2</b></a-view>");
  assert_eq!(scoped_b.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }).unwrap().html, "<b-view><b>B1</b></b-view>");
  svc.register_host_fn("tag", |args| Ok(TemplateValue::from(format!("<{}>", args[0]))));
  assert_eq!(svc.render("pages/home.cordis", &p).unwrap().html, "<div>&lt;ok&gt;:<em>v2</em></div>");

  // render_context and render_context_for still rotate per-request CSP nonces and isolate ResponseMeta.
  let rc_all_1 = svc.render_context();
  let rc_all_2 = svc.render_context();
  assert!(rc_all_1.options.nonce.is_some());
  assert!(rc_all_2.options.nonce.is_some());
  assert_ne!(rc_all_1.options.nonce, rc_all_2.options.nonce);

  let rc_for_1 = svc.render_context_for("pages/home.cordis");
  let rc_for_2 = svc.render_context_for("pages/home.cordis");
  assert!(rc_for_1.options.nonce.is_some());
  assert!(rc_for_2.options.nonce.is_some());
  assert_ne!(rc_for_1.options.nonce, rc_for_2.options.nonce);

  // Streaming path still works with lock-free resolved snapshots.
  let streamed = collect_stream(svc.render_stream("pages/home.cordis", &p).unwrap()).await;
  assert_eq!(streamed, "<div>&lt;ok&gt;:<em>v2</em></div>");
}

#[tokio::test]
async fn per_entry_atomic_slots_handle_concurrent_cold_start_shrink_hmr_dir_evict_and_unscoped_rel_paths() {
  use std::sync::{Arc, Barrier};

  // 1. Concurrent cold-start rendering across many templates with shared component.
  let svc = Arc::new(TemplateService::new());
  svc.register_template("shared/Chip.cordis", "<i>{label}</i>").unwrap();
  for i in 0..64 {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("---\nimport Chip from \"../shared/Chip.cordis\";\n---\n<p data-i=\"{i}\"><Chip label=\"v{i}\" /></p>")).unwrap();
  }
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for t in 0..4 {
    let svc_c = Arc::clone(&svc);
    let bar_c = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      bar_c.wait();
      for i in 0..64 {
        let idx = (i + t * 17) % 64;
        let resp = svc_c.render(format!("pages/p{idx}.cordis"), &HashMap::new()).unwrap();
        assert_eq!(resp.html, format!("<p data-i=\"{idx}\"><i>v{idx}</i></p>"));
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }

  // 2. Unscoped relative path (`./pages/p0.cordis`) normalizes and hits the same cached resolved entry.
  let (_app, provided) = start_template_service().await;
  provided.register_template("components/Tag.cordis", "<b>tag</b>").unwrap();
  provided.register_template("pages/home.cordis", "---\nimport Tag from \"../components/Tag.cordis\";\n---\n<div><Tag /></div>").unwrap();
  let rc1 = provided.render_context_for("pages/home.cordis");
  let rc2 = provided.render_context_for("./pages/home.cordis");
  assert!(Arc::ptr_eq(&rc1.components, &rc2.components), "relative unscoped path must hit the same cached resolved graph");
  let call_resp = provided.call(TemplateRequest { path: "./pages/home.cordis".into(), props: HashMap::new() }).unwrap();
  assert_eq!(call_resp.html, "<div><b>tag</b></div>");

  // 3. Capacity shrinkage via `set_max_artifacts` evicts excess entries cleanly in one pass.
  {
    let cache_arc = svc.cache();
    let mut cache = cache_arc.write().unwrap();
    cache.set_max_artifacts(8);
    assert!(cache.artifact_count() <= 8);
  }

  // 4. HMR reload invalidation clears affected entries and refreshes rendered output.
  {
    let cache_arc = provided.cache();
    let mut cache = cache_arc.write().unwrap();
    let (_, affected) = cache.reload_source("components/Tag.cordis", "<em>tag2</em>").unwrap();
    assert_eq!(affected.len(), 2);
  }
  assert!(matches!(provided.render("pages/home.cordis", &HashMap::new()), Err(TemplateError::Cache(_))));
  provided.register_template("pages/home.cordis", "---\nimport Tag from \"../components/Tag.cordis\";\n---\n<div><Tag /></div>").unwrap();
  assert_eq!(provided.render("./pages/home.cordis", &HashMap::new()).unwrap().html, "<div><em>tag2</em></div>");

  // 5. Directory eviction (`evict_dir`) via TemplateWatcher removes all templates under the removed dir and invalidates dependents.
  #[cfg(not(target_arch = "wasm32"))]
  {
    use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let root_url = url::Url::parse("file:///site").unwrap();
    let dir_url = url::Url::parse("file:///site/blog").unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let dir_svc = TemplateService::new();
    dir_svc.register_template("blog/part.cordis", "<span>part</span>").unwrap();
    dir_svc.register_template("blog/post.cordis", "---\nimport Part from \"./part.cordis\";\n---\n<article><Part /></article>").unwrap();
    dir_svc.register_template("keep/about.cordis", "<p>keep</p>").unwrap();
    assert_eq!(dir_svc.render("blog/post.cordis", &HashMap::new()).unwrap().html, "<article><span>part</span></article>");
    assert_eq!(dir_svc.render("keep/about.cordis", &HashMap::new()).unwrap().html, "<p>keep</p>");

    let tw = TemplateWatcher::attach(Arc::clone(&watcher), dir_svc.cache(), None);
    watcher.emit_event(WatchEvent { url: dir_url, kind: WatchEventKind::RemoveDir });
    assert!(dir_svc.get_by_path("blog/part.cordis").is_none());
    assert!(dir_svc.get_by_path("blog/post.cordis").is_none());
    assert!(matches!(dir_svc.render("blog/post.cordis", &HashMap::new()), Err(TemplateError::Cache(_))));
    assert_eq!(dir_svc.render("keep/about.cordis", &HashMap::new()).unwrap().html, "<p>keep</p>");
    tw.dispose();
    watcher.dispose();
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn live_loopback_tcp_streaming_error_redaction_and_missing_service_errors() {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  use cordis_server::{Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route, template_component};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  use crate::{extract_csp_nonce, observe_server_errors};

  fn decode_chunked_strict(raw: &[u8]) -> Vec<u8> {
    let mut data = raw;
    let mut out = Vec::new();
    loop {
      let pos = data.windows(2).position(|w| w == b"\r\n").unwrap_or_else(|| panic!("missing chunk size CRLF in {:?}", String::from_utf8_lossy(raw)));
      let size_str = std::str::from_utf8(&data[..pos]).expect("UTF-8 chunk size").split(';').next().unwrap().trim();
      let size = usize::from_str_radix(size_str, 16).unwrap_or_else(|e| panic!("invalid chunk size `{size_str}` ({e}) in {:?}", String::from_utf8_lossy(raw)));
      data = &data[pos + 2..];
      if size == 0 {
        assert!(data.ends_with(b"\r\n"), "missing terminal CRLF after 0-chunk in {:?}", String::from_utf8_lossy(raw));
        return out;
      }
      assert!(data.len() >= size + 2, "truncated chunk payload (expected {size} bytes + CRLF) in {:?}", String::from_utf8_lossy(raw));
      out.extend_from_slice(&data[..size]);
      assert_eq!(&data[size..size + 2], b"\r\n", "missing CRLF after chunk payload in {:?}", String::from_utf8_lossy(raw));
      data = &data[size + 2..];
    }
  }

  async fn tcp_get(port: u16, path: &str) -> (u16, HashMap<String, String>, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect to loopback server");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write HTTP request");
    stream.flush().await.expect("flush HTTP request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read HTTP response");

    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("malformed HTTP response: {:?}", String::from_utf8_lossy(&raw)));
    let head = std::str::from_utf8(&raw[..head_end]).expect("UTF-8 response headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line.split_whitespace().nth(1).expect("HTTP status code").parse().expect("u16 status code");
    let mut headers = HashMap::new();
    for line in lines {
      if let Some((k, v)) = line.split_once(':') {
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
      }
    }
    let body_raw = &raw[head_end + 4..];
    let body_bytes = if headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) { decode_chunked_strict(body_raw) } else { body_raw.to_vec() };
    (status, headers, String::from_utf8(body_bytes).expect("UTF-8 response body"))
  }

  // 1. Missing `Server` service error path for both buffered and streaming mounts.
  let no_server_ctx = cordis_core::Context::new();
  let err_buf = mount_template_route(&no_server_ctx, "/missing-srv", "home.cordis", |_| HashMap::new()).err().expect("missing Server should error");
  assert!(matches!(err_buf, TemplateError::Render(ref m) if m.contains("Server")), "expected missing Server error, got {err_buf:?}");
  let err_stream = mount_template_stream_route(&no_server_ctx, "/missing-srv-stream", "home.cordis", |_| HashMap::new()).err().expect("missing Server should error");
  assert!(matches!(err_stream, TemplateError::Render(ref m) if m.contains("Server")), "expected missing Server error, got {err_stream:?}");

  // 2. Missing `TemplateService` error path when `Server` is registered on a live loopback socket.
  let ctx = cordis_core::Context::new();
  let observed = observe_server_errors(&ctx);

  let server = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..ServerConfig::default() }).await.expect("start loopback server");
  let err_tpl_buf = mount_template_route(&ctx, "/missing-tpl", "home.cordis", |_| HashMap::new()).err().expect("missing TemplateService should error");
  assert!(matches!(err_tpl_buf, TemplateError::Render(ref m) if m.contains("TemplateService")), "expected missing TemplateService error, got {err_tpl_buf:?}");
  let err_tpl_stream = mount_template_stream_route(&ctx, "/missing-tpl-stream", "home.cordis", |_| HashMap::new()).err().expect("missing TemplateService should error");
  assert!(matches!(err_tpl_stream, TemplateError::Render(ref m) if m.contains("TemplateService")), "expected missing TemplateService error, got {err_tpl_stream:?}");

  // 3. Register TemplateService and test `mount_template_stream_route` over real loopback TCP sockets.
  let fiber = ctx.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();
  svc.register_template("components/Badge.cordis", "<span>{label}</span>").unwrap();
  svc.register_template("pages/Live.cordis", "---\nimport Badge from \"../components/Badge.cordis\";\n---\n<main><h1>{title}</h1><Badge label=\"tcp\" /></main>").unwrap();
  svc.register_host_fn("boom", |_| Err("secret-live-tcp-stack-trace".into()));
  svc.register_template("pages/Broken.cordis", "---\nconst x = boom();\n---\n<p>{x}</p>").unwrap();

  let counter = Arc::new(AtomicUsize::new(0));
  let counter_stream = Arc::clone(&counter);
  let _r_stream = mount_template_stream_route(&ctx, "/live-stream", "pages/Live.cordis", move |_| {
    let n = counter_stream.fetch_add(1, Ordering::SeqCst) + 1;
    props([("title", TemplateValue::from(format!("Socket-{n}")))])
  })
  .unwrap();
  let _r_broken_buf = mount_template_route(&ctx, "/live-broken-buf", "pages/Broken.cordis", |_| HashMap::new()).unwrap();
  let _r_broken_stream = mount_template_stream_route(&ctx, "/live-broken-stream", "pages/Broken.cordis", |_| HashMap::new()).unwrap();

  let port = server.port();
  let mut nonces = Vec::new();
  for expected in ["<main><h1>Socket-1</h1><span>tcp</span></main>", "<main><h1>Socket-2</h1><span>tcp</span></main>"] {
    let (status, headers, body) = tcp_get(port, "/live-stream").await;
    assert_eq!(status, 200);
    assert!(headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")), "expected chunked transfer-encoding, got {headers:?}");
    assert!(headers.get("content-type").is_some_and(|v| v.contains("text/html")), "expected text/html content-type, got {headers:?}");
    let csp = headers.get("content-security-policy").expect("streaming TCP route must emit CSP nonce header");
    nonces.push(extract_csp_nonce(csp));
    assert_eq!(body, expected);
  }
  assert_ne!(nonces[0], nonces[1], "live TCP streaming requests must rotate CSP nonces");

  // 4. 500 error redaction over real loopback TCP sockets for both buffered and streaming routes.
  for path in ["/live-broken-buf", "/live-broken-stream"] {
    let (status, _, body) = tcp_get(port, path).await;
    assert_eq!(status, 500, "expected 500 for {path}, got {status}: {body}");
    assert!(body.contains("Internal Server Error"), "expected generic 500 message for {path}, got: {body}");
    assert!(!body.contains("secret-live-tcp-stack-trace"), "leaked internal host error over TCP for {path}: {body}");
  }

  let seen = observed.lock().unwrap().clone();
  assert!(seen.iter().filter(|m| m.as_str() == "template eval error: host call failed").count() >= 2, "ServerErrorEvent should receive redacted diagnostics for both 500 routes: {seen:?}");
  assert!(seen.iter().all(|m| !m.contains("secret-live-tcp-stack-trace")), "ServerErrorEvent must not leak raw host stack trace: {seen:?}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn unnormalized_paths_hit_fast_path_without_recompilation_or_cache_lock() {
  use std::sync::Arc;
  use std::time::Duration;

  let svc = Arc::new(TemplateService::new());
  svc.register_template("components/Badge.cordis", "<span>{label}</span>").unwrap();
  let home_src = "---\nimport Badge from \"../components/Badge.cordis\";\n---\n<main><Badge label={label} /></main>";
  let initial = svc.register_template("pages/home.cordis", home_src).unwrap();
  assert_eq!(initial.status, CacheStatus::Compiled);

  // Re-registering via un-normalized paths skips recompilation and keeps compile_count unchanged.
  let unnorm_variants = ["./pages/home.cordis", "pages/./home.cordis", "pages/../pages/home.cordis", "pages//home.cordis", "pages/home.cordis/"];
  {
    let cache_arc = svc.cache();
    let mut cache = cache_arc.write().unwrap();
    let before_compiles = cache.compile_count();
    let before_skips = cache.skip_count();
    for path in unnorm_variants {
      let out = cache.compile_and_insert(path, home_src).unwrap();
      assert_eq!(out.status, CacheStatus::Unchanged, "expected Unchanged for `{path}`");
      assert_eq!(out.id, initial.id);
      assert_eq!(out.hash, initial.hash);
    }
    assert_eq!(cache.compile_count(), before_compiles);
    assert_eq!(cache.skip_count(), before_skips + unnorm_variants.len() as u64);
  }

  // Warm the resolved cache using the canonical path and capture its Arc<ComponentLibrary>.
  let p = props([("label", TemplateValue::from("fast"))]);
  let base_resp = svc.render("pages/home.cordis", &p).unwrap();
  assert_eq!(base_resp.html, "<main><span>fast</span></main>");
  let base_rc = svc.render_context_for("pages/home.cordis");
  let base_all = svc.render_context();

  // Hold TemplateCache's write lock to prove un-normalized lookups hit the sharded fast path without falling back to the cache lock.
  let cache_arc = svc.cache();
  let _write_guard = cache_arc.write().unwrap();
  let (tx, rx) = std::sync::mpsc::channel();
  let svc_c = Arc::clone(&svc);
  let base_comps = Arc::clone(&base_rc.components);
  let base_all_comps = Arc::clone(&base_all.components);
  let handle = std::thread::spawn(move || {
    let p_local = props([("label", TemplateValue::from("fast"))]);
    for path in unnorm_variants {
      let rc = svc_c.render_context_for(path);
      assert!(Arc::ptr_eq(&rc.components, &base_comps), "un-normalized path `{path}` missed fast-path cache");
      let resp = svc_c.render(path, &p_local).unwrap();
      assert_eq!(resp.html, "<main><span>fast</span></main>");
      assert_eq!(resp.digest, base_resp.digest);
    }
    let all_rc = svc_c.render_context();
    assert!(Arc::ptr_eq(&all_rc.components, &base_all_comps), "render_context() should hit lock-free `all` cache");
    let _ = tx.send(());
  });

  rx.recv_timeout(Duration::from_secs(2)).expect("un-normalized fast-path lookups blocked on TemplateCache write lock");
  handle.join().unwrap();
  drop(_write_guard);

  // Streaming path with un-normalized path also renders identically.
  assert_eq!(collect_stream(svc.render_stream("./pages/../pages//home.cordis", &p).unwrap()).await, "<main><span>fast</span></main>");
}

#[tokio::test]
async fn sharded_cache_single_template_and_dependency_invalidation_preserves_unrelated_entries() {
  use std::sync::Arc;

  let (app, svc) = start_template_service().await;
  svc.register_template("components/Leaf.cordis", "<i>v1</i>").unwrap();
  svc.register_template("components/Mid.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf /></div>").unwrap();
  svc.register_template("pages/App.cordis", "---\nimport Mid from \"../components/Mid.cordis\";\n---\n<main><Mid /></main>").unwrap();
  svc.register_template("pages/Independent.cordis", "<p>indep-v1</p>").unwrap();
  svc.register_template("pages/Unrelated.cordis", "<p>keep</p>").unwrap();
  svc.register_template("ns_a/Leaf.cordis", "<b>a1</b>").unwrap();
  svc.register_template("ns_a/View.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<section><Leaf /></section>").unwrap();
  svc.register_template("ns_b/View.cordis", "<section>b1</section>").unwrap();

  let scoped_a = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("ns_a".into()) }).get_service::<TemplateService>().unwrap();
  let scoped_b = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("ns_b".into()) }).get_service::<TemplateService>().unwrap();

  // Warm all entries.
  let app_rc1 = svc.render_context_for("pages/App.cordis");
  let indep_rc1 = svc.render_context_for("pages/Independent.cordis");
  let unrel_rc1 = svc.render_context_for("pages/Unrelated.cordis");
  let all_rc1 = svc.render_context();
  assert_eq!(scoped_a.call(TemplateRequest { path: "View.cordis".into(), props: HashMap::new() }).unwrap().html, "<section><b>a1</b></section>");
  assert_eq!(scoped_b.call(TemplateRequest { path: "View.cordis".into(), props: HashMap::new() }).unwrap().html, "<section>b1</section>");

  // 1. Single-template update invalidates only Independent + `all`, preserving App and Unrelated Arc pointers.
  svc.register_template("./pages/../pages/Independent.cordis", "<p>indep-v2</p>").unwrap();
  let indep_rc2 = svc.render_context_for("pages/Independent.cordis");
  assert!(!Arc::ptr_eq(&indep_rc1.components, &indep_rc2.components));
  assert!(Arc::ptr_eq(&app_rc1.components, &svc.render_context_for("pages/App.cordis").components));
  assert!(Arc::ptr_eq(&unrel_rc1.components, &svc.render_context_for("pages/Unrelated.cordis").components));
  assert!(!Arc::ptr_eq(&all_rc1.components, &svc.render_context().components));
  assert_eq!(svc.render("pages/Independent.cordis", &HashMap::new()).unwrap().html, "<p>indep-v2</p>");

  // 2. Transitive dependency invalidation via un-normalized path evicts Leaf/Mid/App while preserving Unrelated and Independent.
  {
    let cache_arc = svc.cache();
    let mut cache = cache_arc.write().unwrap();
    let evicted = cache.invalidate_path("./components/../components//Leaf.cordis");
    assert_eq!(evicted.len(), 3);
  }
  assert!(matches!(svc.render("pages/App.cordis", &HashMap::new()), Err(TemplateError::Cache(_))));
  assert!(Arc::ptr_eq(&unrel_rc1.components, &svc.render_context_for("pages/Unrelated.cordis").components));
  assert!(Arc::ptr_eq(&indep_rc2.components, &svc.render_context_for("pages/Independent.cordis").components));

  // Re-register Leaf/Mid/App with v2 and verify fresh graph renders v2.
  svc.register_template("components/Leaf.cordis", "<i>v2</i>").unwrap();
  svc.register_template("components/Mid.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf /></div>").unwrap();
  svc.register_template("pages/App.cordis", "---\nimport Mid from \"../components/Mid.cordis\";\n---\n<main><Mid /></main>").unwrap();
  assert_eq!(svc.render("pages/App.cordis", &HashMap::new()).unwrap().html, "<main><div><i>v2</i></div></main>");

  // 3. Scoped dependency update invalidates ns_a/View (scoped & unscoped) while leaving ns_b/View and Unrelated intact.
  svc.register_template("ns_a/Leaf.cordis", "<b>a2</b>").unwrap();
  assert_eq!(scoped_a.call(TemplateRequest { path: "./View.cordis".into(), props: HashMap::new() }).unwrap().html, "<section><b>a2</b></section>");
  assert_eq!(scoped_b.call(TemplateRequest { path: "View.cordis".into(), props: HashMap::new() }).unwrap().html, "<section>b1</section>");
  assert!(Arc::ptr_eq(&unrel_rc1.components, &svc.render_context_for("pages/Unrelated.cordis").components));
}

#[test]
fn sharded_cache_handles_concurrent_warming_unnormalized_reads_and_invalidation() {
  use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
  };

  const PAGES: usize = 96;
  let svc = Arc::new(TemplateService::new());
  svc.register_template("shared/Tag.cordis", "<em>v1</em>").unwrap();
  for i in 0..PAGES {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("---\nimport Tag from \"../shared/Tag.cordis\";\n---\n<div data-i=\"{i}\"><Tag /></div>")).unwrap();
  }

  let done = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(5));
  let mut handles = Vec::new();
  for t in 0..4usize {
    let svc_c = Arc::clone(&svc);
    let done_c = Arc::clone(&done);
    let bar_c = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      bar_c.wait();
      let mut round = 0usize;
      while !done_c.load(Ordering::Acquire) || round == 0 {
        for k in 0..PAGES {
          let idx = (k + t * 23 + round) % PAGES;
          let path = match (idx + t) % 3 {
            0 => format!("pages/p{idx}.cordis"),
            1 => format!("./pages/p{idx}.cordis"),
            _ => format!("pages/../pages//p{idx}.cordis"),
          };
          match svc_c.render(&path, &HashMap::new()) {
            Ok(resp) => {
              let v1 = format!("<div data-i=\"{idx}\"><em>v1</em></div>");
              let v2 = format!("<div data-i=\"{idx}\"><em>v2</em></div>");
              assert!(resp.html == v1 || resp.html == v2, "corrupted html for {path}: {}", resp.html);
            }
            Err(TemplateError::Cache(_)) => {}
            Err(e) => panic!("unexpected render error for {path}: {e}"),
          }
        }
        let _ = svc_c.render_context();
        round += 1;
      }
    }));
  }

  barrier.wait();
  for step in 0..6 {
    let ver = if step % 2 == 0 { "v2" } else { "v1" };
    svc.register_template("shared/Tag.cordis", &format!("<em>{ver}</em>")).unwrap();
    // Also exercise single-template invalidation + re-insertion on a subset of pages.
    let target = format!("pages/p{}.cordis", step * 7 % PAGES);
    {
      let cache_arc = svc.cache();
      let mut cache = cache_arc.write().unwrap();
      cache.invalidate_path(&target);
    }
    let idx = step * 7 % PAGES;
    svc.register_template(&target, &format!("---\nimport Tag from \"../shared/Tag.cordis\";\n---\n<div data-i=\"{idx}\"><Tag /></div>")).unwrap();
    std::thread::yield_now();
  }
  svc.register_template("shared/Tag.cordis", "<em>v2</em>").unwrap();
  done.store(true, Ordering::Release);

  for h in handles {
    h.join().unwrap();
  }

  // Final steady state: every page renders v2 consistently via both normalized and un-normalized paths.
  for i in 0..PAGES {
    let expected = format!("<div data-i=\"{i}\"><em>v2</em></div>");
    assert_eq!(svc.render(format!("pages/p{i}.cordis"), &HashMap::new()).unwrap().html, expected);
    assert_eq!(svc.render(format!("./pages/../pages/p{i}.cordis"), &HashMap::new()).unwrap().html, expected);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_remove_dir_uses_prefix_index_for_nested_transitive_and_reinsert_invalidation() {
  use std::sync::{Arc, Mutex, RwLock};

  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  let root_url = url::Url::parse("mem:///site/templates").unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(512);

  // Populate many unrelated templates plus prefix-colliding siblings (`blog2` vs `blog`).
  for i in 0..200 {
    cache.compile_and_insert(format!("/site/templates/other/d{i}/page.cordis"), &format!("<p>{i}</p>")).unwrap();
  }
  cache.compile_and_insert("/site/templates/blog2/post.cordis", "<article>keep-abs</article>").unwrap();
  cache.compile_and_insert("blog2/post.cordis", "<article>keep-rel</article>").unwrap();

  // Populate nested templates under `/site/templates/blog` (absolute and relative) + an external reverse dependent.
  let a = cache.compile_and_insert("/site/templates/blog/a.cordis", "<p>a</p>").unwrap().id;
  let deep = cache.compile_and_insert("/site/templates/blog/sub/deep/b.cordis", "<b>b</b>").unwrap().id;
  let rel = cache.compile_and_insert("blog/rel.cordis", "<i>rel</i>").unwrap().id;
  let page = cache.compile_and_insert("/site/templates/pages/index.cordis", "---\nimport B from \"../blog/sub/deep/b.cordis\";\n---\n<main><B /></main>").unwrap().id;

  let cache = Arc::new(RwLock::new(cache));
  let events = Arc::new(Mutex::new(Vec::new()));
  let events_cb = Arc::clone(&events);
  let tpl_watcher = TemplateWatcher::attach(
    Arc::clone(&watcher),
    Arc::clone(&cache),
    Some(Arc::new(move |inv| {
      events_cb.lock().unwrap().push(inv);
    })),
  );

  // 1. Removing `/site/templates/blog` evicts nested abs/rel entries + transitive dependent, preserving `blog2` and `other/*`.
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::RemoveDir });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/site/templates/blog/a.cordis").is_none());
    assert!(c.get_by_path("/site/templates/blog/sub/deep/b.cordis").is_none());
    assert!(c.get_by_path("blog/rel.cordis").is_none());
    assert!(c.get_by_path("/site/templates/pages/index.cordis").is_none(), "transitive dependent outside removed dir must be evicted");
    assert!(c.get_by_path("/site/templates/blog2/post.cordis").is_some(), "prefix-colliding sibling dir must survive");
    assert!(c.get_by_path("blog2/post.cordis").is_some(), "relative prefix-colliding sibling dir must survive");
    for i in [0, 50, 123, 199] {
      assert!(c.get_by_path(format!("/site/templates/other/d{i}/page.cordis")).is_some());
    }
  }
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 1);
    for expected_id in [a, deep, rel, page] {
      assert!(evs[0].invalidated.contains(&expected_id), "missing invalidated id {expected_id:?}");
    }
    assert_eq!(evs[0].invalidated.len(), 4);
  }

  // 2. Removing a non-existent directory is a clean no-op.
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/nonexistent").unwrap(), kind: WatchEventKind::RemoveDir });
  assert!(events.lock().unwrap().last().unwrap().invalidated.is_empty());

  // 3. Re-inserting into the previously removed directory and removing again verifies dir_index stays consistent.
  //    `deep` and its reverse dependent `page` were already pruned on the first RemoveDir, so removing `blog` again
  //    only invalidates `a2` and `rel2`.
  let (a2, rel2) = {
    let mut c = cache.write().unwrap();
    let a2 = c.compile_and_insert("/site/templates/blog/a.cordis", "<p>a2</p>").unwrap().id;
    let rel2 = c.compile_and_insert("blog/rel.cordis", "<i>rel2</i>").unwrap().id;
    (a2, rel2)
  };
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::RemoveDir });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/site/templates/blog/a.cordis").is_none());
    assert!(c.get_by_path("blog/rel.cordis").is_none());
    assert!(c.get_by_path("/site/templates/blog2/post.cordis").is_some());
  }
  {
    let evs = events.lock().unwrap();
    let last = evs.last().unwrap();
    for expected_id in [a2, rel2] {
      assert!(last.invalidated.contains(&expected_id), "missing invalidated id {expected_id:?}");
    }
    assert_eq!(last.invalidated.len(), 2);
  }

  // Re-inserting `a3` and removing `blog` again only touches `a3`.
  let a3 = {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("/site/templates/blog/a.cordis", "<p>a3</p>").unwrap().id
  };
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::RemoveDir });
  {
    let evs = events.lock().unwrap();
    let last = evs.last().unwrap();
    assert_eq!(last.invalidated, vec![a3]);
  }

  tpl_watcher.dispose();
  watcher.dispose();
}

#[test]
fn invalidation_reload_and_removal_leave_zero_orphans_or_stale_rdeps() {
  let mut cache = TemplateCache::new();

  // 1. Multi-hop chain: Page -> Card -> Badge. Invalidating Badge prunes all 3 entries and edges.
  let badge = cache.compile_and_insert("c/Badge.cordis", "<span>{x}</span>").unwrap().id;
  let card = cache.compile_and_insert("c/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<div><Badge /></div>").unwrap().id;
  let page = cache.compile_and_insert("p/Page.cordis", "---\nimport Card from \"../c/Card.cordis\";\n---\n<main><Card /></main>").unwrap().id;
  assert_eq!(cache.entry_count(), 3);

  let inv = cache.invalidate_path("c/Badge.cordis");
  assert!(inv.contains(&badge) && inv.contains(&card) && inv.contains(&page));
  assert_eq!(cache.entry_count(), 0, "all invalidated nodes in chain must be pruned");
  assert!(cache.invalidate_path("c/Badge.cordis").is_empty());
  assert!(cache.invalidate_path("c/Card.cordis").is_empty());
  assert!(cache.invalidate_path("p/Page.cordis").is_empty());

  // 2. Reloading a leaf evicts and prunes reverse dependents while keeping the reloaded leaf clean (no stale rdeps).
  let badge2 = cache.compile_and_insert("c/Badge.cordis", "<span>v1</span>").unwrap().id;
  let card2 = cache.compile_and_insert("c/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<div><Badge /></div>").unwrap().id;
  let page2 = cache.compile_and_insert("p/Page.cordis", "---\nimport Card from \"../c/Card.cordis\";\n---\n<main><Card /></main>").unwrap().id;
  let (_, affected) = cache.reload_source("c/Badge.cordis", "<b>v2</b>").unwrap();
  assert!(affected.contains(&badge2) && affected.contains(&card2) && affected.contains(&page2));
  assert_eq!(cache.entry_count(), 1, "only reloaded leaf should remain in entries");
  assert!(cache.invalidate_path("c/Card.cordis").is_empty());
  assert!(cache.invalidate_path("p/Page.cordis").is_empty());
  // A second reload of Badge must only affect Badge itself (no stale rdeps edges to pruned Card/Page).
  let (_, affected2) = cache.reload_source("c/Badge.cordis", "<i>v3</i>").unwrap();
  assert_eq!(affected2, vec![badge2]);

  // 3. Removing a root dependency with multiple reverse dependents prunes the entire graph.
  cache.compile_and_insert("c/Card.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<div><Badge /></div>").unwrap();
  cache.compile_and_insert("p/Page.cordis", "---\nimport Card from \"../c/Card.cordis\";\n---\n<main><Card /></main>").unwrap();
  let removed = cache.remove_path("c/Badge.cordis");
  assert_eq!(removed.len(), 3);
  assert_eq!(cache.entry_count(), 0, "remove_path must prune root and all evicted reverse dependents");
}

#[tokio::test]
async fn resolved_scoped_cache_is_bounded_per_shard_under_high_namespace_cardinality() {
  use cordis_template::{DEFAULT_MAX_SCOPED_PER_SHARD, TemplateInterceptMeta, TemplateRequest, template_component_with_config};

  let cap = 16usize;
  assert_eq!(DEFAULT_MAX_SCOPED_PER_SHARD, 256);

  let app = cordis_core::Context::new();
  let fiber = app.use_component(template_component_with_config(TemplateConfig { max_scoped_per_shard: cap, max_artifacts: 2048, ..TemplateConfig::default() })).unwrap();
  fiber.await_active().await.unwrap();
  let root_svc = app.get_service::<TemplateService>().unwrap();

  // Register a single shared path under many distinct tenant namespaces that all map to the SAME shard via the same normalized path.
  // Specifically, register `tenants/ns{i}/page.cordis` across 600 namespaces so multiple namespaces hit every shard,
  // and also hit a single path with 128 distinct parent namespaces (`a`, `a/b`, etc.) to saturate one shard directly.
  let deep_path = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/page.cordis";
  root_svc.register_template(deep_path, "<p>deep</p>").unwrap();
  for i in 0..400 {
    root_svc.register_template(format!("t{i}/page.cordis"), &format!("<p>{i}</p>")).unwrap();
  }

  // Invoke with 400 distinct namespaces.
  for i in 0..400 {
    let ns = format!("t{i}");
    let scoped = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(ns) }).get_service::<TemplateService>().unwrap();
    let resp = scoped.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }).unwrap();
    assert_eq!(resp.html, format!("<p>{i}</p>"));
  }

  // Also invoke the exact same target path `deep_path` from 20 distinct ancestor namespaces (all guaranteed to hash to the same shard).
  let segs: Vec<&str> = deep_path.split('/').collect();
  for depth in 1..segs.len() {
    let ns = segs[..depth].join("/");
    let rel = segs[depth..].join("/");
    let scoped = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(ns) }).get_service::<TemplateService>().unwrap();
    let resp = scoped.call(TemplateRequest { path: rel, props: HashMap::new() }).unwrap();
    assert_eq!(resp.html, "<p>deep</p>");
  }

  let max_shard = root_svc.cache().read().unwrap().scoped_resolved_max_shard_len();
  assert!(max_shard <= cap, "expected per-shard scoped entries <= {cap}, got {max_shard}");
  assert!(max_shard > 0, "expected scoped cache to hold live entries");

  // Re-invoking an evicted early namespace still succeeds cleanly by repopulating on miss.
  let scoped0 = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("t0".into()) }).get_service::<TemplateService>().unwrap();
  assert_eq!(scoped0.call(TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }).unwrap().html, "<p>0</p>");
  assert!(root_svc.cache().read().unwrap().scoped_resolved_max_shard_len() <= cap);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_reads_proceed_while_register_template_compiles_large_template() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Barrier};

  let svc = Arc::new(TemplateService::new());
  svc.register_template("hot/Leaf.cordis", "<span>{v}</span>").unwrap();
  svc.register_template("hot/Page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf v={v} /></div>").unwrap();

  // Build a large valid template (~400 KiB) so compilation takes measurable CPU time outside the write lock.
  let mut big_src = String::with_capacity(420 * 1024);
  big_src.push_str("<section>");
  for i in 0..4_000 {
    big_src.push_str(&format!("<div class=\"item\" data-i=\"{i}\">{{#if ok}}<span>{{v}}-{i}</span>{{/if}}</div>"));
  }
  big_src.push_str("</section>");

  let start = Arc::new(Barrier::new(3));
  let done = Arc::new(AtomicBool::new(false));
  let path_reads = Arc::new(AtomicUsize::new(0));
  let render_reads = Arc::new(AtomicUsize::new(0));

  let s1 = Arc::clone(&svc);
  let b1 = Arc::clone(&start);
  let d1 = Arc::clone(&done);
  let c1 = Arc::clone(&path_reads);
  let t_get = std::thread::spawn(move || {
    b1.wait();
    while !d1.load(Ordering::Relaxed) {
      assert!(s1.get_by_path("hot/Page.cordis").is_some());
      c1.fetch_add(1, Ordering::Relaxed);
    }
  });

  let s2 = Arc::clone(&svc);
  let b2 = Arc::clone(&start);
  let d2 = Arc::clone(&done);
  let c2 = Arc::clone(&render_reads);
  let t_render = std::thread::spawn(move || {
    let p = props([("v", TemplateValue::from("ok"))]);
    b2.wait();
    while !d2.load(Ordering::Relaxed) {
      assert_eq!(s2.render("hot/Page.cordis", &p).unwrap().html, "<div><span>ok</span></div>");
      c2.fetch_add(1, Ordering::Relaxed);
    }
  });

  start.wait();
  let outcome = svc.register_template("pages/Big.cordis", &big_src).unwrap();
  assert_eq!(outcome.status, CacheStatus::Compiled);
  done.store(true, Ordering::Relaxed);

  t_get.join().unwrap();
  t_render.join().unwrap();

  assert!(path_reads.load(Ordering::Relaxed) > 0, "expected get_by_path reads during compilation");
  assert!(render_reads.load(Ordering::Relaxed) > 0, "expected render reads during compilation");
  assert!(svc.get_by_path("pages/Big.cordis").is_some());

  // Re-registering the same source hits the lock::read Unchanged fast path.
  let unchanged = svc.register_template("pages/Big.cordis", &big_src).unwrap();
  assert_eq!(unchanged.status, CacheStatus::Unchanged);
  assert_eq!(svc.cache().read().unwrap().skip_count(), 1);
}

#[tokio::test]
async fn nested_template_intercept_enforces_monotonic_fail_closed_confinement() {
  let none = TemplateInterceptMeta::default();
  let ta = TemplateInterceptMeta { namespace: Some("tenant_a".into()) };
  let ta_sub = TemplateInterceptMeta { namespace: Some("tenant_a/widgets".into()) };
  let tb = TemplateInterceptMeta { namespace: Some("tenant_b".into()) };
  let ta2 = TemplateInterceptMeta { namespace: Some("tenant_a2".into()) };
  let denied = TemplateInterceptMeta { namespace: Some(String::new()) };

  // 1. Direct monotonic intersection laws.
  assert_eq!(none.intersect(&none), none);
  assert_eq!(ta.intersect(&none), ta);
  assert_eq!(none.intersect(&TemplateInterceptMeta { namespace: Some("./tenant_a/".into()) }), ta);
  assert_eq!(ta.intersect(&ta_sub), ta_sub);
  assert_eq!(ta_sub.intersect(&ta), ta_sub);
  assert_eq!(ta.intersect(&tb), denied);
  assert_eq!(ta.intersect(&ta2), denied);
  for bad in ["", "   ", ".", "./.", "../other", "tenant_a/../tenant_b", "/tenant_a", "tenant_a\\widgets", "tenant_a\0widgets"] {
    let invalid = TemplateInterceptMeta { namespace: Some(bad.into()) };
    assert_eq!(none.intersect(&invalid), denied, "single invalid `{bad:?}` must fail closed");
    assert_eq!(ta.intersect(&invalid), denied, "nested invalid `{bad:?}` must fail closed");
    assert_eq!(denied.intersect(&ta), denied, "denied state must remain sticky");
    assert_eq!(denied.intersect(&none), denied, "denied state intersected with None must remain sticky");
  }

  // 2. Runtime CallableService::invoke enforcement across nested contexts.
  let (app, root_svc) = start_template_service().await;
  root_svc.register_template("tenant_a/home.cordis", "<p>a-home</p>").unwrap();
  root_svc.register_template("tenant_a/widgets/card.cordis", "<p>a-card</p>").unwrap();
  root_svc.register_template("tenant_b/secret.cordis", "<p>b-secret</p>").unwrap();

  let call_path = |ctx: &cordis_core::Context, path: &str| {
    let svc = ctx.get_service::<TemplateService>().unwrap();
    svc.call(TemplateRequest { path: path.into(), props: HashMap::new() })
  };

  // Narrowing: tenant_a -> tenant_a/widgets allows card.cordis, blocks home.cordis.
  let outer_a = app.intercept::<TemplateService>(ta.clone());
  let narrowed = outer_a.intercept::<TemplateService>(ta_sub.clone());
  assert_eq!(call_path(&narrowed, "card.cordis").unwrap().html, "<p>a-card</p>");
  assert!(matches!(call_path(&narrowed, "home.cordis"), Err(TemplateError::Cache(_))));

  // Inner None retains outer tenant_a confinement.
  let inner_none = outer_a.intercept::<TemplateService>(none.clone());
  assert_eq!(call_path(&inner_none, "home.cordis").unwrap().html, "<p>a-home</p>");
  assert!(matches!(call_path(&inner_none, "tenant_b/secret.cordis"), Err(TemplateError::Cache(_))));
  assert!(matches!(call_path(&inner_none, "../tenant_b/secret.cordis"), Err(TemplateError::Cache(_))));

  // Inner wider ancestor (tenant_a/widgets -> tenant_a) retains narrower tenant_a/widgets.
  let outer_sub = app.intercept::<TemplateService>(ta_sub.clone());
  let widen_attempt = outer_sub.intercept::<TemplateService>(ta.clone());
  assert_eq!(call_path(&widen_attempt, "card.cordis").unwrap().html, "<p>a-card</p>");
  assert!(matches!(call_path(&widen_attempt, "home.cordis"), Err(TemplateError::Cache(_))));

  // Single Some("") fails closed instead of granting unrestricted access.
  let single_empty = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(String::new()) });
  assert!(matches!(call_path(&single_empty, "tenant_a/home.cordis"), Err(TemplateError::Cache(_))));

  // Nested empty, disjoint, or traversal namespaces fail closed.
  for bad_ns in ["", "tenant_b", "../other", "/tenant_a", "tenant_a\\widgets", "tenant_a\0"] {
    let escaped = outer_a.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(bad_ns.into()) });
    assert!(matches!(call_path(&escaped, "home.cordis"), Err(TemplateError::Cache(_))), "expected fail-closed Cache error for nested `{bad_ns:?}`");
    assert!(matches!(call_path(&escaped, "tenant_a/home.cordis"), Err(TemplateError::Cache(_))), "expected fail-closed Cache error for nested `{bad_ns:?}`");
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mount_template_route_respects_nested_monotonic_intercepts() {
  use cordis_template::mount_template_route;

  use crate::{inject_bytes, start_server_with_templates};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("tenant_a/home.cordis", "<p>a-home</p>").unwrap();
  svc.register_template("tenant_a/widgets/card.cordis", "<p>a-card</p>").unwrap();
  svc.register_template("tenant_b/secret.cordis", "<p>b-secret</p>").unwrap();

  let outer_a = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let inner_none = outer_a.intercept::<TemplateService>(TemplateInterceptMeta { namespace: None });
  let _route = mount_template_route(&inner_none, "/a", "home.cordis", |_| HashMap::new()).unwrap();
  let (status, _, body) = inject_bytes(&server, "/a").await;
  assert_eq!(status, 200);
  assert_eq!(body, "<p>a-home</p>");

  // Disjoint or empty nested intercept fails closed at mount time.
  let disjoint = outer_a.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_b".into()) });
  assert!(matches!(mount_template_route(&disjoint, "/bad1", "secret.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));
  let empty = outer_a.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(String::new()) });
  assert!(matches!(mount_template_route(&empty, "/bad2", "tenant_a/home.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_handles_create_dir_and_non_root_wildcard_events_in_o1() {
  use std::sync::{Arc, Mutex, RwLock};

  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  let root_url = url::Url::parse("mem:///site/templates").unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let mut cache = TemplateCache::new();
  let a = cache.compile_and_insert("/site/templates/blog/a.cordis", "<p>a</p>").unwrap().id;
  let rel = cache.compile_and_insert("blog/rel.cordis", "<p>rel</p>").unwrap().id;
  let page = cache.compile_and_insert("/site/templates/pages/home.cordis", "---\nimport A from \"../blog/a.cordis\";\n---\n<main><A /></main>").unwrap().id;
  let sibling = cache.compile_and_insert("/site/templates/blog2/keep.cordis", "<p>keep</p>").unwrap().id;
  let fresh_user = cache.compile_and_insert("/site/templates/pages/use_fresh.cordis", "---\nimport F from \"../fresh/Comp.cordis\";\n---\n<div><F /></div>").unwrap().id;
  assert!(sibling.0 > 0);

  let cache = Arc::new(RwLock::new(cache));
  let events = Arc::new(Mutex::new(Vec::new()));
  let events_cb = Arc::clone(&events);
  let tpl_watcher = TemplateWatcher::attach(
    Arc::clone(&watcher),
    Arc::clone(&cache),
    Some(Arc::new(move |inv| {
      events_cb.lock().unwrap().push(inv);
    })),
  );

  // 1. CreateDir on a directory with an unresolved import stub invalidates the dependent page.
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/fresh").unwrap(), kind: WatchEventKind::CreateDir });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/site/templates/pages/use_fresh.cordis").is_none());
    assert!(c.get_by_path("/site/templates/blog2/keep.cordis").is_some());
  }
  assert!(events.lock().unwrap().last().unwrap().invalidated.contains(&fresh_user));

  // 2. CreateDir on an existing directory invalidates entries under it + transitive dependents while keeping siblings.
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::CreateDir });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/site/templates/blog/a.cordis").is_none());
    assert!(c.get_by_path("blog/rel.cordis").is_none());
    assert!(c.get_by_path("/site/templates/pages/home.cordis").is_none());
    assert!(c.get_by_path("/site/templates/blog2/keep.cordis").is_some());
  }
  {
    let evs = events.lock().unwrap();
    let last = evs.last().unwrap();
    assert!(last.invalidated.contains(&a) && last.invalidated.contains(&rel) && last.invalidated.contains(&page));
  }

  // 3. Re-insert and emit non-root WatchEventKind::Any on `/site/templates/blog`.
  let (a2, page2) = {
    let mut c = cache.write().unwrap();
    let a2 = c.compile_and_insert("/site/templates/blog/a.cordis", "<p>a2</p>").unwrap().id;
    let page2 = c.compile_and_insert("/site/templates/pages/home.cordis", "---\nimport A from \"../blog/a.cordis\";\n---\n<main><A /></main>").unwrap().id;
    (a2, page2)
  };
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::Any });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/site/templates/blog/a.cordis").is_none());
    assert!(c.get_by_path("/site/templates/pages/home.cordis").is_none());
    assert!(c.get_by_path("/site/templates/blog2/keep.cordis").is_some());
  }
  {
    let evs = events.lock().unwrap();
    let last = evs.last().unwrap();
    assert!(last.invalidated.contains(&a2) && last.invalidated.contains(&page2));
  }

  tpl_watcher.dispose();
  watcher.dispose();
}

#[test]
fn cache_caps_intern_path_unbound_records_and_prunes_on_shrink_and_invalidation() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(4);

  for i in 0..500 {
    cache.intern_path(format!("ghost/p{i}.cordis"));
  }
  assert!(cache.entry_count() <= 8, "unbound interned paths must be capped, got {}", cache.entry_count());

  // Shrinking max_artifacts prunes excess unbound records immediately.
  cache.set_max_artifacts(2);
  assert!(cache.entry_count() <= 4, "shrinking cap must prune unbound records, got {}", cache.entry_count());

  // Explicitly invalidating an unbound interned path prunes it cleanly.
  let before = cache.entry_count();
  cache.intern_path("ghost/explicit.cordis");
  assert!(!cache.invalidate_path("ghost/explicit.cordis").is_empty());
  assert!(cache.entry_count() <= before);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn clock_eviction_retains_hot_hits_under_concurrent_rendering_and_shrinking() {
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::sync::{Arc, Barrier};

  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_artifacts: 4, ..TemplateConfig::default() }));
  svc.register_template("hot/Leaf.cordis", "<b>hot</b>").unwrap();
  svc.register_template("hot/Page.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<main><Leaf /></main>").unwrap();
  svc.register_template("cold/Init0.cordis", "<p>0</p>").unwrap();
  svc.register_template("cold/Init1.cordis", "<p>1</p>").unwrap();

  // Warm ResolvedCache for hot/Page.cordis.
  assert_eq!(svc.render("hot/Page.cordis", &HashMap::new()).unwrap().html, "<main><b>hot</b></main>");

  let start = Arc::new(Barrier::new(3));
  let stop = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::new();
  for _ in 0..2 {
    let s = Arc::clone(&svc);
    let b = Arc::clone(&start);
    let st = Arc::clone(&stop);
    readers.push(std::thread::spawn(move || {
      b.wait();
      while !st.load(Ordering::Relaxed) {
        let html = s.render("hot/Page.cordis", &HashMap::new()).unwrap().html;
        assert_eq!(html, "<main><b>hot</b></main>");
      }
    }));
  }

  start.wait();
  for i in 0..64 {
    // Let concurrent readers refresh hot bits between eviction sweeps.
    assert_eq!(svc.render("hot/Page.cordis", &HashMap::new()).unwrap().html, "<main><b>hot</b></main>");
    svc.register_template(format!("cold/Churn{i}.cordis"), &format!("<p>c{i}</p>")).unwrap();
    if i % 8 == 0 {
      svc.cache().write().unwrap().set_max_artifacts(3);
      svc.cache().write().unwrap().set_max_artifacts(4);
    }
  }
  stop.store(true, Ordering::Relaxed);
  for r in readers {
    r.join().unwrap();
  }

  assert!(svc.get_by_path("hot/Page.cordis").is_some(), "hot page should survive CLOCK eviction");
  assert!(svc.get_by_path("hot/Leaf.cordis").is_some(), "hot leaf component should survive CLOCK eviction");
}

#[test]
fn bind_caps_missing_import_unbound_entries_and_preserves_bound_edges() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(4);
  let max_unbound = cache.max_artifacts() * 2;

  // 1. A single template referencing many non-existent imports must respect max_unbound().
  let mut many_imports = String::from("---\n");
  for i in 0..60 {
    many_imports.push_str(&format!("import M{i} from \"./missing_{i}.cordis\";\n"));
  }
  many_imports.push_str("---\n<p>single</p>");
  cache.compile_and_insert("pages/single.cordis", &many_imports).unwrap();
  assert!(cache.get_by_path("pages/single.cordis").is_some());
  assert!(cache.entry_count() <= 1 + max_unbound, "unbound missing imports must be capped, got {}", cache.entry_count());

  // 2. Multiple bound templates referencing many non-existent imports must stay within bound + max_unbound
  //    while preserving bound entries and active dependency edges to real components.
  cache.invalidate_path("pages/single.cordis");
  let real = cache.compile_and_insert("components/Real.cordis", "<b>real</b>").unwrap();
  for page_idx in 0..3 {
    let mut src = String::from("---\nimport Real from \"../components/Real.cordis\";\n");
    for i in 0..30 {
      src.push_str(&format!("import G{i} from \"../ghost/p{page_idx}_m{i}.cordis\";\n"));
    }
    src.push_str("---\n<main><Real /></main>");
    cache.compile_and_insert(format!("pages/p{page_idx}.cordis"), &src).unwrap();
    assert!(cache.entry_count() <= 4 + max_unbound, "entry_count exceeded bound + max_unbound: {}", cache.entry_count());
  }

  // Bound templates remain intact and active dependency edges to `Real.cordis` still invalidate dependents.
  assert!(cache.get_by_path("components/Real.cordis").is_some());
  assert!(cache.get_by_path("pages/p0.cordis").is_some());
  assert!(cache.get_by_path("pages/p1.cordis").is_some());
  assert!(cache.get_by_path("pages/p2.cordis").is_some());

  let invalidated = cache.invalidate_path("components/Real.cordis");
  assert!(invalidated.contains(&real.id));
  assert!(cache.get_by_path("pages/p0.cordis").is_none());
  assert!(cache.get_by_path("pages/p1.cordis").is_none());
  assert!(cache.get_by_path("pages/p2.cordis").is_none());

  // 3. Repeated re-binds of a path with distinct missing imports remain bounded and shrink cleanly.
  for round in 0..20 {
    let mut src = String::from("---\n");
    for i in 0..12 {
      src.push_str(&format!("import R{i} from \"./round_{round}_m{i}.cordis\";\n"));
    }
    src.push_str(&format!("---\n<p>round-{round}</p>"));
    cache.compile_and_insert("pages/churn.cordis", &src).unwrap();
    assert!(cache.entry_count() <= 1 + max_unbound, "re-bind churn exceeded cap: {}", cache.entry_count());
  }

  cache.set_max_artifacts(2);
  assert!(cache.entry_count() <= 2 + 4, "shrinking cap must bound entries, got {}", cache.entry_count());
}

#[test]
fn clock_eviction_second_chance_and_bounds_under_pressure() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(4);

  cache.compile_and_insert("a.cordis", "<p>a</p>").unwrap();
  cache.compile_and_insert("b.cordis", "<p>b</p>").unwrap();
  cache.compile_and_insert("c.cordis", "<p>c</p>").unwrap();
  cache.compile_and_insert("d.cordis", "<p>d</p>").unwrap();

  // Touch `a` and `b` so they get a CLOCK second chance.
  assert!(cache.get_by_path("a.cordis").is_some());
  assert!(cache.get_by_path("b.cordis").is_some());

  // Inserting `e` and `f` sweeps past `a` and `b` (clearing their reference bits and requeuing them)
  // and evicts unreferenced `c` and `d`. Queue order becomes [a(0), b(0), e(0), f(0)].
  cache.compile_and_insert("e.cordis", "<p>e</p>").unwrap();
  cache.compile_and_insert("f.cordis", "<p>f</p>").unwrap();
  assert!(cache.get_by_path("c.cordis").is_none(), "unreferenced c should be evicted");
  assert!(cache.get_by_path("d.cordis").is_none(), "unreferenced d should be evicted");
  assert_eq!(cache.artifact_count(), 4);
  assert_eq!(cache.entry_count(), 4);

  // Without re-touching `a` or `b`, inserting `g` and `h` must now evict `a` and `b`
  // (proving their second-chance reference bits were cleared on the prior sweep).
  cache.compile_and_insert("g.cordis", "<p>g</p>").unwrap();
  cache.compile_and_insert("h.cordis", "<p>h</p>").unwrap();
  assert!(cache.get_by_path("a.cordis").is_none(), "a should be evicted once its second chance is consumed");
  assert!(cache.get_by_path("b.cordis").is_none(), "b should be evicted once its second chance is consumed");
  assert!(cache.get_by_path("e.cordis").is_some(), "e should still be present");
  assert!(cache.get_by_path("f.cordis").is_some(), "f should still be present");
  assert_eq!(cache.artifact_count(), 4);
  assert_eq!(cache.entry_count(), 4);
}

#[test]
fn template_cache_validates_dependency_endpoints_and_prunes_orphans() {
  use std::collections::HashSet;

  use cordis_template::TemplateId;

  let mut cache = TemplateCache::new();
  let parent = cache.compile_and_insert("parent.cordis", "<p>parent</p>").unwrap().id;
  let child = cache.compile_and_insert("child.cordis", "<p>child</p>").unwrap().id;
  let ghost_parent = TemplateId(999_999);
  let ghost_dep = TemplateId(888_888);

  // 1. add_dependency ignores unknown parents, unknown deps, and self-edges.
  cache.add_dependency(ghost_parent, child);
  cache.add_dependency(parent, ghost_dep);
  cache.add_dependency(child, child);

  // Evict parent, then attempt to add_dependency and set_dependencies from the evicted parent.
  cache.invalidate(parent);
  assert!(cache.get_by_id(parent).is_none());
  cache.add_dependency(parent, child);
  cache.set_dependencies(parent, HashSet::from([child]));

  // Invalidating child must now fully prune it so entry_count() drops to 0 (no ghost parent leaked in rdeps).
  cache.invalidate(child);
  assert_eq!(cache.entry_count(), 0, "ghost parent IDs must not block orphan pruning");

  // 2. set_dependencies filters out self-edges and unknown targets while preserving valid edges.
  let a = cache.compile_and_insert("a.cordis", "<p>a</p>").unwrap().id;
  let b = cache.compile_and_insert("b.cordis", "<p>b</p>").unwrap().id;
  cache.set_dependencies(a, HashSet::from([a, b, ghost_dep]));
  let inv = cache.invalidate(b);
  assert!(inv.contains(&b) && inv.contains(&a), "valid edge a -> b must still invalidate a");
  assert_eq!(cache.entry_count(), 0, "all entries must be pruned after invalidation");

  // 3. Eviction under max_artifacts pressure also reclaims entries without leaking stubs.
  cache.set_max_artifacts(1);
  let x = cache.compile_and_insert("x.cordis", "<p>x</p>").unwrap().id;
  cache.add_dependency(ghost_parent, x);
  cache.set_dependencies(ghost_parent, HashSet::from([x]));
  let y = cache.compile_and_insert("y.cordis", "<p>y</p>").unwrap().id;
  assert!(cache.get_by_id(x).is_none());
  assert_eq!(cache.entry_count(), 1, "evicted x must be pruned when only ghost parents referenced it");
  cache.invalidate(y);
  assert_eq!(cache.entry_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_percent_decodes_virtual_urls_and_prioritizes_root_overflows() {
  use std::sync::{Arc, RwLock};
  use std::time::Duration;

  use cordis_fs::{Fs, MemoryFs, WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  // 1. MemoryFs watch events with percent-encoded spaces and Unicode paths evict matching entries while preserving unrelated roots.
  let fs = Fs::new();
  let _mount = fs.mount("mem://", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("mem:///my%20site/nested%20dir").await.unwrap();
  let file_url = "mem:///my%20site/nested%20dir/caf%C3%A9.cordis";
  fs.write_file(file_url, "<p>v1</p>").await.unwrap();

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  let seed = |cache: &Arc<RwLock<TemplateCache>>| {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("/my site/nested dir/café.cordis", "<p>abs</p>").unwrap();
    c.compile_and_insert("nested dir/café.cordis", "<p>rel</p>").unwrap();
    c.compile_and_insert("/other site/keep.cordis", "<p>keep</p>").unwrap();
  };
  seed(&cache);

  let notify = Arc::new(tokio::sync::Notify::new());
  let n = Arc::clone(&notify);
  let watcher = TemplateWatcher::watch(&fs, "mem:///my%20site", Arc::clone(&cache), Some(10), Some(Arc::new(move |_| n.notify_waiters()))).unwrap();

  // Edit triggers percent-decoded Modify invalidation.
  fs.write_file(file_url, "<p>v2</p>").await.unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let gone = {
        let c = cache.read().unwrap();
        c.get_by_path("/my site/nested dir/café.cordis").is_none() && c.get_by_path("nested dir/café.cordis").is_none()
      };
      if gone {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("timed out waiting for percent-encoded MemoryFs edit invalidation");
  assert!(cache.read().unwrap().get_by_path("/other site/keep.cordis").is_some(), "unrelated root must survive edit");

  // Remove triggers percent-decoded Remove invalidation.
  seed(&cache);
  fs.remove(file_url).await.unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let gone = {
        let c = cache.read().unwrap();
        c.get_by_path("/my site/nested dir/café.cordis").is_none() && c.get_by_path("nested dir/café.cordis").is_none()
      };
      if gone {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("timed out waiting for percent-encoded MemoryFs remove invalidation");
  assert!(cache.read().unwrap().get_by_path("/other site/keep.cordis").is_some(), "unrelated root must survive remove");
  watcher.dispose();

  // Synthetic MemoryFs overflow on percent-encoded root URL evicts nested + relative entries while keeping unrelated roots.
  let mem_root = url::Url::parse("mem:///my%20site").unwrap();
  let mem_overflow = Arc::new(Watcher::new(mem_root.clone(), WatchOptions::default()));
  let _mem_overflow_tpl = TemplateWatcher::attach(Arc::clone(&mem_overflow), Arc::clone(&cache), None);
  seed(&cache);
  mem_overflow.emit_event(WatchEvent { url: mem_root, kind: WatchEventKind::Any });
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/my site/nested dir/café.cordis").is_none());
    assert!(c.get_by_path("nested dir/café.cordis").is_none());
    assert!(c.get_by_path("/other site/keep.cordis").is_some());
  }
  mem_overflow.dispose();

  // 2. WatchEventKind::Any overflow on .astro and .cordis root directories evicts nested templates and relative keys.
  for (root_str, abs_nested, rel_nested) in
    [("file:///templates/site.astro", "/templates/site.astro/pages/index.cordis", "pages/index.cordis"), ("file:///templates/app.cordis", "/templates/app.cordis/pages/home.astro", "pages/home.astro")]
  {
    let root_url = url::Url::parse(root_str).unwrap();
    let w = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
    let c = Arc::new(RwLock::new(TemplateCache::new()));
    {
      let mut cw = c.write().unwrap();
      cw.compile_and_insert(abs_nested, "<p>abs</p>").unwrap();
      cw.compile_and_insert(rel_nested, "<p>rel</p>").unwrap();
      cw.compile_and_insert("/unrelated/keep.cordis", "<p>keep</p>").unwrap();
    }
    let _tw = TemplateWatcher::attach(Arc::clone(&w), Arc::clone(&c), None);
    w.emit_event(WatchEvent { url: root_url, kind: WatchEventKind::Any });
    let cr = c.read().unwrap();
    assert!(cr.get_by_path(abs_nested).is_none(), "nested abs template must be evicted on {root_str} root overflow");
    assert!(cr.get_by_path(rel_nested).is_none(), "relative template must be evicted on {root_str} root overflow");
    assert!(cr.get_by_path("/unrelated/keep.cordis").is_some(), "unrelated root must survive {root_str} root overflow");
    w.dispose();
  }

  // 3. Non-root WatchEventKind::Any on a .astro or .cordis subdirectory evicts nested templates while preserving siblings.
  let root_url = url::Url::parse("file:///templates").unwrap();
  let sub_w = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let sub_c = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut cw = sub_c.write().unwrap();
    cw.compile_and_insert("/templates/dir.astro/page.cordis", "<p>a</p>").unwrap();
    cw.compile_and_insert("dir.astro/page.cordis", "<p>a-rel</p>").unwrap();
    cw.compile_and_insert("/templates/dir.cordis/page.astro", "<p>b</p>").unwrap();
    cw.compile_and_insert("dir.cordis/page.astro", "<p>b-rel</p>").unwrap();
    cw.compile_and_insert("/templates/keep.cordis", "<p>keep</p>").unwrap();
  }
  let _sub_tw = TemplateWatcher::attach(Arc::clone(&sub_w), Arc::clone(&sub_c), None);
  sub_w.emit_event(WatchEvent { url: url::Url::parse("file:///templates/dir.astro").unwrap(), kind: WatchEventKind::Any });
  sub_w.emit_event(WatchEvent { url: url::Url::parse("file:///templates/dir.cordis").unwrap(), kind: WatchEventKind::Any });
  {
    let cr = sub_c.read().unwrap();
    assert!(cr.get_by_path("/templates/dir.astro/page.cordis").is_none());
    assert!(cr.get_by_path("dir.astro/page.cordis").is_none());
    assert!(cr.get_by_path("/templates/dir.cordis/page.astro").is_none());
    assert!(cr.get_by_path("dir.cordis/page.astro").is_none());
    assert!(cr.get_by_path("/templates/keep.cordis").is_some());
  }
  sub_w.dispose();
}

#[test]
fn unbound_queue_generation_tracking_preserves_fifo_order_and_bounds_under_churn() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(2);
  let max_unbound = cache.max_artifacts() * 2;

  // Parent imports Child (which starts unbound at the front of unbound_queue).
  cache.compile_and_insert("pages/parent.cordis", "---\nimport Child from \"./child.cordis\";\n---\n<Child />").unwrap();
  cache.intern_path("ghost/g0.cordis");
  cache.intern_path("ghost/g1.cordis");
  cache.intern_path("ghost/g2.cordis");
  assert_eq!(cache.entry_count(), 1 + max_unbound);

  // Bind Child, touch Parent so Parent survives CLOCK, then insert Filler to evict Child back to unbound.
  // Child still has Parent in rdeps, so Child is re-enqueued at the tail of unbound_queue with a fresh generation.
  cache.compile_and_insert("pages/child.cordis", "<p>v1</p>").unwrap();
  assert!(cache.get_by_path("pages/parent.cordis").is_some());
  cache.compile_and_insert("pages/filler.cordis", "<p>filler</p>").unwrap();
  assert!(cache.get_by_path("pages/child.cordis").is_none());
  assert!(cache.get_by_path("pages/parent.cordis").is_some());

  // Interning one more unbound path must skip the stale Child slot and prune the oldest live unbound entry (g0),
  // preserving Child's reverse-dependency edge to Parent.
  cache.intern_path("ghost/g3.cordis");
  assert!(cache.entry_count() <= 2 + max_unbound);
  let invalidated = cache.invalidate_path("pages/child.cordis");
  assert!(!invalidated.is_empty(), "Child should have survived FIFO pruning and kept Parent as a reverse dependent");
  assert!(cache.get_by_path("pages/parent.cordis").is_none(), "invalidating Child must still invalidate Parent");

  // Repeatedly binding and evicting a depended-on entry must stay bounded and amortized O(1) without retaining duplicates.
  cache.compile_and_insert("pages/parent.cordis", "---\nimport Child from \"./child.cordis\";\n---\n<Child />").unwrap();
  for i in 0..300 {
    assert!(cache.get_by_path("pages/parent.cordis").is_some());
    cache.compile_and_insert("pages/child.cordis", &format!("<p>c-{i}</p>")).unwrap();
    assert!(cache.get_by_path("pages/parent.cordis").is_some());
    cache.compile_and_insert(format!("pages/fill_{i}.cordis"), &format!("<p>f-{i}</p>")).unwrap();
    assert!(cache.get_by_path("pages/child.cordis").is_none());
    assert!(cache.entry_count() <= 2 + max_unbound, "entry_count exceeded cap during churn: {}", cache.entry_count());
  }
}

#[test]
fn cyclic_reload_source_tracks_surviving_unbound_entries_within_bounds() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(2);
  let max_unbound = cache.max_artifacts() * 2;

  for round in 0..20 {
    let a_src = format!("---\nimport B from \"./b_{round}.cordis\";\n---\n<p>a-{round}</p>");
    let b_src = format!("---\nimport A from \"./a.cordis\";\n---\n<p>b-{round}</p>");
    cache.compile_and_insert("cycle/a.cordis", &a_src).unwrap();
    cache.compile_and_insert(format!("cycle/b_{round}.cordis"), &b_src).unwrap();
    let (_, affected) = cache.reload_source("cycle/a.cordis", &format!("{a_src}\n<!-- reloaded {round} -->")).unwrap();
    assert!(affected.len() >= 2, "reloading A in cycle should invalidate B");
    assert!(cache.entry_count() <= 2 + max_unbound, "cyclic reload leaked unbound entries: {}", cache.entry_count());
  }
}

#[test]
fn missing_import_unbound_cap_enforced_at_min_capacity_and_service_errors() {
  // 1. Capacity 0 clamps to max_artifacts = 1 (max_unbound = 2).
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(0);
  assert_eq!(cache.max_artifacts(), 1);
  let max_unbound = cache.max_artifacts() * 2;
  assert_eq!(max_unbound, 2);

  // A template with duplicate, parent-dir, and many distinct missing imports stays strictly <= 1 + max_unbound.
  let mut src = String::from("---\n");
  for i in 0..25 {
    src.push_str(&format!("import Miss{i} from \"./missing_{i}.cordis\";\n"));
  }
  src.push_str("import Dup0 from \"./missing_0.cordis\";\n");
  src.push_str("import UpMiss from \"../shared/ghost.cordis\";\n");
  src.push_str("---\n<p>ok</p>");
  cache.compile_and_insert("pages/min_cap.cordis", &src).unwrap();
  assert_eq!(cache.artifact_count(), 1);
  assert!(cache.get_by_path("pages/min_cap.cordis").is_some());
  assert!(cache.entry_count() <= 1 + max_unbound, "expected <= {} entries at min cap, got {}", 1 + max_unbound, cache.entry_count());

  // Re-compiling the same path without imports prunes all remaining unbound stubs cleanly.
  cache.compile_and_insert("pages/min_cap.cordis", "<p>clean</p>").unwrap();
  assert_eq!(cache.artifact_count(), 1);
  assert_eq!(cache.entry_count(), 1);

  // 2. TemplateService enforces the same cap and surfaces deterministic Render errors for missing imports.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 2, ..TemplateConfig::default() });
  let mut svc_src = String::from("---\n");
  for i in 0..40 {
    svc_src.push_str(&format!("import Ghost{i} from \"./ghost_{i}.cordis\";\n"));
  }
  svc_src.push_str("---\n<Ghost0 />");
  svc.register_template("pages/broken_imports.cordis", &svc_src).unwrap();

  let entries = svc.cache().read().unwrap().entry_count();
  assert!(entries <= 1 + 2 * 2, "TemplateService exceeded unbound cap: {entries}");

  let err = svc.render("pages/broken_imports.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref msg) if msg.contains("Ghost0")), "expected missing component Render error for Ghost0, got {err:?}");
  assert_eq!(err.redacted_message(), "template render error");
}

#[test]
fn clock_eviction_handles_all_hot_sweep_and_sustained_cold_churn_under_load() {
  // 1. All-hot full sweep: every entry in the cache is referenced before a burst of inserts.
  //    CLOCK must sweep all hot entries once, clear their reference bits without livelocking,
  //    and evict in FIFO order while keeping artifact_count and entry_count strictly bounded.
  let cap = 8usize;
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(cap);
  for i in 0..cap {
    cache.compile_and_insert(format!("init/t{i}.cordis"), &format!("<p>init-{i}</p>")).unwrap();
  }
  // Mark every single entry as hot.
  for i in 0..cap {
    assert!(cache.get_by_path(format!("init/t{i}.cordis")).is_some());
  }
  // Burst-insert `cap` new entries: first insert clears all reference bits and evicts init/t0;
  // subsequent inserts evict init/t1..init/t7 in order.
  for i in 0..cap {
    cache.compile_and_insert(format!("burst/b{i}.cordis"), &format!("<p>burst-{i}</p>")).unwrap();
    assert_eq!(cache.artifact_count(), cap);
    assert_eq!(cache.entry_count(), cap);
  }
  for i in 0..cap {
    assert!(cache.get_by_path(format!("init/t{i}.cordis")).is_none(), "init/t{i} should have been evicted after second-chance sweep");
    assert!(cache.get_by_path(format!("burst/b{i}.cordis")).is_some(), "burst/b{i} should remain bound");
  }

  // 2. Sustained cold churn on TemplateService: 4 hot templates rendered via ResolvedCache survive
  //    200 cold template registrations at max_artifacts = 8.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 8, ..TemplateConfig::default() });
  for h in 0..4 {
    svc.register_template(format!("hot/h{h}.cordis"), &format!("<span>hot-{h}</span>")).unwrap();
  }
  for h in 0..4 {
    assert_eq!(svc.render(format!("hot/h{h}.cordis"), &HashMap::new()).unwrap().html, format!("<span>hot-{h}</span>"));
  }
  for c in 0..200 {
    // Re-render all 4 hot templates via ResolvedCache hits so their CLOCK bits refresh after eviction sweeps.
    for h in 0..4 {
      assert_eq!(svc.render(format!("hot/h{h}.cordis"), &HashMap::new()).unwrap().html, format!("<span>hot-{h}</span>"));
    }
    svc.register_template(format!("cold/c{c}.cordis"), &format!("<p>cold-{c}</p>")).unwrap();
    let guard = svc.cache();
    let c_ref = guard.read().unwrap();
    assert!(c_ref.artifact_count() <= 8, "artifact_count exceeded cap during churn: {}", c_ref.artifact_count());
    assert!(c_ref.entry_count() <= 8, "entry_count exceeded cap during churn: {}", c_ref.entry_count());
  }
  for h in 0..4 {
    assert!(svc.get_by_path(format!("hot/h{h}.cordis")).is_some(), "hot/h{h} must survive sustained cold churn");
    assert_eq!(svc.render(format!("hot/h{h}.cordis"), &HashMap::new()).unwrap().html, format!("<span>hot-{h}</span>"));
  }
}

#[test]
fn cache_and_value_boundary_error_paths_preserve_invariants() {
  use cordis_template::DEFAULT_MAX_JSON_DEPTH;

  // 1. Oversized template source is rejected without mutating cache entries or artifacts.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 4, max_source_bytes: 64, ..TemplateConfig::default() });
  svc.register_template("ok.cordis", "<p>small</p>").unwrap();
  let oversized = format!("<p>{}</p>", "x".repeat(128));
  let size_err = svc.register_template("too_big.cordis", &oversized).unwrap_err();
  assert!(matches!(size_err, TemplateError::Parse { .. }), "expected Parse error for oversized source, got {size_err:?}");
  assert_eq!(size_err.redacted_message(), "template parse error");
  assert!(svc.get_by_path("too_big.cordis").is_none());
  assert_eq!(svc.cache().read().unwrap().entry_count(), 1);

  // 2. Unknown template lookup returns Cache error whose redacted_message hides the raw path.
  let missing_err = svc.render("private/secret_tenant/missing.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(missing_err, TemplateError::Cache(_)));
  assert_eq!(missing_err.redacted_message(), "TEMPLATE_NOT_FOUND");
  assert!(!missing_err.redacted_message().contains("secret_tenant"));

  // 3. Shrinking capacity to 0 clamps to 1 and immediately prunes both bound and unbound entries.
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(5);
  for i in 0..5 {
    cache.compile_and_insert(format!("b{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
  }
  for i in 0..10 {
    cache.intern_path(format!("u{i}.cordis"));
  }
  cache.set_max_artifacts(0);
  assert_eq!(cache.max_artifacts(), 1);
  assert_eq!(cache.artifact_count(), 1);
  assert!(cache.entry_count() <= 3, "shrinking to 0 (clamped 1) must prune bound + unbound entries, got {}", cache.entry_count());

  // 4. Deeply nested TemplateValue::to_json_string() truncates at DEFAULT_MAX_JSON_DEPTH without needing unbounded_depth.
  let mut nested = TemplateValue::Int(42);
  for _ in 0..(DEFAULT_MAX_JSON_DEPTH + 16) {
    nested = TemplateValue::List(vec![nested]);
  }
  let json = nested.to_json_string();
  let expected_prefix = "[".repeat(DEFAULT_MAX_JSON_DEPTH);
  let expected_suffix = "]".repeat(DEFAULT_MAX_JSON_DEPTH);
  assert_eq!(json, format!("{expected_prefix}null{expected_suffix}"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn template_watcher_unrelated_any_events_avoid_write_lock_and_empty_callbacks() {
  use std::sync::{Arc, Mutex, RwLock};

  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  let root_url = url::Url::parse("mem:///site/templates").unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let mut cache = TemplateCache::new();
  let blog_id = cache.compile_and_insert("/site/templates/blog/post.cordis", "<article>hi</article>").unwrap().id;
  let cache = Arc::new(RwLock::new(cache));
  let events = Arc::new(Mutex::new(Vec::new()));
  let events_cb = Arc::clone(&events);
  let tpl_watcher = TemplateWatcher::attach(
    Arc::clone(&watcher),
    Arc::clone(&cache),
    Some(Arc::new(move |inv| {
      events_cb.lock().unwrap().push(inv);
    })),
  );

  // Hold a shared read lock while emitting unrelated non-template Any events.
  // If attach_inner tried to acquire a write lock on the same thread, this would deadlock.
  {
    let _read_guard = cache.read().unwrap();
    watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/assets/app.js").unwrap(), kind: WatchEventKind::Any });
    watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/unrelated_dir").unwrap(), kind: WatchEventKind::Any });
  }
  assert!(events.lock().unwrap().is_empty(), "unrelated Any events must not invoke on_inv with empty invalidated lists");
  assert!(cache.read().unwrap().get_by_path("/site/templates/blog/post.cordis").is_some());

  // A matching directory Any event still evicts templates under that directory and invokes on_inv.
  watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/templates/blog").unwrap(), kind: WatchEventKind::Any });
  assert!(cache.read().unwrap().get_by_path("/site/templates/blog/post.cordis").is_none());
  let evs = events.lock().unwrap();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated, vec![blog_id]);

  tpl_watcher.dispose();
  watcher.dispose();
}

#[test]
fn unbound_placeholder_pruning_invalidates_resolved_and_reattaches_on_compile() {
  // 1. Grandparent -> Parent -> Missing child: prune Missing via unbound churn, then compile Missing later.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 4, ..TemplateConfig::default() });
  svc.register_template("app/parent.cordis", "---\nimport Missing from \"./missing.cordis\";\n---\n<section><Missing /></section>").unwrap();
  svc.register_template("app/grandparent.cordis", "---\nimport Parent from \"./parent.cordis\";\n---\n<main><Parent /></main>").unwrap();

  // Populate `resolved` cache for both parent and grandparent before `missing.cordis` exists.
  let _ = svc.render("app/parent.cordis", &HashMap::new());
  let _ = svc.render("app/grandparent.cordis", &HashMap::new());

  // Churn unbound placeholders past `max_unbound` (4 * 2 = 8) so `app/missing.cordis` is pruned.
  {
    let cache = svc.cache();
    let mut c = cache.write().unwrap();
    for i in 0..20 {
      c.intern_path(format!("churn/u{i}.cordis"));
    }
  }

  // Re-populate `resolved` cache AFTER pruning, while `missing.cordis` is still missing.
  let _ = svc.render("app/parent.cordis", &HashMap::new());
  let _ = svc.render("app/grandparent.cordis", &HashMap::new());

  // Now compile `app/missing.cordis`: both parent and grandparent must be invalidated and render the new child!
  svc.register_template("app/missing.cordis", "<span>fresh</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &HashMap::new()).unwrap().html, "<section><span>fresh</span></section>");
  assert_eq!(svc.render("app/grandparent.cordis", &HashMap::new()).unwrap().html, "<main><section><span>fresh</span></section></main>");

  // Reloading `app/missing.cordis` again must still have restored reverse edges to parent & grandparent.
  let (_, affected) = svc.cache().write().unwrap().reload_source("app/missing.cordis", "<span>v2</span>").unwrap();
  assert!(affected.len() >= 3, "expected missing + parent + grandparent in reload affected set, got {affected:?}");

  // 2. Single template with more missing imports than `max_unbound` (max_artifacts=2 => max_unbound=4).
  let svc2 = TemplateService::with_config(TemplateConfig { max_artifacts: 2, ..TemplateConfig::default() });
  svc2
    .register_template(
      "many/page.cordis",
      "---\nimport A from \"./a.cordis\";\nimport B from \"./b.cordis\";\nimport C from \"./c.cordis\";\nimport D from \"./d.cordis\";\nimport E from \"./e.cordis\";\n---\n<div><A /></div>",
    )
    .unwrap();
  let _ = svc2.render("many/page.cordis", &HashMap::new());
  svc2.register_template("many/a.cordis", "<b>reattached-a</b>").unwrap();
  assert_eq!(svc2.render("many/page.cordis", &HashMap::new()).unwrap().html, "<div><b>reattached-a</b></div>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_template_routes_cancel_on_disconnect_and_bound_concurrency() {
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, mpsc};
  use std::time::Duration;

  use cordis_server::{Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route, template_component_with_config};

  use crate::{inject_bytes, inject_stream};

  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::from_secs(2), ..TemplateConfig::default() };
  let fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  fiber.await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();

  let ticks = Arc::new(AtomicUsize::new(0));
  let ticks_fn = Arc::clone(&ticks);
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
  let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
  let release_rx = Arc::new(Mutex::new(release_rx));
  svc.register_host_fn("slow_tick", move |_| {
    ticks_fn.fetch_add(1, Ordering::AcqRel);
    if let Some(tx) = entered_slot.lock().unwrap().take() {
      let _ = tx.send(());
      let _ = release_rx.lock().unwrap().recv();
    }
    Ok(TemplateValue::Int(1))
  });
  svc.register_template("slow.cordis", "{#each xs as x}{slow_tick(x)}{/each}").unwrap();
  svc.register_template("ok.cordis", "<p>{n}</p>").unwrap();

  let _r_slow = mount_template_route(&ctx, "/slow", "slow.cordis", |_| props([("xs", TemplateValue::List((0..200).map(TemplateValue::Int).collect()))])).unwrap();
  let _r_ok = mount_template_route(&ctx, "/ok", "ok.cordis", |_| props([("n", TemplateValue::Int(7))])).unwrap();
  let _r_stream = mount_template_stream_route(&ctx, "/ok-stream", "ok.cordis", |_| props([("n", TemplateValue::Int(9))])).unwrap();

  // Dropping an in-flight request triggers CancelOnDrop and aborts VM evaluation right after tick 1.
  let req_task = tokio::spawn({
    let server = server.clone();
    async move {
      let _ = inject_bytes(&server, "/slow").await;
    }
  });
  tokio::time::timeout(Duration::from_secs(2), entered_rx).await.expect("slow_tick host function should start").expect("entered channel open");
  req_task.abort();
  let _ = req_task.await;
  release_tx.send(()).expect("release blocked tick");

  // With max_concurrent_renders=1, `/ok` can only succeed after the cancelled `/slow` task stops and releases its permit.
  let (s_buf, _, b_buf) = tokio::time::timeout(Duration::from_secs(2), inject_bytes(&server, "/ok")).await.expect("cancelled task must release permit");
  assert_eq!((s_buf, b_buf.as_str()), (200, "<p>7</p>"));
  assert_eq!(ticks.load(Ordering::Acquire), 1, "aborted mounted route must stop VM evaluation via CancelOnDrop after tick 1");

  let (s_st, _, b_st) = inject_stream(&server, "/ok-stream").await;
  assert_eq!((s_st, b_st.as_str()), (200, "<p>9</p>"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn template_service_buffered_render_preset_cancel_aborts_immediately() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  use cordis_template::VmErrorKind;

  let (app, svc) = start_template_service().await;
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_fn = Arc::clone(&calls);
  svc.register_host_fn("side_effect", move |_| {
    calls_fn.fetch_add(1, Ordering::Relaxed);
    Ok(TemplateValue::Int(42))
  });
  svc.register_template("tenant_a/static.cordis", "<p>hello</p>").unwrap();
  svc.register_template("tenant_a/dynamic.cordis", "<p>{side_effect()}</p>").unwrap();
  svc.register_template("tenant_b/secret.cordis", "<p>secret</p>").unwrap();

  let pre_cancelled = Arc::new(AtomicBool::new(true));
  let empty_props = HashMap::new();

  // Direct render_with_cancel aborts before evaluating static or dynamic templates.
  let err_static = svc.render_with_cancel("tenant_a/static.cordis", &empty_props, Arc::clone(&pre_cancelled)).unwrap_err();
  assert!(matches!(err_static, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {err_static:?}");
  let err_dyn = svc.render_with_cancel("tenant_a/dynamic.cordis", &empty_props, Arc::clone(&pre_cancelled)).unwrap_err();
  assert!(matches!(err_dyn, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {err_dyn:?}");
  assert_eq!(calls.load(Ordering::Relaxed), 0, "pre-cancelled render must not invoke host functions");

  // Scoped call_with_cancel aborts immediately on valid in-namespace template, while still failing closed on namespace escape.
  let scoped_ctx = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let scoped_svc = scoped_ctx.get_service::<TemplateService>().unwrap();
  let err_scoped = TemplateService::call_with_cancel(&scoped_svc, TemplateRequest { path: "dynamic.cordis".into(), props: HashMap::new() }, Arc::clone(&pre_cancelled)).unwrap_err();
  assert!(matches!(err_scoped, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {err_scoped:?}");
  assert_eq!(calls.load(Ordering::Relaxed), 0, "pre-cancelled scoped call must not invoke host functions");

  let err_escape = TemplateService::call_with_cancel(&scoped_svc, TemplateRequest { path: "../tenant_b/secret.cordis".into(), props: HashMap::new() }, Arc::clone(&pre_cancelled)).unwrap_err();
  assert!(matches!(err_escape, TemplateError::Cache(_)), "namespace escape must still fail closed with Cache error, got {err_escape:?}");

  // Uncancelled flag and None both render normally.
  let active_flag = Arc::new(AtomicBool::new(false));
  assert_eq!(svc.render_with_cancel("tenant_a/dynamic.cordis", &empty_props, Arc::clone(&active_flag)).unwrap().html, "<p>42</p>");
  assert_eq!(TemplateService::call_with_cancel(&scoped_svc, TemplateRequest { path: "static.cordis".into(), props: HashMap::new() }, active_flag).unwrap().html, "<p>hello</p>");
  assert_eq!(TemplateService::call_with_cancel(&scoped_svc, TemplateRequest { path: "static.cordis".into(), props: HashMap::new() }, None).unwrap().html, "<p>hello</p>");
  assert_eq!(calls.load(Ordering::Relaxed), 1);

  app.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_service_buffered_render_concurrent_cancel_aborts_in_flight() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, mpsc};

  use cordis_template::VmErrorKind;

  let (app, svc) = start_template_service().await;
  svc.register_template("tenant_a/slow.cordis", "{#each xs as x}<span>{tick(x)}</span>{/each}").unwrap();

  let scoped_ctx = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let scoped_svc = scoped_ctx.get_service::<TemplateService>().unwrap();

  for use_scoped_call in [false, true] {
    let ticks = Arc::new(AtomicUsize::new(0));
    let cancel = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let entered_tx = Mutex::new(Some(entered_tx));
    let release_rx = Mutex::new(Some(release_rx));
    let ticks_fn = Arc::clone(&ticks);

    svc.register_host_fn("tick", move |_| {
      let n = ticks_fn.fetch_add(1, Ordering::Relaxed) + 1;
      if n == 1 {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
          let _ = tx.send(());
        }
        if let Some(rx) = release_rx.lock().unwrap().take() {
          let _ = rx.recv();
        }
      }
      Ok(TemplateValue::Int(n as i64))
    });

    let loop_props = props([("xs", TemplateValue::List((0..500).map(TemplateValue::Int).collect()))]);
    let svc_bg = svc.clone();
    let scoped_bg = scoped_svc.clone();
    let cancel_bg = Arc::clone(&cancel);
    let handle = std::thread::spawn(move || {
      if use_scoped_call {
        TemplateService::call_with_cancel(&scoped_bg, TemplateRequest { path: "slow.cordis".into(), props: loop_props }, cancel_bg)
      } else {
        svc_bg.render_with_cancel("tenant_a/slow.cordis", &loop_props, cancel_bg)
      }
    });

    // Wait deterministically until the render is in-flight inside iteration 1.
    entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("render must enter tick host function");
    cancel.store(true, Ordering::Release);
    release_tx.send(()).expect("release tick host function");

    let err = handle.join().expect("render thread must not panic").expect_err("in-flight render must abort on cancellation");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled (use_scoped_call={use_scoped_call}), got {err:?}");
    assert_eq!(ticks.load(Ordering::Relaxed), 1, "VM must abort immediately on the next step after cancel (use_scoped_call={use_scoped_call})");
  }

  app.fiber().dispose().await.unwrap();
}

#[test]
fn template_request_serde_and_postcard_round_trip() {
  let req = TemplateRequest {
    path: "tenant_a/pages/Home.cordis".into(),
    props: props([
      ("title", TemplateValue::from("Cordis")),
      ("count", TemplateValue::Int(42)),
      ("enabled", TemplateValue::Bool(true)),
      ("tags", TemplateValue::List(vec![TemplateValue::from("ssr"), TemplateValue::from("wasm")])),
    ]),
  };

  let pc_bytes = cordis_integrity::codec::encode_postcard(&req).expect("encode TemplateRequest with postcard");
  let pc_decoded: TemplateRequest = cordis_integrity::codec::decode_postcard(&pc_bytes).expect("decode TemplateRequest with postcard");
  assert_eq!(pc_decoded, req);

  let json = serde_json::to_string(&req).expect("serialize TemplateRequest as JSON");
  let json_decoded: TemplateRequest = serde_json::from_str(&json).expect("deserialize TemplateRequest from JSON");
  assert_eq!(json_decoded, req);
}

#[tokio::test]
async fn resolved_cache_invalidate_paths_batches_across_all_shards_and_clears_scoped_and_all() {
  use cordis_core::CallableService;

  let (app, svc) = start_template_service().await;
  svc.register_template("ns_a/shared/Badge.cordis", "<span>v1</span>").unwrap();
  svc.register_template("ns_a/pages/unaffected.cordis", "<p>static</p>").unwrap();

  let page_count = 64usize;
  for i in 0..page_count {
    let path = format!("ns_a/pages/p{i}.cordis");
    let src = format!("---\nimport Badge from \"../shared/Badge.cordis\";\n---\n<div data-i=\"{i}\"><Badge /></div>");
    svc.register_template(&path, &src).unwrap();
  }

  let scoped_ctx = app.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("ns_a".into()) });
  let scoped_svc = scoped_ctx.get_service::<TemplateService>().unwrap();
  let empty = HashMap::new();

  // Populate unscoped shards, scoped shards, and resolved.all across all 32 shards.
  for i in 0..page_count {
    let full = format!("ns_a/pages/p{i}.cordis");
    let rel = format!("pages/p{i}.cordis");
    let expected = format!("<div data-i=\"{i}\"><span>v1</span></div>");
    assert_eq!(svc.render(&full, &empty).unwrap().html, expected);
    assert_eq!(scoped_svc.invoke(&scoped_svc, TemplateRequest { path: rel, props: HashMap::new() }).unwrap().html, expected);
  }
  assert_eq!(svc.render("ns_a/pages/unaffected.cordis", &empty).unwrap().html, "<p>static</p>");
  assert_eq!(scoped_svc.invoke(&scoped_svc, TemplateRequest { path: "pages/unaffected.cordis".into(), props: HashMap::new() }).unwrap().html, "<p>static</p>");
  assert!(svc.cache().read().unwrap().scoped_resolved_max_shard_len() >= 2, "expected multiple scoped paths per shard across 64+ pages");
  let all_v1 = svc.render_context();
  assert_eq!(render_to_string(&compile("<Badge />"), &empty, &all_v1).unwrap(), "<span>v1</span>");

  // Reloading the shared dependency invalidates all 64 dependent pages across all shards in one batched pass.
  svc.register_template("ns_a/shared/Badge.cordis", "<span>v2</span>").unwrap();
  assert!(svc.cache().read().unwrap().scoped_resolved_max_shard_len() <= 1, "expected all 64 dependent scoped entries evicted, leaving at most the unaffected page");

  for i in 0..page_count {
    let full = format!("ns_a/pages/p{i}.cordis");
    let rel = format!("pages/p{i}.cordis");
    let expected = format!("<div data-i=\"{i}\"><span>v2</span></div>");
    assert_eq!(svc.render(&full, &empty).unwrap().html, expected);
    assert_eq!(scoped_svc.invoke(&scoped_svc, TemplateRequest { path: rel, props: HashMap::new() }).unwrap().html, expected);
  }
  assert_eq!(svc.render("ns_a/pages/unaffected.cordis", &empty).unwrap().html, "<p>static</p>");
  let all_v2 = svc.render_context();
  assert_eq!(render_to_string(&compile("<Badge />"), &empty, &all_v2).unwrap(), "<span>v2</span>");

  app.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn concurrent_resolve_graph_and_invalidation_never_caches_stale_entries() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  let (app, svc) = start_template_service().await;
  svc.register_template("shared/Leaf.cordis", "<em>v0</em>").unwrap();
  for i in 0..8usize {
    let src = format!("---\nimport Leaf from \"../shared/Leaf.cordis\";\n---\n<p data-p=\"{i}\"><Leaf /></p>");
    svc.register_template(format!("pages/p{i}.cordis"), &src).unwrap();
  }

  let done = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::new();
  for tid in 0..4usize {
    let svc_r = svc.clone();
    let done_r = Arc::clone(&done);
    readers.push(std::thread::spawn(move || {
      let empty = HashMap::new();
      let mut iter = 0usize;
      while !done_r.load(Ordering::Acquire) {
        let idx = (tid + iter) % 8;
        let path = format!("pages/p{idx}.cordis");
        let html = svc_r.render(&path, &empty).unwrap().html;
        assert!(html.starts_with(&format!("<p data-p=\"{idx}\"><em>v")) && html.ends_with("</em></p>"), "unexpected rendered HTML: {html}");
        let _ = svc_r.render_context();
        iter += 1;
      }
    }));
  }

  for rev in 1..=40usize {
    svc.register_template("shared/Leaf.cordis", &format!("<em>v{rev}</em>")).unwrap();
    std::thread::yield_now();
  }
  done.store(true, Ordering::Release);
  for h in readers {
    h.join().expect("reader thread must not panic");
  }

  let empty = HashMap::new();
  for i in 0..8usize {
    assert_eq!(svc.render(format!("pages/p{i}.cordis"), &empty).unwrap().html, format!("<p data-p=\"{i}\"><em>v40</em></p>"));
  }
  let all_ctx = svc.render_context();
  assert_eq!(render_to_string(&compile("<Leaf />"), &empty, &all_ctx).unwrap(), "<em>v40</em>");

  app.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test(flavor = "current_thread")]
async fn server_mount_offloads_resolve_and_render_off_async_worker() {
  use std::sync::{Mutex, mpsc};
  use std::time::Duration;

  use cordis_template::{mount_template_route, mount_template_stream_route};

  use crate::{inject_bytes, inject_stream, start_server_with_templates};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("shared/Fast.cordis", "<p>fast</p>").unwrap();
  svc.register_template("pages/Gated.cordis", "<p>{gate()}</p>").unwrap();

  let _r_fast = mount_template_route(&ctx, "/fast", "shared/Fast.cordis", |_| HashMap::new()).unwrap();
  let _r_buf = mount_template_route(&ctx, "/gated-buf", "pages/Gated.cordis", |_| HashMap::new()).unwrap();
  let _r_stream = mount_template_stream_route(&ctx, "/gated-stream", "pages/Gated.cordis", |_| HashMap::new()).unwrap();

  for (path, is_stream) in [("/gated-buf", false), ("/gated-stream", true)] {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let entered_cell = Mutex::new(Some(entered_tx));
    let release_cell = Mutex::new(Some(release_rx));

    svc.register_host_fn("gate", move |_| {
      if let Some(tx) = entered_cell.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = release_cell.lock().unwrap().take() {
        rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "gate timed out".to_owned())?;
      }
      Ok(TemplateValue::from("released"))
    });

    let server_bg = server.clone();
    let gated_task = tokio::spawn(async move { if is_stream { inject_stream(&server_bg, path).await } else { inject_bytes(&server_bg, path).await } });

    // Wait on the single-threaded Tokio worker for `gate()` to start inside spawn_blocking.
    tokio::time::timeout(Duration::from_secs(2), entered_rx).await.expect("gated route must enter host fn without deadlocking current_thread runtime").expect("entered channel closed");

    // While `/gated-*` is blocked inside `gate()`, the single async worker must still serve `/fast` immediately.
    let (fast_status, _, fast_body) = tokio::time::timeout(Duration::from_secs(2), inject_bytes(&server, "/fast")).await.expect("async worker must not be blocked by mounted template render");
    assert_eq!((fast_status, fast_body.as_str()), (200, "<p>fast</p>"));

    // Release the blocking render and verify the gated route finishes cleanly.
    release_tx.send(()).expect("release gate");
    let (status, _, body) = tokio::time::timeout(Duration::from_secs(2), gated_task).await.expect("gated route timed out").expect("gated task panicked");
    assert_eq!((status, body.as_str()), (200, "<p>released</p>"));
  }

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn compact_bounded_cache_eviction_and_hmr_reverse_dependency_invalidation() {
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 4, ..TemplateConfig::default() });
  svc.register_template("leaf.cordis", "<span>leaf-v1</span>").unwrap();
  svc.register_template("mid.cordis", "---\nimport Leaf from \"./leaf.cordis\";\n---\n<section><Leaf /></section>").unwrap();
  svc.register_template("root.cordis", "---\nimport Mid from \"./mid.cordis\";\n---\n<main><Mid /></main>").unwrap();

  // Render root -> mid -> leaf, populating transitive resolved graph and marking all 3 hot.
  let v1 = svc.render("root.cordis", &props([])).unwrap();
  assert_eq!(v1.html, "<main><section><span>leaf-v1</span></section></main>");

  // Churn cold extra templates while keeping root hot: bounded cap holds and hot graph survives.
  for i in 0..8 {
    let path = format!("extra_{i}.cordis");
    svc.register_template(&path, &format!("<p>extra-{i}</p>")).unwrap();
    assert!(svc.cache().read().unwrap().artifact_count() <= 4);
    assert_eq!(svc.render("root.cordis", &props([])).unwrap().html, "<main><section><span>leaf-v1</span></section></main>");
  }

  // Reload leaf and verify transitive HMR reverse-dependency invalidation across mid and root.
  let (_, affected) = svc.cache().write().unwrap().reload_source("leaf.cordis", "<span>leaf-v2</span>").unwrap();
  assert!(affected.len() >= 3);
  svc.register_template("mid.cordis", "---\nimport Leaf from \"./leaf.cordis\";\n---\n<section><Leaf /></section>").unwrap();
  svc.register_template("root.cordis", "---\nimport Mid from \"./mid.cordis\";\n---\n<main><Mid /></main>").unwrap();
  let v2 = svc.render("root.cordis", &props([])).unwrap();
  assert_eq!(v2.html, "<main><section><span>leaf-v2</span></section></main>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_stream_route_404_before_stream_and_semaphore_hardening() {
  use std::sync::{Arc, Mutex, mpsc};
  use std::time::Duration;

  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
  use cordis_template::{mount_template_route, mount_template_stream_route};
  use futures_util::StreamExt;

  use crate::{inject_bytes, start_server_with_templates};

  // 1. Streaming route `resolve_for_render` failure inside `spawn_blocking` returns 404 before stream starts,
  //    and permit is released on error + before streaming drain (slow reader does not hold a permit).
  let (ctx, server, svc) = start_server_with_templates(Some(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..TemplateConfig::default() })).await;
  svc.register_template("ok.cordis", "<p>{n}</p>").unwrap();
  svc.register_template("boom.cordis", "<p>{fail_fn()}</p>").unwrap();
  svc.register_host_fn("fail_fn", |_| Err("boom".into()));

  let _r_missing = mount_template_stream_route(&ctx, "/missing-stream", "does-not-exist.cordis", |_| HashMap::new()).unwrap();
  let _r_boom = mount_template_route(&ctx, "/boom", "boom.cordis", |_| HashMap::new()).unwrap();
  let _r_ok = mount_template_route(&ctx, "/ok", "ok.cordis", |_| props([("n", TemplateValue::Int(1))])).unwrap();
  let _r_st_a = mount_template_stream_route(&ctx, "/stream-a", "ok.cordis", |_| props([("n", TemplateValue::Int(2))])).unwrap();
  let _r_st_b = mount_template_stream_route(&ctx, "/stream-b", "ok.cordis", |_| props([("n", TemplateValue::Int(3))])).unwrap();

  // Missing template on streaming route returns buffered 404 before any stream begins.
  let (s404, _, b404) = inject_bytes(&server, "/missing-stream").await;
  assert_eq!(s404, 404);
  assert!(b404.contains("TEMPLATE_NOT_FOUND"), "expected TEMPLATE_NOT_FOUND in `{b404}`");

  // Error on buffered route releases permit cleanly.
  let (s500, _, _) = inject_bytes(&server, "/boom").await;
  assert_eq!(s500, 500);
  let (s_ok, _, b_ok) = inject_bytes(&server, "/ok").await;
  assert_eq!((s_ok, b_ok.as_str()), (200, "<p>1</p>"));

  // Slow streaming reader holding `/stream-a` open without polling does NOT occupy the single render permit.
  let resp_a = server.inject(Request::new("GET", "/stream-a", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp_a.status, 200);
  let FinalizedBody::Stream { stream: stream_a, .. } = resp_a.body else {
    panic!("expected streaming body for /stream-a");
  };
  let (s_ok2, _, b_ok2) = inject_bytes(&server, "/ok").await;
  assert_eq!((s_ok2, b_ok2.as_str()), (200, "<p>1</p>"));
  let resp_b = server.inject(Request::new("GET", "/stream-b", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp_b.status, 200);
  let FinalizedBody::Stream { stream: stream_b, .. } = resp_b.body else {
    panic!("expected streaming body for /stream-b");
  };
  let mut sa = stream_a.into_inner().unwrap();
  let mut sb = stream_b.into_inner().unwrap();
  let mut body_a = Vec::new();
  while let Some(chunk) = sa.next().await {
    body_a.extend_from_slice(&chunk.unwrap());
  }
  let mut body_b = Vec::new();
  while let Some(chunk) = sb.next().await {
    body_b.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(String::from_utf8(body_a).unwrap(), "<p>2</p>");
  assert_eq!(String::from_utf8(body_b).unwrap(), "<p>3</p>");
  ctx.fiber().dispose().await.unwrap();

  // 2. Shared semaphore cap across multiple mounted routes returns 503 TEMPLATE_OVERLOADED with retry-after: 1.
  let (ctx2, server2, svc2) = start_server_with_templates(Some(TemplateConfig { max_concurrent_renders: 2, render_permit_timeout: Duration::ZERO, ..TemplateConfig::default() })).await;
  let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
  let (release_tx, release_rx) = mpsc::channel::<()>();
  let release_rx = Arc::new(Mutex::new(release_rx));
  svc2.register_host_fn("gate", move |_| {
    let _ = entered_tx.send(());
    let _ = release_rx.lock().unwrap().recv();
    Ok(TemplateValue::from("done"))
  });
  svc2.register_template("gated.cordis", "<p>{gate()}</p>").unwrap();
  let _ra = mount_template_route(&ctx2, "/gate-buf", "gated.cordis", |_| HashMap::new()).unwrap();
  let _rb = mount_template_stream_route(&ctx2, "/gate-stream", "gated.cordis", |_| HashMap::new()).unwrap();

  let t1 = tokio::spawn({
    let s = server2.clone();
    async move { inject_bytes(&s, "/gate-buf").await }
  });
  let t2 = tokio::spawn({
    let s = server2.clone();
    async move { crate::inject_stream(&s, "/gate-stream").await }
  });
  for _ in 0..2 {
    tokio::time::timeout(Duration::from_secs(2), entered_rx.recv()).await.expect("gated render should enter").expect("entered channel open");
  }

  // Both permits are held across the two distinct routes; a 3rd request on either route fast-fails with 503.
  for path in ["/gate-buf", "/gate-stream"] {
    let (status, headers, body) = inject_bytes(&server2, path).await;
    assert_eq!(status, 503, "expected 503 on saturated {path}, got {status}: {body}");
    assert!(body.contains("TEMPLATE_OVERLOADED"), "expected TEMPLATE_OVERLOADED in `{body}`");
    assert_eq!(headers.get("retry-after").as_deref(), Some("1"), "expected retry-after: 1 on {path}");
  }

  release_tx.send(()).unwrap();
  release_tx.send(()).unwrap();
  let (s1, _, b1) = t1.await.unwrap();
  let (s2, _, b2) = t2.await.unwrap();
  assert_eq!((s1, b1.as_str()), (200, "<p>done</p>"));
  assert_eq!((s2, b2.as_str()), (200, "<p>done</p>"));
  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_template_route_real_tcp_disconnect_triggers_cancel_on_drop() {
  use std::time::Duration;

  use cordis_server::{Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route, template_component_with_config};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  use crate::inject_bytes;

  let ctx = cordis_core::Context::new();
  let server = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..ServerConfig::default() }).await.expect("start loopback server");
  let cfg = TemplateConfig {
    limits: cordis_template::VmLimits { max_allocations: 2 * 1024 * 1024, ..Default::default() },
    max_concurrent_renders: 1,
    render_permit_timeout: Duration::from_secs(2),
    ..TemplateConfig::default()
  };
  let fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  fiber.await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();

  // Large multi-chunk streaming template (~1MB) so TCP backpressure pauses the stream until the client reads.
  let chunk_payload = "x".repeat(2048);
  svc.register_template("tcp_stream.cordis", "{#each xs as x}<p>{pad}</p>{/each}").unwrap();
  svc.register_template("ok.cordis", "<p>ok</p>").unwrap();

  let _r_stream = mount_template_stream_route(&ctx, "/tcp-stream", "tcp_stream.cordis", move |_| {
    props([("xs", TemplateValue::List((0..512).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(chunk_payload.as_str()))])
  })
  .unwrap();
  let _r_ok = mount_template_route(&ctx, "/ok", "ok.cordis", |_| HashMap::new()).unwrap();

  let port = server.port();
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect to loopback server");
  let req = format!("GET /tcp-stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  stream.write_all(req.as_bytes()).await.expect("write HTTP request");
  stream.flush().await.expect("flush HTTP request");

  // Read only the initial response bytes (HTTP 200 headers + start of chunked stream), then disconnect mid-stream.
  let mut head_buf = [0u8; 64];
  let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut head_buf)).await.expect("initial stream bytes timed out").expect("read initial stream bytes");
  assert!(n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200"), "expected HTTP 200 streaming response");
  // Real TCP disconnect mid-stream drops GuardedTemplateStream -> CancelOnDrop arms cancellation.
  drop(stream);

  // Server remains healthy, render permit is available, and graceful close drains without hanging.
  let (status, _, body) = tokio::time::timeout(Duration::from_secs(2), inject_bytes(&server, "/ok")).await.expect("server must serve /ok after TCP disconnect");
  assert_eq!((status, body.as_str()), (200, "<p>ok</p>"));

  tokio::time::timeout(Duration::from_secs(5), server.close()).await.expect("server close must drain cleanly after mid-stream TCP disconnect");
  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn resolve_for_render_cached_retry_exhaustion_and_stale_insert_rejection() {
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::sync::{Arc, Barrier};

  let svc = Arc::new(TemplateService::new());
  svc.register_template("dep.cordis", "<span>v0</span>").unwrap();
  svc.register_template("page.cordis", "---\nimport Dep from \"./dep.cordis\";\n---\n<div><Dep /></div>").unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let start = Arc::new(Barrier::new(4));

  let writer = {
    let svc = Arc::clone(&svc);
    let stop = Arc::clone(&stop);
    let start = Arc::clone(&start);
    std::thread::spawn(move || {
      start.wait();
      for i in 1..=200 {
        svc.register_template("dep.cordis", &format!("<span>v{i}</span>")).unwrap();
      }
      svc.register_template("dep.cordis", "<span>final</span>").unwrap();
      stop.store(true, Ordering::Release);
    })
  };

  let mut readers = Vec::new();
  for _ in 0..3 {
    let svc = Arc::clone(&svc);
    let stop = Arc::clone(&stop);
    let start = Arc::clone(&start);
    readers.push(std::thread::spawn(move || {
      start.wait();
      while !stop.load(Ordering::Acquire) {
        let html = svc.render("page.cordis", &HashMap::new()).unwrap().html;
        assert!(html.starts_with("<div><span>") && html.ends_with("</span></div>"), "unexpected html: {html}");
        let _ = svc.render_context_for("page.cordis");
      }
    }));
  }

  writer.join().unwrap();
  for r in readers {
    r.join().unwrap();
  }

  // Once mutations stop, no stale resolved entry may be cached: render must see `final`.
  assert_eq!(svc.render("page.cordis", &HashMap::new()).unwrap().html, "<div><span>final</span></div>");
}

#[tokio::test]
async fn o1_lru_cache_churn_and_non_blocking_watcher_attach() {
  use cordis_fs::Watcher;
  use cordis_template::TemplateWatcher;
  use std::sync::Arc;

  // 1. High-churn bounded TemplateCache & ResolvedCache eviction stays bounded and preserves hot entries.
  let cfg = TemplateConfig { max_artifacts: 8, max_scoped_per_shard: 4, ..TemplateConfig::default() };
  let svc = TemplateService::with_config(cfg);
  svc.register_template("hot.cordis", "<p>hot</p>").unwrap();
  for i in 0..64 {
    svc.register_template(format!("cold_{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
    // Touch hot entry repeatedly during cold churn.
    assert_eq!(svc.render("hot.cordis", &HashMap::new()).unwrap().html, "<p>hot</p>");
  }
  assert!(svc.get_by_path("hot.cordis").is_some(), "hot entry must survive O(1) LRU eviction under cold churn");
  assert!(svc.cache().read().unwrap().artifact_count() <= 8);

  // 2. Non-blocking TemplateWatcher::attach on virtual (non-file) watcher inside async runtime.
  let vwatcher = Arc::new(Watcher::new(url::Url::parse("mem:///templates").unwrap(), cordis_fs::WatchOptions::default()));
  let tw = TemplateWatcher::attach(Arc::clone(&vwatcher), svc.cache(), None);
  tw.dispose();
  vwatcher.dispose();
}
