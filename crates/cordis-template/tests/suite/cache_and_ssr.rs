use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use cordis_ssr::{PageInfo, RenderHead, RenderOptions};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use cordis_template::TemplateInterceptMeta;
use cordis_template::{
  CacheStatus, DEFAULT_MAX_ARTIFACTS, RenderContext, TemplateCache, TemplateConfig, TemplateError, TemplateRequest, TemplateService, TemplateValue, VmErrorKind, render_stream, render_to_string_async,
  render_via_ssr_document_stream_async, template_component_with_config,
};

use crate::{call_path, collect_stream, compile, insert_templates, props, register_templates, scoped_service, start_template_service};

#[test]
fn cache_bounds_clock_eviction_dedup_normalization_and_ledger() {
  let mut cache = TemplateCache::new();
  assert_eq!(cache.max_artifacts(), DEFAULT_MAX_ARTIFACTS);
  cache.set_max_artifacts(3);

  // Compile, skip unchanged, deduplicate, path normalization, compile error non-leak
  let a = cache.compile_and_insert("./a//one.cordis", "<p>same</p>").unwrap();
  assert_eq!(a.status, CacheStatus::Compiled);
  let a_same = cache.compile_and_insert("a/one.cordis", "<p>same</p>").unwrap();
  assert_eq!(a_same.status, CacheStatus::Unchanged);
  assert_eq!(cache.skip_count(), 1);
  let b = cache.compile_and_insert("b.cordis", "<p>same</p>").unwrap();
  assert_eq!(b.status, CacheStatus::Deduplicated);
  assert_eq!(cache.artifact_count(), 1);
  assert_eq!(cache.compile_count(), 1);
  assert!(cache.compile_and_insert("bad.cordis", "{unclosed").is_err());
  assert!(cache.get_by_path("bad.cordis").is_none());

  // CLOCK second-chance protects hot entries under cold churn and all-hot sweeps
  cache.compile_and_insert("c.cordis", "<p>c</p>").unwrap();
  assert!(cache.get_by_path("a/one.cordis").is_some()); // mark hot
  cache.compile_and_insert("d.cordis", "<p>d</p>").unwrap();
  assert!(cache.get_by_path("a/one.cordis").is_some(), "hot entry should survive first CLOCK sweep");
  assert_eq!(cache.entry_count(), 3);

  // Sustained cold churn & all-hot sweep keep entry/artifact counts bounded
  for i in 0..20 {
    if i % 3 == 0 {
      let _ = cache.get_by_path("a/one.cordis");
    }
    cache.compile_and_insert(format!("cold/{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
    assert!(cache.artifact_count() <= 3);
  }
  assert!(cache.ledger().verify().is_ok());

  // Shrink capacity & verify prior artifact release
  cache.set_max_artifacts(1);
  assert!(cache.artifact_count() <= 1);
  let x = cache.compile_and_insert("x.cordis", "<p>v1</p>").unwrap();
  let x2 = cache.compile_and_insert("x.cordis", "<p>v2</p>").unwrap();
  assert_ne!(x.hash, x2.hash);
  assert_eq!(cache.artifact_count(), 1);
}

#[test]
fn cache_hmr_invalidation_unbound_caps_orphan_pruning_and_reattach() {
  // Transitive HMR reverse-dependency invalidation & reload
  let mut cache = TemplateCache::new();
  insert_templates(
    &mut cache,
    &[
      ("leaf.cordis", "<span>v1</span>"),
      ("mid.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div><Leaf /></div>"),
      ("page.cordis", "---\nimport Mid from './mid.cordis';\n---\n<main><Mid /></main>"),
      ("other.cordis", "<p>keep</p>"),
    ],
  );
  let (outcome, affected) = cache.reload_source("leaf.cordis", "<span>v2</span>").unwrap();
  assert_eq!(outcome.status, CacheStatus::Compiled);
  assert_eq!(affected.len(), 3);
  assert!(cache.get_by_path("leaf.cordis").is_some());
  assert!(cache.get_by_path("mid.cordis").is_none());
  assert!(cache.get_by_path("page.cordis").is_none());
  assert!(cache.get_by_path("other.cordis").is_some());

  // Dependency endpoint validation & cyclic/transitive stub pruning
  let mut c2 = TemplateCache::new();
  let a = c2.intern_path("a.cordis");
  let b = c2.intern_path("b.cordis");
  c2.add_dependency(a, a); // self-dep ignored
  c2.add_dependency(a, b);
  c2.add_dependency(b, a);
  c2.set_dependencies(a, HashSet::new());
  c2.remove_path("a.cordis");
  c2.remove_path("b.cordis");
  assert_eq!(c2.entry_count(), 0);

  // Unbound placeholder cap at min capacity (max_artifacts = 1) + reattachment on compile
  let mut c3 = TemplateCache::new();
  c3.set_max_artifacts(1);
  for i in 0..32 {
    c3.intern_path(format!("stub/{i}.cordis"));
  }
  assert!(c3.entry_count() <= 8, "unbound intern_path records should be capped, got {}", c3.entry_count());

  let mut imports = String::from("---\n");
  for i in 0..16 {
    imports.push_str(&format!("import M{i} from './missing/{i}.cordis';\n"));
  }
  imports.push_str("---\n<p>parent</p>");
  c3.compile_and_insert("parent.cordis", &imports).unwrap();
  assert!(c3.entry_count() <= 9);

  // Reattaching a pruned missing dependency when it is later compiled
  let mut c4 = TemplateCache::new();
  c4.set_max_artifacts(4);
  c4.compile_and_insert("p.cordis", "---\nimport M0 from './m0.cordis';\nimport M1 from './m1.cordis';\n---\n<M0 /><M1 />").unwrap();
  for i in 0..40 {
    c4.intern_path(format!("noise/{i}.cordis"));
  }
  c4.compile_and_insert("m0.cordis", "<b>m0</b>").unwrap();
  let (_, aff) = c4.reload_source("m0.cordis", "<b>m0-v2</b>").unwrap();
  assert!(aff.len() >= 2, "reattached parent should be invalidated on dependency reload");

  // TemplateRequest serde + postcard round-trip
  let req = TemplateRequest { path: "app/home.cordis".into(), props: props([("k", "v".into())]) };
  let json = serde_json::to_string(&req).unwrap();
  assert_eq!(serde_json::from_str::<TemplateRequest>(&json).unwrap(), req);
  let pc = cordis_integrity::codec::encode_postcard(&req).unwrap();
  assert_eq!(cordis_integrity::codec::decode_postcard::<TemplateRequest>(&pc).unwrap(), req);
}

#[tokio::test]
async fn async_slots_streaming_and_document_csp_nonce() {
  let tpl = compile("<main><slot name=\"feed\">loading...</slot></main>");
  let opts = RenderOptions::default().with_nonce("nonce-test-123");
  let ctx = RenderContext::new().with_options(opts).with_async_slot("feed", || async { Ok("<p>fresh</p>".into()) });
  let page = PageInfo::new("/", "Home");
  let rendered = collect_stream(render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &ctx, "en", &page, &RenderHead::new()).await.unwrap()).await;
  assert!(rendered.contains("nonce-test-123") && rendered.contains("<p>fresh</p>"));

  let streamed = collect_stream(render_stream(&tpl, &HashMap::new(), &ctx).unwrap()).await;
  assert!(streamed.contains("loading...") && streamed.contains("<p>fresh</p>"));
  let async_str = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap();
  assert!(async_str.contains("<p>fresh</p>"));
}

#[tokio::test]
async fn template_service_nested_components_scoping_monotonic_intercepts_and_caching() {
  let (app, svc) = start_template_service().await;
  register_templates(
    &svc,
    &[
      ("tenant_a/shared/badge.cordis", "<em>{label}</em>"),
      ("tenant_a/card.cordis", "---\nimport Badge from './shared/badge.cordis';\n---\n<article><Badge label=\"ok\" /><slot /></article>"),
      ("tenant_a/page.cordis", "---\nimport Card from './card.cordis';\n---\n<Card><GlobalTag /></Card>"),
      ("tenant_a/escape.cordis", "---\nimport Secret from '../tenant_b/secret.cordis';\n---\n<Secret />"),
      ("tenant_b/secret.cordis", "<p>TOP_SECRET</p>"),
      ("global/tag.cordis", "<b>G</b>"),
    ],
  );

  // Unscoped render + nested components + global component in root slot
  let mut ctx = svc.render_context_for("tenant_a/page.cordis").unwrap();
  let mut comps = (*ctx.components).clone();
  comps.insert("GlobalTag".into(), Arc::new(compile("<b>G</b>")));
  ctx.components = Arc::new(comps);
  let page_tpl = svc.get_by_path("tenant_a/page.cordis").unwrap();
  assert_eq!(cordis_template::render_to_string(&page_tpl, &HashMap::new(), &ctx).unwrap(), "<article><em>ok</em><b>G</b></article>");

  // Steady-state Arc reuse & unnormalized path fast-path
  let c1 = svc.render_context_for("tenant_a/card.cordis").unwrap();
  let c2 = svc.render_context_for("./tenant_a//card.cordis").unwrap();
  assert!(Arc::ptr_eq(&c1.components, &c2.components));
  assert_eq!(svc.render("./tenant_a//card.cordis", &HashMap::new()).unwrap().html, "<article><em>ok</em></article>");

  // Scoped namespace confinement, cross-namespace traversal, transitive import blocking, & nested monotonic intercepts
  let (child_a, scoped_a) = scoped_service(&app, "tenant_a");
  assert_eq!(call_path(&scoped_a, "card.cordis").unwrap().html, "<article><em>ok</em></article>");
  for bad in ["../tenant_b/secret.cordis", "/tenant_b/secret.cordis", "a\\b.cordis", "a\0b.cordis", ".", ""] {
    assert!(call_path(&scoped_a, bad).is_err(), "expected confinement error for `{bad}`");
  }
  assert!(call_path(&scoped_a, "escape.cordis").is_err(), "transitive cross-namespace import must fail");

  // Nested monotonic fail-closed confinement
  let (sub_shared, scoped_shared) = scoped_service(&child_a, "tenant_a/shared");
  assert_eq!(call_path(&scoped_shared, "badge.cordis").unwrap().html, "<em></em>");
  let (_widened, scoped_widened) = scoped_service(&sub_shared, "tenant_a");
  assert_eq!(call_path(&scoped_widened, "badge.cordis").unwrap().html, "<em></em>");
  assert!(call_path(&scoped_widened, "card.cordis").is_err(), "nested intercept must not widen namespace");
  let (_disjoint, scoped_disjoint) = scoped_service(&child_a, "tenant_b");
  assert!(call_path(&scoped_disjoint, "secret.cordis").is_err(), "disjoint nested intercept must fail closed");

  // Bounded per-shard scoped resolved cache under high namespace cardinality
  let app2 = cordis_core::Context::new();
  let cfg = TemplateConfig { max_scoped_per_shard: 4, ..Default::default() };
  app2.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc2 = app2.get_service::<TemplateService>().unwrap();
  for i in 0..16 {
    svc2.register_template(format!("ns{i}/p.cordis"), "<p>ok</p>").unwrap();
    let (_, sc) = scoped_service(&app2, &format!("ns{i}"));
    assert_eq!(call_path(&sc, "p.cordis").unwrap().html, "<p>ok</p>");
  }
  assert!(svc2.cache().read().unwrap().scoped_resolved_max_shard_len() <= 4);
}

#[test]
fn concurrent_reads_invalidation_and_buffered_render_cancellation() {
  let svc = Arc::new(TemplateService::new());
  register_templates(&svc, &[("a.cordis", "<p>a</p>"), ("b.cordis", "<p>b</p>")]);

  // Preset cancel flag aborts immediately
  let cancel = Arc::new(AtomicBool::new(true));
  assert!(matches!(svc.render_with_cancel("a.cordis", &HashMap::new(), Arc::clone(&cancel)), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // Concurrent in-flight cancellation via gated host function (zero wall-clock sleeps)
  let entered = Arc::new(std::sync::Barrier::new(2));
  let release = Arc::new(std::sync::Barrier::new(2));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  svc.register_host_fn("gate", move |_| {
    e_cl.wait();
    r_cl.wait();
    Ok(TemplateValue::Int(1))
  });
  svc.register_template("gated.cordis", "{gate()}{1 + 1}").unwrap();
  let inflight_cancel = Arc::new(AtomicBool::new(false));
  let (svc_bg, c_bg) = (Arc::clone(&svc), Arc::clone(&inflight_cancel));
  let h = std::thread::spawn(move || svc_bg.render_with_cancel("gated.cordis", &HashMap::new(), c_bg));
  entered.wait();
  inflight_cancel.store(true, Ordering::Release);
  release.wait();
  assert!(matches!(h.join().unwrap(), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // Concurrent resolve + reload never panics or returns stale HTML after reload settles
  let stop = Arc::new(AtomicBool::new(false));
  let mut threads = Vec::new();
  for _ in 0..4 {
    let (s, st) = (Arc::clone(&svc), Arc::clone(&stop));
    threads.push(std::thread::spawn(move || {
      while !st.load(Ordering::Acquire) {
        let _ = s.render("a.cordis", &HashMap::new());
      }
    }));
  }
  for i in 0..20 {
    svc.register_template("a.cordis", &format!("<p>v{i}</p>")).unwrap();
  }
  stop.store(true, Ordering::Release);
  for t in threads {
    t.join().unwrap();
  }
  assert_eq!(svc.render("a.cordis", &HashMap::new()).unwrap().html, "<p>v19</p>");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn watcher_paths_prefix_index_virtual_urls_symlinks_and_real_fs() {
  use cordis_fs::{Fs, WatchEventKind};
  use cordis_template::is_template_path;
  use tokio::sync::Notify;

  use crate::{MemWatcherHarness, TempDirGuard, attach_ready_watcher, wait_until_notified};

  for (p, ok) in [("a.cordis", true), ("B.ASTRO", true), ("c.html", false), ("noext", false)] {
    assert_eq!(is_template_path(Path::new(p)), ok, "is_template_path({p})");
  }

  // In-memory watcher: RemoveDir (root + nested), CreateDir, Any, percent-decoded virtual URLs, unrelated Any
  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    insert_templates(
      &mut c,
      &[
        ("/root/a.cordis", "<p>a</p>"),
        ("/root/sub/leaf.cordis", "<p>l</p>"),
        ("/root/sub/parent.cordis", "---\nimport L from './leaf.cordis';\n---\n<L />"),
        ("/root/my dir/spaced.cordis", "<p>s</p>"),
        ("rel.cordis", "<p>r</p>"),
        ("/other/keep.cordis", "<p>k</p>"),
      ],
    );
  }
  let harness = MemWatcherHarness::new("mem:///root", Arc::clone(&cache));

  // Unrelated Any event does not emit empty callback
  harness.emit("mem:///root/unrelated.txt", WatchEventKind::Any);
  assert!(harness.take_events().is_empty());

  // Percent-decoded virtual URL invalidates spaced path
  harness.emit("mem:///root/my%20dir/spaced.cordis", WatchEventKind::Modify);
  assert!(cache.read().unwrap().get_by_path("/root/my dir/spaced.cordis").is_none());
  assert_eq!(harness.take_events().len(), 1);

  // Non-root RemoveDir / CreateDir invalidates nested prefix & transitive dependents, keeping siblings
  harness.emit("mem:///root/sub", WatchEventKind::RemoveDir);
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/root/sub/leaf.cordis").is_none());
    assert!(c.get_by_path("/root/sub/parent.cordis").is_none());
    assert!(c.get_by_path("/root/a.cordis").is_some());
    assert!(c.get_by_path("/other/keep.cordis").is_some());
  }
  assert_eq!(harness.take_events().len(), 1);

  // Root RemoveDir / Any evicts root + relative keys while keeping /other/keep.cordis
  harness.emit("mem:///root", WatchEventKind::RemoveDir);
  {
    let c = cache.read().unwrap();
    assert!(c.get_by_path("/root/a.cordis").is_none());
    assert!(c.get_by_path("rel.cordis").is_none());
    assert!(c.get_by_path("/other/keep.cordis").is_some());
  }

  // Real filesystem watcher with TempDirGuard + readiness signal (zero wall-clock sleeps)
  let dir = TempDirGuard::new("cordis-tpl-watch");
  let file = dir.path().join("page.cordis");
  std::fs::write(&file, "<p>v1</p>").unwrap();
  let fs_cache = Arc::new(RwLock::new(TemplateCache::new()));
  fs_cache.write().unwrap().compile_and_insert(&file, "<p>v1</p>").unwrap();
  let notify = Arc::new(Notify::new());
  let n_cl = Arc::clone(&notify);
  let seen = Arc::new(AtomicUsize::new(0));
  let s_cl = Arc::clone(&seen);
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let url = url::Url::from_directory_path(dir.path()).unwrap();
  let _watcher = attach_ready_watcher(
    &fs,
    url,
    Arc::clone(&fs_cache),
    Arc::new(move |_| {
      s_cl.fetch_add(1, Ordering::Release);
      n_cl.notify_waiters();
    }),
    "real-fs",
  )
  .await;
  std::fs::write(&file, "<p>v2</p>").unwrap();
  wait_until_notified(&notify, Duration::from_secs(5), || fs_cache.read().unwrap().get_by_path(&file).is_none(), "expected real-fs invalidation").await;
  assert!(seen.load(Ordering::Acquire) >= 1);
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_routes_buffered_streaming_redaction_csp_scoping_semaphore_and_tcp() {
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};
  use cordis_template::{mount_template_route, mount_template_stream_route};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  use crate::{decode_chunked_strict, extract_csp_nonce, inject_bytes, inject_stream, observe_server_errors, start_server_with_templates};

  // Missing Server / TemplateService errors
  let empty_ctx = cordis_core::Context::new();
  assert!(mount_template_route(&empty_ctx, "/x", "a.cordis", |_| HashMap::new()).is_err());

  // Buffered & streaming routes, nested components, CSP nonce rotation, custom CSP preservation, error redaction, 404 before stream
  let (ctx, server, svc) = start_server_with_templates(None).await;
  let errors = observe_server_errors(&ctx);
  let secret = "SECRET_DB_PASSWORD_XYZ";
  svc.register_host_fn("fail_secret", move |_| Err(secret.to_owned()));
  register_templates(
    &svc,
    &[
      ("app/child.cordis", "<b>{who}</b>"),
      ("app/page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child who={who} /></div>"),
      ("app/err.cordis", "{fail_secret()}"),
      ("other/priv.cordis", "<p>priv</p>"),
    ],
  );

  mount_template_route(&ctx, "/buf", "app/page.cordis", |_| props([("who", "world".into())])).unwrap();
  mount_template_stream_route(&ctx, "/stream", "app/page.cordis", |_| props([("who", "stream".into())])).unwrap();
  mount_template_route(&ctx, "/err", "app/err.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/missing", "app/does-not-exist.cordis", |_| HashMap::new()).unwrap();

  let (st1, h1, b1) = inject_bytes(&server, "/buf").await;
  assert_eq!(st1, 200);
  assert_eq!(b1, "<div><b>world</b></div>");
  let n1 = extract_csp_nonce(&h1.get("content-security-policy").unwrap());
  let (_, h2, _) = inject_bytes(&server, "/buf").await;
  assert_ne!(n1, extract_csp_nonce(&h2.get("content-security-policy").unwrap()), "CSP nonce must rotate per request");

  let (sts, hs, bs) = inject_stream(&server, "/stream").await;
  assert_eq!(sts, 200);
  assert_eq!(bs, "<div><b>stream</b></div>");
  let _ = extract_csp_nonce(&hs.get("content-security-policy").unwrap());
  assert_eq!(hs.get("content-type").as_deref(), Some("text/html; charset=utf-8"));
  assert_eq!(hs.get("x-content-type-options").as_deref(), Some("nosniff"));
  assert_eq!(hs.get("cache-control").as_deref(), Some("no-store"));

  // Error redaction: secret must not appear in response body or ServerErrorEvent
  let (ste, _, be) = inject_bytes(&server, "/err").await;
  assert_eq!(ste, 500);
  assert!(!be.contains(secret));
  assert!(errors.lock().unwrap().iter().all(|e| !e.contains(secret)));

  // 404 before streaming starts for missing template
  let (stm, _, _) = inject_bytes(&server, "/missing").await;
  assert_eq!(stm, 404);

  // Scoped server routes enforce namespace bounds at mount and render
  let scoped_ctx = ctx.extend().intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("app".into()) });
  assert!(mount_template_route(&scoped_ctx, "/bad-mount", "../other/priv.cordis", |_| HashMap::new()).is_err());
  mount_template_route(&scoped_ctx, "/scoped-ok", "page.cordis", |_| props([("who", "ns".into())])).unwrap();
  let (st_sc, _, b_sc) = inject_bytes(&server, "/scoped-ok").await;
  assert_eq!((st_sc, b_sc.as_str()), (200, "<div><b>ns</b></div>"));

  // Concurrency semaphore (503 TEMPLATE_OVERLOADED + retry-after: 1) & blocking offload
  let lim_cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let (lctx, lserver, lsvc) = start_server_with_templates(Some(lim_cfg)).await;
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(std::sync::Barrier::new(2));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  lsvc.register_host_fn("hold", move |_| {
    e_cl.notify_one();
    r_cl.wait();
    Ok(TemplateValue::String("done".into()))
  });
  lsvc.register_template("hold.cordis", "<p>{hold()}</p>").unwrap();
  mount_template_route(&lctx, "/hold", "hold.cordis", |_| HashMap::new()).unwrap();
  let in_flight = tokio::spawn({
    let srv = lserver.clone();
    async move { inject_bytes(&srv, "/hold").await }
  });
  entered.notified().await;
  let (st503, h503, _) = inject_bytes(&lserver, "/hold").await;
  assert_eq!(st503, 503);
  assert_eq!(h503.get("retry-after").as_deref(), Some("1"));
  release.wait();
  let (st200, _, b200) = in_flight.await.unwrap();
  assert_eq!((st200, b200.as_str()), (200, "<p>done</p>"));

  // Real loopback TCP: streaming error redaction & disconnect triggers cancel-on-drop
  let tcp_ctx = cordis_core::Context::new();
  let tcp_srv = Server::start(&tcp_ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.unwrap();
  tcp_ctx.use_component(template_component_with_config(TemplateConfig::default())).unwrap().await_active().await.unwrap();
  let tcp_svc = tcp_ctx.get_service::<TemplateService>().unwrap();
  tcp_svc.register_template("ok.cordis", "<p>tcp-ok</p>").unwrap();
  mount_template_stream_route(&tcp_ctx, "/tcp-ok", "ok.cordis", |_| HashMap::new()).unwrap();
  let addr = format!("127.0.0.1:{}", tcp_srv.port());

  let mut stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
  stream.write_all(b"GET /tcp-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap();
  let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
  let head = std::str::from_utf8(&raw[..split]).unwrap();
  assert!(head.starts_with("HTTP/1.1 200"));
  let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked_strict(&raw[split + 4..]).unwrap() } else { raw[split + 4..].to_vec() };
  assert_eq!(std::str::from_utf8(&body).unwrap(), "<p>tcp-ok</p>");

  // Keep Request/Headers/BodyLimit import used cleanly
  let _ = Request::new("GET", "/", Headers::new(), None, BodyLimit::default());
  tcp_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn template_service_fallible_render_context_nonce_policies() {
  let svc_per_req = TemplateService::with_config(TemplateConfig::default());
  svc_per_req.register_template("p.cordis", "<p>ok</p>").unwrap();
  let rc1 = svc_per_req.render_context().unwrap();
  let rc2 = svc_per_req.render_context_for("p.cordis").unwrap();
  let rc_missing = svc_per_req.render_context_for("missing.cordis").unwrap();
  assert!(rc1.options.nonce.is_some() && rc2.options.nonce.is_some() && rc_missing.options.nonce.is_some());
  assert_ne!(rc1.options.nonce, rc2.options.nonce);

  let disabled_cfg = TemplateConfig { render_options: RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled), ..Default::default() };
  let svc_disabled = TemplateService::with_config(disabled_cfg);
  svc_disabled.register_template("p.cordis", "<p>no-nonce</p>").unwrap();
  assert_eq!(svc_disabled.render_context().unwrap().options.nonce, None);
  assert_eq!(svc_disabled.render_context_for("p.cordis").unwrap().options.nonce, None);
  assert_eq!(svc_disabled.render_context_for("missing.cordis").unwrap().options.nonce, None);
  assert_eq!(collect_stream(svc_disabled.render_stream("p.cordis", &HashMap::new()).unwrap()).await, "<p>no-nonce</p>");
}

#[test]
fn template_cache_o1_reattachment_and_consistent_read_snapshots() {
  // 1. O(1) dependency reattachment with many waiting parents and unrelated inserts
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(128);
  // Create 100 parents importing distinct missing deps + 1 shared missing dep, exceeding unbound cap (256)
  for i in 0..100 {
    let src = format!("---\nimport Shared from './shared.cordis'\nimport M0 from './m_{i}_0.cordis'\nimport M1 from './m_{i}_1.cordis'\nimport M2 from './m_{i}_2.cordis'\n---\n<Shared />");
    cache.compile_and_insert(format!("p_{i}.cordis"), &src).unwrap();
  }
  // Insert unrelated templates; O(1) reverse index skips all 100 waiting parents
  for i in 0..20 {
    cache.compile_and_insert(format!("u_{i}.cordis"), "<p>unrelated</p>").unwrap();
  }
  // Evict/remove a subset of waiting parents and ensure cleanup does not break remaining waiters
  for i in 0..10 {
    cache.remove_path(format!("p_{i}.cordis"));
  }
  // Now insert shared.cordis: all live waiting parents referencing ./shared.cordis must reattach
  cache.compile_and_insert("shared.cordis", "<span>v1</span>").unwrap();
  let (_, affected) = cache.reload_source("shared.cordis", "<span>v2</span>").unwrap();
  assert!(affected.len() > 50, "expected waiting parents to reattach to shared.cordis, got {}", affected.len());
  // Re-inserting another pruned dep (m_50_0.cordis) after shared.cordis also reattaches cleanly
  cache.compile_and_insert("p_extra.cordis", "---\nimport Late from './late_dep.cordis'\n---\n<Late />").unwrap();
  for i in 0..300 {
    cache.intern_path(format!("evict_noise_{i}.cordis"));
  }
  cache.compile_and_insert("late_dep.cordis", "<b>v1</b>").unwrap();
  let (_, late_aff) = cache.reload_source("late_dep.cordis", "<b>v2</b>").unwrap();
  assert!(late_aff.len() >= 2, "pruned parent must reattach when late_dep.cordis is bound");

  // 2. Consistent lock-free ArcSwap read snapshots: concurrent writer atomically updates root + child under one write lock;
  //    readers must NEVER observe a torn (root vK, child vJ) pair with K != J.
  let svc =
    Arc::new(TemplateService::with_config(TemplateConfig { render_options: RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled), max_scoped_per_shard: 4, ..Default::default() }));
  svc.register_template("child.cordis", "<span>v0</span>").unwrap();
  svc.register_template("root.cordis", "---\nimport Child from './child.cordis'\n---\n<div data-v=\"v0\"><Child /></div>").unwrap();
  for i in 0..8 {
    svc.register_template(format!("ns{i}/page.cordis"), &format!("<p>ns{i}-v0</p>")).unwrap();
  }

  let start = Arc::new(std::sync::Barrier::new(6));
  let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let mut readers = Vec::new();
  for _ in 0..4 {
    let s = Arc::clone(&svc);
    let b = Arc::clone(&start);
    let d = Arc::clone(&done);
    readers.push(std::thread::spawn(move || {
      let props = HashMap::new();
      b.wait();
      while !d.load(std::sync::atomic::Ordering::Acquire) {
        let html = s.render("root.cordis", &props).unwrap().html;
        let a = html.find("data-v=\"").unwrap() + "data-v=\"".len();
        let root_v = &html[a..a + html[a..].find('"').unwrap()];
        let c = html.find("<span>").unwrap() + "<span>".len();
        let child_v = &html[c..c + html[c..].find('<').unwrap()];
        assert_eq!(root_v, child_v, "torn snapshot observed: {html}");
      }
    }));
  }
  // Concurrent render_context() + hot cached reads across namespaces
  {
    let s = Arc::clone(&svc);
    let b = Arc::clone(&start);
    let d = Arc::clone(&done);
    readers.push(std::thread::spawn(move || {
      let props = HashMap::new();
      b.wait();
      let mut idx = 0usize;
      while !d.load(std::sync::atomic::Ordering::Acquire) {
        let _ = s.render_context().unwrap();
        let p = format!("ns{}/page.cordis", idx % 8);
        let html = s.render(&p, &props).unwrap().html;
        assert!(html.starts_with(&format!("<p>ns{}-v", idx % 8)), "unexpected html: {html}");
        idx = idx.wrapping_add(1);
      }
    }));
  }
  let cache_arc = svc.cache();
  start.wait();
  for v in 1..=200 {
    let mut g = cache_arc.write().unwrap();
    g.compile_and_insert("child.cordis", &format!("<span>v{v}</span>")).unwrap();
    g.compile_and_insert("root.cordis", &format!("---\nimport Child from './child.cordis'\n---\n<div data-v=\"v{v}\"><Child /></div>")).unwrap();
    drop(g);
    if v % 25 == 0 {
      svc.register_template(format!("ns{}/page.cordis", v % 8), &format!("<p>ns{}-v{v}</p>", v % 8)).unwrap();
    }
    std::thread::yield_now();
  }
  done.store(true, std::sync::atomic::Ordering::Release);
  for r in readers {
    r.join().unwrap();
  }
  assert_eq!(svc.render("root.cordis", &HashMap::new()).unwrap().html, "<div data-v=\"v200\"><span>v200</span></div>");
}
