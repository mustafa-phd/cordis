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

  // Symlink canonicalization: real symlink root invalidates relative, symlinked, and canonical keys while preserving unrelated roots
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    use cordis_fs::{WatchEvent, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let sym_dir = TempDirGuard::new("cordis-tpl-symlink");
    let real_root = sym_dir.path().join("real");
    let real_sub = real_root.join("sub");
    let other_root = sym_dir.path().join("other");
    std::fs::create_dir_all(&real_sub).unwrap();
    std::fs::create_dir_all(&other_root).unwrap();
    std::fs::write(real_sub.join("page.cordis"), "<p>v1</p>").unwrap();

    let link_root = sym_dir.path().join("link");
    symlink(&real_root, &link_root).unwrap();

    let canonical_root = std::fs::canonicalize(&real_root).unwrap();
    let canonical_file = canonical_root.join("sub/page.cordis");
    let symlink_file = link_root.join("sub/page.cordis");
    let unrelated_file = other_root.join("keep.cordis");

    let sym_cache = Arc::new(RwLock::new(TemplateCache::new()));
    {
      let mut c = sym_cache.write().unwrap();
      c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
      c.compile_and_insert(&symlink_file, "<p>link</p>").unwrap();
      c.compile_and_insert(&canonical_file, "<p>canon</p>").unwrap();
      c.compile_and_insert(&unrelated_file, "<p>keep</p>").unwrap();
    }

    let sym_notify = Arc::new(Notify::new());
    let sym_notify_cb = Arc::clone(&sym_notify);
    let link_url = url::Url::from_directory_path(&link_root).unwrap();
    let sym_watcher = attach_ready_watcher(
      &fs,
      link_url.clone(),
      Arc::clone(&sym_cache),
      Arc::new(move |_| {
        sym_notify_cb.notify_waiters();
      }),
      "symlink watcher",
    )
    .await;

    std::fs::write(&canonical_file, "<p>v2</p>").unwrap();
    wait_until_notified(
      &sym_notify,
      Duration::from_secs(5),
      || {
        let c = sym_cache.read().unwrap();
        c.get_by_path("sub/page.cordis").is_none() && c.get_by_path(&symlink_file).is_none() && c.get_by_path(&canonical_file).is_none()
      },
      "expected symlink watcher invalidation",
    )
    .await;
    assert!(sym_cache.read().unwrap().get_by_path(&unrelated_file).is_some(), "unrelated root must survive symlinked file invalidation");
    sym_watcher.dispose();

    // WatchEventKind::Any overflow on raw symlink URL and canonical URL evicts watched + relative keys, preserving unrelated roots
    let overflow_watcher = Arc::new(Watcher::new(link_url.clone(), WatchOptions::default()));
    let _overflow_tpl = TemplateWatcher::attach(Arc::clone(&overflow_watcher), Arc::clone(&sym_cache), None);
    for event_url in [link_url, url::Url::from_directory_path(&canonical_root).unwrap()] {
      {
        let mut c = sym_cache.write().unwrap();
        c.compile_and_insert("sub/page.cordis", "<p>rel</p>").unwrap();
        c.compile_and_insert(&symlink_file, "<p>link</p>").unwrap();
        c.compile_and_insert(&canonical_file, "<p>canon</p>").unwrap();
        c.compile_and_insert(&unrelated_file, "<p>keep</p>").unwrap();
      }
      overflow_watcher.emit_event(WatchEvent { url: event_url, kind: WatchEventKind::Any });
      let c = sym_cache.read().unwrap();
      assert!(c.get_by_path("sub/page.cordis").is_none());
      assert!(c.get_by_path(&symlink_file).is_none());
      assert!(c.get_by_path(&canonical_file).is_none());
      assert!(c.get_by_path(&unrelated_file).is_some());
    }
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_routes_buffered_streaming_redaction_csp_scoping_semaphore_and_tcp() {
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig, ServerRequestEvent};
  use cordis_template::{mount_template_route, mount_template_stream_route};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  use crate::{decode_chunked_strict, extract_csp_nonce, inject_bytes, inject_stream, observe_server_errors, start_server_with_templates};

  // Missing Server / TemplateService errors
  let empty_ctx = cordis_core::Context::new();
  assert!(mount_template_route(&empty_ctx, "/x", "a.cordis", |_| HashMap::new()).is_err());

  // Buffered & streaming routes, nested components, CSP nonce rotation, custom CSP preservation, error redaction, 404 before stream
  let (ctx, server, svc) = start_server_with_templates(None).await;
  let custom_csp = "default-src 'self'; script-src 'strict-dynamic'";
  ctx
    .events()
    .on_cascade_async::<ServerRequestEvent, _>(
      move |p, next| {
        Box::pin(async move {
          if p.req.path() == "/custom-csp" {
            p.res.set_header("content-security-policy", custom_csp);
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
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
  mount_template_route(&ctx, "/custom-csp", "app/page.cordis", |_| props([("who", "custom".into())])).unwrap();
  mount_template_stream_route(&ctx, "/stream", "app/page.cordis", |_| props([("who", "stream".into())])).unwrap();
  mount_template_route(&ctx, "/err", "app/err.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/missing", "app/does-not-exist.cordis", |_| HashMap::new()).unwrap();

  let (st1, h1, b1) = inject_bytes(&server, "/buf").await;
  assert_eq!(st1, 200);
  assert_eq!(b1, "<div><b>world</b></div>");
  let n1 = extract_csp_nonce(h1.get("content-security-policy").unwrap());
  let (_, h2, _) = inject_bytes(&server, "/buf").await;
  assert_ne!(n1, extract_csp_nonce(h2.get("content-security-policy").unwrap()), "CSP nonce must rotate per request");

  // Upstream custom CSP header must be preserved without overwriting
  let (st_csp, h_csp, b_csp) = inject_bytes(&server, "/custom-csp").await;
  assert_eq!((st_csp, b_csp.as_str()), (200, "<div><b>custom</b></div>"));
  assert_eq!(h_csp.get("content-security-policy"), Some(custom_csp));

  let (sts, hs, bs) = inject_stream(&server, "/stream").await;
  assert_eq!(sts, 200);
  assert_eq!(bs, "<div><b>stream</b></div>");
  let _ = extract_csp_nonce(hs.get("content-security-policy").unwrap());
  assert_eq!(hs.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(hs.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(hs.get("cache-control"), Some("no-store"));

  // Error redaction: secret must not appear in response body or ServerErrorEvent
  let (ste, _, be) = inject_bytes(&server, "/err").await;
  assert_eq!(ste, 500);
  assert!(!be.contains(secret));
  assert!(errors.lock().unwrap().iter().all(|e| !e.contains(secret)));

  // 404 before streaming starts for missing template
  let (stm, _, _) = inject_bytes(&server, "/missing").await;
  assert_eq!(stm, 404);

  // Scoped server routes enforce monotonic nested namespace bounds at mount and render
  let scoped_ctx = ctx.extend().intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("app".into()) });
  assert!(mount_template_route(&scoped_ctx, "/bad-mount", "../other/priv.cordis", |_| HashMap::new()).is_err());
  mount_template_route(&scoped_ctx, "/scoped-ok", "page.cordis", |_| props([("who", "ns".into())])).unwrap();
  let (st_sc, _, b_sc) = inject_bytes(&server, "/scoped-ok").await;
  assert_eq!((st_sc, b_sc.as_str()), (200, "<div><b>ns</b></div>"));

  let nested_none = scoped_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: None });
  mount_template_route(&nested_none, "/nested-ok", "page.cordis", |_| props([("who", "nested".into())])).unwrap();
  let (st_ns, _, b_ns) = inject_bytes(&server, "/nested-ok").await;
  assert_eq!((st_ns, b_ns.as_str()), (200, "<div><b>nested</b></div>"));

  let disjoint_ctx = scoped_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("other".into()) });
  assert!(matches!(mount_template_route(&disjoint_ctx, "/bad-disjoint", "priv.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));
  let empty_ns_ctx = scoped_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(String::new()) });
  assert!(matches!(mount_template_route(&empty_ns_ctx, "/bad-empty", "app/page.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));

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
  assert_eq!(h503.get("retry-after"), Some("1"));
  release.wait();
  let (st200, _, b200) = in_flight.await.unwrap();
  assert_eq!((st200, b200.as_str()), (200, "<p>done</p>"));

  // Real loopback TCP: streaming error redaction & disconnect triggers cancel-on-drop
  async fn tcp_get(addr: &str, path: &str) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap().to_owned();
    let status = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked_strict(&raw[split + 4..]).unwrap() } else { raw[split + 4..].to_vec() };
    (status, head, String::from_utf8(body).unwrap())
  }

  let tcp_ctx = cordis_core::Context::new();
  let tcp_errors = observe_server_errors(&tcp_ctx);
  let tcp_srv = Server::start(&tcp_ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.unwrap();
  let tcp_cfg = TemplateConfig {
    limits: cordis_template::VmLimits { max_allocations: 2 * 1024 * 1024, ..Default::default() },
    max_concurrent_renders: 1,
    render_permit_timeout: Duration::from_secs(2),
    ..TemplateConfig::default()
  };
  tcp_ctx.use_component(template_component_with_config(tcp_cfg)).unwrap().await_active().await.unwrap();
  let tcp_svc = tcp_ctx.get_service::<TemplateService>().unwrap();
  let tcp_secret = "secret-live-tcp-stack-trace";
  tcp_svc.register_host_fn("tcp_boom", move |_| Err(tcp_secret.to_owned()));
  tcp_svc.register_template("ok.cordis", "<p>tcp-ok</p>").unwrap();
  tcp_svc.register_template("boom.cordis", "<p>{tcp_boom()}</p>").unwrap();
  tcp_svc.register_template("big.cordis", "{#each xs as x}<p>{pad}</p>{/each}").unwrap();
  mount_template_stream_route(&tcp_ctx, "/tcp-ok", "ok.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&tcp_ctx, "/tcp-err-buf", "boom.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&tcp_ctx, "/tcp-err-stream", "boom.cordis", |_| HashMap::new()).unwrap();
  let chunk_pad = "x".repeat(2048);
  mount_template_stream_route(&tcp_ctx, "/tcp-big", "big.cordis", move |_| {
    props([("xs", TemplateValue::List((0..512).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(chunk_pad.as_str()))])
  })
  .unwrap();
  let addr = format!("127.0.0.1:{}", tcp_srv.port());

  let (st_ok, head_ok, body_ok) = tcp_get(&addr, "/tcp-ok").await;
  assert_eq!((st_ok, body_ok.as_str()), (200, "<p>tcp-ok</p>"));
  let csp_line = head_ok.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).unwrap();
  let tcp_n1 = extract_csp_nonce(csp_line.split_once(':').unwrap().1.trim());
  let (_, head_ok2, _) = tcp_get(&addr, "/tcp-ok").await;
  let csp_line2 = head_ok2.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).unwrap();
  assert_ne!(tcp_n1, extract_csp_nonce(csp_line2.split_once(':').unwrap().1.trim()));

  // Real loopback TCP 500 error redaction for both buffered and streaming routes
  for path in ["/tcp-err-buf", "/tcp-err-stream"] {
    let (st_err, _, body_err) = tcp_get(&addr, path).await;
    assert_eq!(st_err, 500, "expected 500 for {path}, got {st_err}: {body_err}");
    assert!(!body_err.contains(tcp_secret), "leaked secret over TCP for {path}: {body_err}");
  }
  {
    let seen = tcp_errors.lock().unwrap();
    assert!(seen.len() >= 2, "expected ServerErrorEvent for both TCP 500 routes: {seen:?}");
    assert!(seen.iter().all(|m| !m.contains(tcp_secret)), "ServerErrorEvent leaked secret: {seen:?}");
  }

  // Real TCP disconnect mid-stream drops GuardedTemplateStream -> CancelOnDrop arms cancellation & releases permit
  let mut disc_stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
  disc_stream.write_all(b"GET /tcp-big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
  disc_stream.flush().await.unwrap();
  let mut head_buf = [0u8; 64];
  let n = tokio::time::timeout(Duration::from_secs(2), disc_stream.read(&mut head_buf)).await.expect("initial stream bytes timed out").unwrap();
  assert!(n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200"));
  drop(disc_stream);

  let (st_after, _, body_after) = tokio::time::timeout(Duration::from_secs(2), inject_stream(&tcp_srv, "/tcp-ok")).await.expect("server must serve /tcp-ok after TCP disconnect");
  assert_eq!((st_after, body_after.as_str()), (200, "<p>tcp-ok</p>"));
  tokio::time::timeout(Duration::from_secs(5), tcp_srv.close()).await.expect("server close must drain cleanly after TCP disconnect");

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

#[test]
fn template_service_render_permit_config_accessors_and_overloaded_redaction() {
  use std::time::Duration;

  let default_svc = TemplateService::new();
  assert_eq!(default_svc.max_concurrent_renders(), cordis_template::DEFAULT_MAX_CONCURRENT_RENDERS);
  assert_eq!(default_svc.render_permit_timeout(), cordis_template::DEFAULT_RENDER_PERMIT_TIMEOUT);

  let clamped = TemplateService::with_config(TemplateConfig { max_concurrent_renders: 0, render_permit_timeout: Duration::ZERO, ..Default::default() });
  assert_eq!(clamped.max_concurrent_renders(), 1);
  assert_eq!(clamped.render_permit_timeout(), Duration::ZERO);

  let custom = TemplateService::with_config(TemplateConfig { max_concurrent_renders: 4, render_permit_timeout: Duration::from_millis(750), ..Default::default() });
  assert_eq!(custom.max_concurrent_renders(), 4);
  assert_eq!(custom.render_permit_timeout(), Duration::from_millis(750));

  assert_eq!(TemplateError::Overloaded.redacted_message(), "TEMPLATE_OVERLOADED");
  assert_eq!(TemplateError::Overloaded.to_string(), "TEMPLATE_OVERLOADED");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_service_acquire_render_permit_zero_timeout_fails_fast() {
  use std::time::Duration;

  let svc = TemplateService::with_config(TemplateConfig { max_concurrent_renders: 2, render_permit_timeout: Duration::ZERO, ..Default::default() });
  let p1 = svc.acquire_render_permit().await.expect("first permit must succeed");
  let p2 = svc.acquire_render_permit().await.expect("second permit must succeed");

  let err = svc.acquire_render_permit().await.expect_err("saturated semaphore with zero timeout must fail fast");
  assert_eq!(err, TemplateError::Overloaded);
  assert_eq!(err.redacted_message(), "TEMPLATE_OVERLOADED");

  drop(p1);
  let p3 = svc.acquire_render_permit().await.expect("releasing a permit must allow immediate acquisition");
  drop((p2, p3));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn template_service_acquire_render_permit_timeout_and_release() {
  use std::time::Duration;

  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::from_secs(5), ..Default::default() }));

  // 1. Saturation past non-zero render_permit_timeout returns TEMPLATE_OVERLOADED
  let held = svc.acquire_render_permit().await.expect("initial permit must succeed");
  let err = svc.acquire_render_permit().await.expect_err("saturated permit must time out with TEMPLATE_OVERLOADED");
  assert_eq!(err, TemplateError::Overloaded);
  assert_eq!(err.redacted_message(), "TEMPLATE_OVERLOADED");

  // 2. Queued waiter succeeds once held permit is released before timeout
  let started = Arc::new(tokio::sync::Notify::new());
  let waiter = tokio::spawn({
    let svc = Arc::clone(&svc);
    let started = Arc::clone(&started);
    async move {
      started.notify_one();
      svc.acquire_render_permit().await
    }
  });
  started.notified().await;
  tokio::time::advance(Duration::from_millis(10)).await;
  assert!(!waiter.is_finished(), "waiter must remain queued while permit is held");

  drop(held);
  let acquired = waiter.await.expect("waiter task must not panic").expect("waiter must acquire permit once released");
  drop(acquired);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn direct_service_render_and_stream_enforce_max_concurrent_renders() {
  use futures_util::StreamExt;

  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let app = cordis_core::Context::new();
  app.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();
  svc.register_template("ns/p.cordis", "<p>hello</p>").unwrap();
  let (_, scoped) = scoped_service(&app, "ns");

  // 1. Direct render_stream holds permit until stream finishes
  let mut stream1 = svc.render_stream("ns/p.cordis", &HashMap::new()).expect("first stream must acquire permit");
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  assert_eq!(svc.render_with_cancel("ns/p.cordis", &HashMap::new(), None), Err(TemplateError::Overloaded));
  assert_eq!(TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "p.cordis".into(), props: HashMap::new() }, None), Err(TemplateError::Overloaded));
  assert!(matches!(svc.render_stream("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded)));

  let mut out = String::new();
  while let Some(chunk) = stream1.next().await {
    out.push_str(&chunk.unwrap());
  }
  assert_eq!(out, "<p>hello</p>");
  // Permit is released upon stream exhaustion even before `stream1` is dropped
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()).unwrap().html, "<p>hello</p>");
  drop(stream1);

  // 2. Dropping an unpolled stream releases its permit immediately
  let stream2 = svc.render_stream("ns/p.cordis", &HashMap::new()).expect("second stream must acquire permit");
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  drop(stream2);
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()).unwrap().html, "<p>hello</p>");

  // 3. In-flight direct buffered render blocks concurrent render and render_stream
  let entered = Arc::new(std::sync::Barrier::new(2));
  let release = Arc::new(std::sync::Barrier::new(2));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  svc.register_host_fn("gate", move |_| {
    e_cl.wait();
    r_cl.wait();
    Ok(TemplateValue::String("ok".into()))
  });
  svc.register_template("gated.cordis", "<p>{gate()}</p>").unwrap();
  let svc_bg = svc.clone();
  let handle = std::thread::spawn(move || svc_bg.render("gated.cordis", &HashMap::new()));
  entered.wait();
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  assert!(matches!(svc.render_stream("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded)));
  release.wait();
  assert_eq!(handle.join().unwrap().unwrap().html, "<p>ok</p>");
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()).unwrap().html, "<p>hello</p>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_stream_route_holds_permit_until_stream_finishes_or_drops() {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
  use cordis_template::mount_template_stream_route;
  use futures_util::StreamExt;

  use crate::{inject_bytes, start_server_with_templates};

  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_template("page.cordis", "<main>stream-body</main>").unwrap();
  mount_template_stream_route(&ctx, "/stream", "page.cordis", |_| HashMap::new()).unwrap();

  // Open first streaming response without draining it yet
  let resp1 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp1.status, 200);
  let FinalizedBody::Stream { stream: stream1, .. } = resp1.body else {
    panic!("expected streaming body for /stream");
  };

  // While stream1 is still open, a second request must be rejected with 503 TEMPLATE_OVERLOADED
  let (st_busy, hdr_busy, _) = inject_bytes(&server, "/stream").await;
  assert_eq!(st_busy, 503);
  assert_eq!(hdr_busy.get("retry-after"), Some("1"));

  // Drain stream1 to completion; permit is released on Poll::Ready(None)
  let mut s1 = stream1.into_inner().unwrap();
  let mut body1 = Vec::new();
  while let Some(chunk) = s1.next().await {
    body1.extend_from_slice(&chunk.expect("stream1 chunk ok"));
  }
  assert_eq!(String::from_utf8(body1).unwrap(), "<main>stream-body</main>");

  // Next streaming request now succeeds; verify dropping it early also releases the permit
  let resp2 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp2.status, 200);
  let FinalizedBody::Stream { stream: stream2, .. } = resp2.body else {
    panic!("expected streaming body for second /stream");
  };
  let (st_busy2, _, _) = inject_bytes(&server, "/stream").await;
  assert_eq!(st_busy2, 503);
  drop(stream2);

  let resp3 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp3.status, 200);
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sharded_resolved_cache_invalidation_bounded_eviction_and_all_hot_clock_cap() {
  // 1. Sharded ResolvedCache: O(1) insert, scoped invalidation preserves unrelated cached entries, and bounded per-shard eviction
  let cfg = TemplateConfig { max_artifacts: 512, max_scoped_per_shard: 2, ..Default::default() };
  let app = cordis_core::Context::new();
  app.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();

  for i in 0..128 {
    svc.register_template(format!("p_{i}.cordis"), &format!("<p>v1-{i}</p>")).unwrap();
    assert_eq!(svc.render(format!("p_{i}.cordis"), &HashMap::new()).unwrap().html, format!("<p>v1-{i}</p>"));
  }
  let ctx_before = svc.render_context_for("p_0.cordis").unwrap();
  // Reloading one template invalidates only that path while preserving unrelated resolved entries
  svc.register_template("p_1.cordis", "<p>v2-1</p>").unwrap();
  assert_eq!(svc.render("p_1.cordis", &HashMap::new()).unwrap().html, "<p>v2-1</p>");
  let ctx_after = svc.render_context_for("p_0.cordis").unwrap();
  assert!(Arc::ptr_eq(&ctx_before.components, &ctx_after.components), "unrelated shard entry should remain cached");

  // Same template path under many namespaces hits the same shard and stays bounded by max_scoped_per_shard
  for i in 0..32 {
    let ns = format!("tenant_{i}");
    svc.register_template(format!("{ns}/page.cordis"), &format!("<b>{i}</b>")).unwrap();
    let (_, scoped) = scoped_service(&app, &ns);
    assert_eq!(call_path(&scoped, "page.cordis").unwrap().html, format!("<b>{i}</b>"));
  }
  assert!(svc.cache().read().unwrap().scoped_resolved_max_shard_len() <= 2);

  // 2. Bounded CLOCK eviction under all-hot churn (no O(N) full-table scan)
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(128);
  for i in 0..128 {
    cache.compile_and_insert(format!("hot/{i}.cordis"), &format!("<i>{i}</i>")).unwrap();
  }
  for i in 0..128 {
    assert!(cache.get_by_path(format!("hot/{i}.cordis")).is_some());
  }
  for i in 0..256 {
    cache.compile_and_insert(format!("churn/{i}.cordis"), &format!("<u>{i}</u>")).unwrap();
    assert!(cache.artifact_count() <= 128);
    assert!(cache.entry_count() <= 128);
  }
  cache.set_max_artifacts(1);
  assert!(cache.artifact_count() <= 1);
  assert!(cache.ledger().verify().is_ok());
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_routes_honor_configured_render_timeout() {
  use std::sync::Mutex;

  use cordis_ssr::RenderOptions;
  use cordis_template::{mount_template_route, mount_template_stream_route};

  use crate::{inject_bytes, observe_server_errors, start_server_with_templates};

  // 1. Custom short render_timeout (25ms) cancels well before the 5s fallback on both buffered & stream routes
  let short_cfg = TemplateConfig { render_options: RenderOptions::default().with_render_timeout(Some(Duration::from_millis(25))), ..Default::default() };
  let (sctx, sserver, ssvc) = start_server_with_templates(Some(short_cfg)).await;
  assert_eq!(ssvc.render_timeout(), Some(Duration::from_millis(25)));
  let serrors = observe_server_errors(&sctx);
  let (short_tx, short_rx) = std::sync::mpsc::channel::<()>();
  let short_rx = Arc::new(Mutex::new(short_rx));
  ssvc.register_host_fn("block_short", move |_| {
    let _ = short_rx.lock().unwrap().recv();
    Ok(TemplateValue::String("never".into()))
  });
  ssvc.register_template("slow.cordis", "<p>{block_short()}</p>").unwrap();
  mount_template_route(&sctx, "/slow-buf", "slow.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&sctx, "/slow-stream", "slow.cordis", |_| HashMap::new()).unwrap();

  for path in ["/slow-buf", "/slow-stream"] {
    let start = std::time::Instant::now();
    let (st, _, _) = inject_bytes(&sserver, path).await;
    let elapsed = start.elapsed();
    assert_eq!(st, 500, "expected 500 timeout for {path}");
    assert!(elapsed < Duration::from_secs(1), "expected custom 25ms timeout for {path}, elapsed={elapsed:?}");
  }
  assert!(serrors.lock().unwrap().iter().filter(|e| e.contains(cordis_template::VmErrorKind::Cancelled.redacted_label())).count() >= 2);
  drop(short_tx);
  sctx.fiber().dispose().await.unwrap();

  // 2. Unset render_timeout (None) falls back to TEMPLATE_RENDER_TIMEOUT and renders fast templates normally
  let unset_cfg = TemplateConfig { render_options: RenderOptions::default().with_render_timeout(None), ..Default::default() };
  let (uctx, userver, usvc) = start_server_with_templates(Some(unset_cfg)).await;
  assert_eq!(usvc.render_timeout(), None);
  usvc.register_template("ok.cordis", "<p>ok</p>").unwrap();
  mount_template_route(&uctx, "/ok", "ok.cordis", |_| HashMap::new()).unwrap();
  let (st_ok, _, body_ok) = inject_bytes(&userver, "/ok").await;
  assert_eq!((st_ok, body_ok.as_str()), (200, "<p>ok</p>"));
  uctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn tcp_client_disconnect_mid_stream_cancels_and_releases_permit() {
  use cordis_server::{Server, ServerConfig};
  use cordis_template::mount_template_stream_route;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  use crate::decode_chunked_strict;

  async fn tcp_get_chunked(addr: &str, path: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked_strict(&raw[split + 4..]).unwrap() } else { raw[split + 4..].to_vec() };
    (status, String::from_utf8(body).unwrap())
  }

  let ctx = cordis_core::Context::new();
  let srv = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.unwrap();
  let cfg = TemplateConfig {
    limits: cordis_template::VmLimits { max_allocations: 16 * 1024 * 1024, max_fuel: 250_000, max_loop_iterations: 4096, ..Default::default() },
    render_options: RenderOptions::default().with_max_output_bytes(Some(16 * 1024 * 1024)).with_render_timeout(Some(Duration::from_secs(5))),
    max_concurrent_renders: 1,
    render_permit_timeout: Duration::from_secs(2),
    ..TemplateConfig::default()
  };
  ctx.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();

  let render_entered = Arc::new(tokio::sync::Notify::new());
  let render_entered_cb = Arc::clone(&render_entered);
  let render_steps = Arc::new(AtomicUsize::new(0));
  let render_steps_cb = Arc::clone(&render_steps);
  let render_release = Arc::new(std::sync::Barrier::new(2));
  let render_release_cb = Arc::clone(&render_release);
  svc.register_host_fn("stream_step", move |args| {
    let idx = match args.first() {
      Some(TemplateValue::Int(n)) => *n,
      _ => 0,
    };
    render_steps_cb.fetch_add(1, Ordering::AcqRel);
    if idx == 0 {
      render_entered_cb.notify_one();
      render_release_cb.wait();
    }
    Ok(TemplateValue::String("s".into()))
  });

  svc.register_template("ok.cordis", "<p>tcp-ok</p>").unwrap();
  svc.register_template("large.cordis", "{#each xs as x}<p>{pad}</p>{/each}").unwrap();
  svc.register_template("inflight.cordis", "{#each xs as x}{stream_step(x)}{/each}").unwrap();

  mount_template_stream_route(&ctx, "/tcp-ok", "ok.cordis", |_| HashMap::new()).unwrap();
  let pad = "a".repeat(4096);
  mount_template_stream_route(&ctx, "/tcp-large", "large.cordis", move |_| {
    props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(pad.as_str()))])
  })
  .unwrap();
  mount_template_stream_route(&ctx, "/tcp-inflight", "inflight.cordis", |_| props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect()))])).unwrap();

  let addr = format!("127.0.0.1:{}", srv.port());

  // 1. Mid-stream TCP disconnect after HTTP 200 headers while GuardedTemplateStream is backpressured
  let mut mid_stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
  mid_stream.write_all(b"GET /tcp-large HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
  mid_stream.flush().await.unwrap();
  let mut head_buf = [0u8; 64];
  let n = tokio::time::timeout(Duration::from_secs(2), mid_stream.read(&mut head_buf)).await.expect("initial stream bytes timed out").unwrap();
  assert!(n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200"));

  // While the client pauses mid-stream, GuardedTemplateStream holds the single render permit
  assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);

  // Dropping the real TCP socket forces write failure -> GuardedTemplateStream drops -> CancelOnDrop & permit release
  drop(mid_stream);
  let (st_after, body_after) = tokio::time::timeout(Duration::from_secs(2), tcp_get_chunked(&addr, "/tcp-ok")).await.expect("subsequent TCP request must succeed after mid-stream disconnect");
  assert_eq!((st_after, body_after.as_str()), (200, "<p>tcp-ok</p>"));
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must not leak after mid-stream TCP disconnect");

  // 2. Real TCP disconnect during in-flight render_mounted releases permit cleanly without deadlock
  let mut inflight = tokio::net::TcpStream::connect(&addr).await.unwrap();
  inflight.write_all(b"GET /tcp-inflight HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
  inflight.flush().await.unwrap();
  tokio::time::timeout(Duration::from_secs(2), render_entered.notified()).await.expect("in-flight render did not start");
  assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);
  drop(inflight);
  render_release.wait();

  let (st_after2, body_after2) = tokio::time::timeout(Duration::from_secs(2), tcp_get_chunked(&addr, "/tcp-ok")).await.expect("subsequent TCP request must succeed after in-flight disconnect");
  assert_eq!((st_after2, body_after2.as_str()), (200, "<p>tcp-ok</p>"));
  assert!(render_steps.load(Ordering::Acquire) >= 1);
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must not leak after in-flight TCP disconnect");

  tokio::time::timeout(Duration::from_secs(5), srv.close()).await.expect("server close must drain cleanly");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn max_concurrent_renders_zero_clamps_to_single_permit_contention() {
  use futures_util::StreamExt;

  let cfg = TemplateConfig { max_concurrent_renders: 0, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let svc = TemplateService::with_config(cfg.clone());
  assert_eq!(svc.max_concurrent_renders(), 1);
  svc.register_template("p.cordis", "<p>clamped</p>").unwrap();

  // Direct permit contention on clamped semaphore (capacity 1)
  let p1 = svc.acquire_render_permit().await.expect("first permit must succeed on clamped capacity 1");
  assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);
  assert_eq!(svc.acquire_render_permit().await.unwrap_err(), TemplateError::Overloaded);
  assert_eq!(svc.render("p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  assert!(matches!(svc.render_stream("p.cordis", &HashMap::new()), Err(TemplateError::Overloaded)));
  drop(p1);

  let mut stream = svc.render_stream("p.cordis", &HashMap::new()).expect("stream must acquire permit once released");
  assert_eq!(svc.render("p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  let mut html = String::new();
  while let Some(chunk) = stream.next().await {
    html.push_str(&chunk.unwrap());
  }
  assert_eq!(html, "<p>clamped</p>");
  assert_eq!(svc.render("p.cordis", &HashMap::new()).unwrap().html, "<p>clamped</p>");

  #[cfg(feature = "server")]
  {
    use cordis_template::mount_template_route;

    use crate::{inject_bytes, start_server_with_templates};

    let (ctx, server, ssvc) = start_server_with_templates(Some(cfg)).await;
    assert_eq!(ssvc.max_concurrent_renders(), 1);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(std::sync::Barrier::new(2));
    let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
    ssvc.register_host_fn("hold_zero", move |_| {
      e_cl.notify_one();
      r_cl.wait();
      Ok(TemplateValue::String("ok".into()))
    });
    ssvc.register_template("hold.cordis", "<p>{hold_zero()}</p>").unwrap();
    mount_template_route(&ctx, "/hold-zero", "hold.cordis", |_| HashMap::new()).unwrap();

    let in_flight = tokio::spawn({
      let srv = server.clone();
      async move { inject_bytes(&srv, "/hold-zero").await }
    });
    entered.notified().await;
    let (st503, hdr503, _) = inject_bytes(&server, "/hold-zero").await;
    assert_eq!(st503, 503);
    assert_eq!(hdr503.get("retry-after"), Some("1"));
    release.wait();
    let (st200, _, body200) = in_flight.await.unwrap();
    assert_eq!((st200, body200.as_str()), (200, "<p>ok</p>"));
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn resolved_cache_insert_if_version_discards_stale_entries_on_reload_and_invalidation() {
  let cfg = TemplateConfig { render_options: RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled), ..Default::default() };
  let app = cordis_core::Context::new();
  app.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();
  let (_child, scoped) = scoped_service(&app, "tenant");

  // 1. Concurrent reload waves (unscoped + scoped): stale in-flight resolutions must never poison ResolvedCache
  svc.register_template("tenant/leaf.cordis", "<em>v0</em>").unwrap();
  svc.register_template("tenant/page.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"v0\"><Leaf /></div>").unwrap();

  let cache_arc = svc.cache();
  for wave in 1..=20 {
    let start = Arc::new(std::sync::Barrier::new(5));
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for tid in 0..4 {
      let s = svc.clone();
      let sc = scoped.clone();
      let b = Arc::clone(&start);
      let st = Arc::clone(&stop);
      readers.push(std::thread::spawn(move || {
        let empty = HashMap::new();
        b.wait();
        while !st.load(Ordering::Acquire) {
          if tid % 2 == 0 {
            let _ = s.render("tenant/page.cordis", &empty);
          } else {
            let _ = call_path(&sc, "page.cordis");
          }
        }
      }));
    }
    start.wait();
    for step in 0..10 {
      let tag = format!("w{wave}-s{step}");
      let mut g = cache_arc.write().unwrap();
      g.compile_and_insert("tenant/leaf.cordis", &format!("<em>{tag}</em>")).unwrap();
      g.compile_and_insert("tenant/page.cordis", &format!("---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"{tag}\"><Leaf /></div>")).unwrap();
      drop(g);
      std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    for r in readers {
      r.join().unwrap();
    }
    let expected = format!("<div data-v=\"w{wave}-s9\"><em>w{wave}-s9</em></div>");
    assert_eq!(svc.render("tenant/page.cordis", &HashMap::new()).unwrap().html, expected);
    assert_eq!(call_path(&scoped, "page.cordis").unwrap().html, expected);
  }

  // 2. Concurrent removal/invalidation: stale in-flight resolutions must never resurrect removed entries
  for round in 0..15 {
    let path = format!("tenant/ephemeral_{round}.cordis");
    let rel = format!("ephemeral_{round}.cordis");
    svc.register_template(&path, &format!("<p>r{round}</p>")).unwrap();
    let start = Arc::new(std::sync::Barrier::new(5));
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for tid in 0..4 {
      let s = svc.clone();
      let sc = scoped.clone();
      let p = path.clone();
      let r_path = rel.clone();
      let b = Arc::clone(&start);
      let st = Arc::clone(&stop);
      readers.push(std::thread::spawn(move || {
        let empty = HashMap::new();
        b.wait();
        while !st.load(Ordering::Acquire) {
          if tid % 2 == 0 {
            let _ = s.render(&p, &empty);
          } else {
            let _ = call_path(&sc, &r_path);
          }
        }
      }));
    }
    start.wait();
    std::thread::yield_now();
    cache_arc.write().unwrap().remove_path(&path);
    stop.store(true, Ordering::Release);
    for r in readers {
      r.join().unwrap();
    }
    assert!(matches!(svc.render(&path, &HashMap::new()), Err(TemplateError::Cache(_))), "unscoped stale insert resurrected removed template `{path}`");
    assert!(matches!(call_path(&scoped, &rel), Err(TemplateError::Cache(_))), "scoped stale insert resurrected removed template `{rel}`");
  }

  assert!(cache_arc.read().unwrap().ledger().verify().is_ok());
  app.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn set_max_scoped_shrink_evicts_excess_and_preserves_invariants() {
  let cfg = TemplateConfig { max_artifacts: 64, max_scoped_per_shard: 16, ..Default::default() };
  let app = cordis_core::Context::new();
  app.use_component(template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();

  // Register a deeply nested template so multiple nested namespaces resolve to the exact same normalized path (same shard)
  svc.register_template("a/b/c/d/e/f/page.cordis", "<p>nested-ok</p>").unwrap();
  let scopes =
    [("a", "b/c/d/e/f/page.cordis"), ("a/b", "c/d/e/f/page.cordis"), ("a/b/c", "d/e/f/page.cordis"), ("a/b/c/d", "e/f/page.cordis"), ("a/b/c/d/e", "f/page.cordis"), ("a/b/c/d/e/f", "page.cordis")];
  for &(ns, rel) in &scopes {
    let (_, scoped) = scoped_service(&app, ns);
    assert_eq!(call_path(&scoped, rel).unwrap().html, "<p>nested-ok</p>");
  }

  let cache_arc = svc.cache();
  assert_eq!(cache_arc.read().unwrap().scoped_resolved_max_shard_len(), 6);

  // Shrink scoped capacity to 2 and verify immediate eviction across shards
  cache_arc.write().unwrap().set_max_scoped(2);
  assert_eq!(cache_arc.read().unwrap().scoped_resolved_max_shard_len(), 2);

  // Shrink scoped capacity to 0 (clamped to 1) and verify eviction + cap enforcement on subsequent renders
  cache_arc.write().unwrap().set_max_scoped(0);
  assert_eq!(cache_arc.read().unwrap().scoped_resolved_max_shard_len(), 1);

  for &(ns, rel) in &scopes {
    let (_, scoped) = scoped_service(&app, ns);
    assert_eq!(call_path(&scoped, rel).unwrap().html, "<p>nested-ok</p>");
    assert!(cache_arc.read().unwrap().scoped_resolved_max_shard_len() <= 1);
  }
  assert!(cache_arc.read().unwrap().ledger().verify().is_ok());
  app.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn streaming_route_applies_prepared_stream_headers_and_preserves_custom_csp() {
  use cordis_server::ServerRequestEvent;
  use cordis_template::mount_template_stream_route;

  use crate::{extract_csp_nonce, inject_stream, start_server_with_templates};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  let custom_csp = "default-src 'self'; script-src 'strict-dynamic'";
  ctx
    .events()
    .on_cascade_async::<ServerRequestEvent, _>(
      move |p, next| {
        Box::pin(async move {
          if p.req.path() == "/stream-custom-csp" {
            p.res.set_header("content-security-policy", custom_csp);
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
  svc.register_template("s.cordis", "<main><p>{msg}</p></main>").unwrap();
  mount_template_stream_route(&ctx, "/stream-default", "s.cordis", |_| props([("msg", "hello".into())])).unwrap();
  mount_template_stream_route(&ctx, "/stream-custom-csp", "s.cordis", |_| props([("msg", "custom".into())])).unwrap();

  let (st1, h1, b1) = inject_stream(&server, "/stream-default").await;
  assert_eq!((st1, b1.as_str()), (200, "<main><p>hello</p></main>"));
  let n1 = extract_csp_nonce(h1.get("content-security-policy").unwrap());
  assert_eq!(h1.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(h1.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(h1.get("cache-control"), Some("no-store"));

  let (_, h2, _) = inject_stream(&server, "/stream-default").await;
  assert_ne!(n1, extract_csp_nonce(h2.get("content-security-policy").unwrap()), "streaming route CSP nonce must rotate per request");

  let (st_c, h_c, b_c) = inject_stream(&server, "/stream-custom-csp").await;
  assert_eq!((st_c, b_c.as_str()), (200, "<main><p>custom</p></main>"));
  assert_eq!(h_c.get("content-security-policy"), Some(custom_csp));

  // Verify PreparedStream with Link preload header synthesis and blocking status/header updates
  let blocking_doc = cordis_ssr::document(
    "en",
    cordis_ssr::h("head"),
    cordis_ssr::h("body")
      .child(cordis_ssr::head([cordis_ssr::h("link").attr("rel", "preload").attr("href", "/app.css").attr("as", "style")]))
      .child(cordis_ssr::blocking(async { cordis_ssr::Html::from("ready") })),
  );
  let opts = RenderOptions::default().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled).with_emit_link_headers(true);
  opts.response.set_status(201);
  opts.response.insert_header("x-template-mode", "prepared-stream");
  let prepared = cordis_ssr::prepare_stream_with_options(blocking_doc, opts).await.unwrap();
  assert!(prepared.link_headers().iter().any(|h| h.contains("</app.css>; rel=preload; as=style")), "expected synthesized Link header, got {:?}", prepared.link_headers());
  let mut applied_status = None;
  let applied_headers: std::cell::RefCell<Vec<(String, String)>> = std::cell::RefCell::new(Vec::new());
  prepared.apply_response_headers(
    |s| applied_status = Some(s),
    |k| applied_headers.borrow().iter().any(|(hk, _)| hk.eq_ignore_ascii_case(k)),
    |k, v| applied_headers.borrow_mut().push((k.to_owned(), v.to_owned())),
    |k, v| applied_headers.borrow_mut().push((k.to_owned(), v.to_owned())),
  );
  assert_eq!(applied_status, Some(201));
  let applied_headers = applied_headers.into_inner();
  assert!(applied_headers.iter().any(|(k, v)| k == "x-template-mode" && v == "prepared-stream"));
  assert!(applied_headers.iter().any(|(k, v)| k == "link" && v.contains("</app.css>; rel=preload; as=style")));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn cached_sync_mounted_route_inline_fast_path_preserves_nonces_and_redaction() {
  use cordis_template::mount_template_route;

  use crate::{extract_csp_nonce, inject_bytes, start_server_with_templates};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("fast.cordis", "<article><h1>{title}</h1><p>{body}</p></article>").unwrap();
  svc.register_template("boom_inline.cordis", "<p>{1 / 0}</p>").unwrap();
  mount_template_route(&ctx, "/fast", "fast.cordis", |_| props([("title", "Hi".into()), ("body", "Cached".into())])).unwrap();
  mount_template_route(&ctx, "/boom-inline", "boom_inline.cordis", |_| HashMap::new()).unwrap();

  // First call populates ResolvedCache; subsequent calls hit the inline fast path.
  let (st1, h1, b1) = inject_bytes(&server, "/fast").await;
  assert_eq!((st1, b1.as_str()), (200, "<article><h1>Hi</h1><p>Cached</p></article>"));
  let n1 = extract_csp_nonce(h1.get("content-security-policy").unwrap());

  let (st2, h2, b2) = inject_bytes(&server, "/fast").await;
  assert_eq!((st2, b2.as_str()), (200, "<article><h1>Hi</h1><p>Cached</p></article>"));
  let n2 = extract_csp_nonce(h2.get("content-security-policy").unwrap());
  assert_ne!(n1, n2, "inline fast path must still rotate per-request CSP nonces");

  // Runtime VM error on cached inline route still returns redacted 500
  let (st_err1, _, _) = inject_bytes(&server, "/boom-inline").await;
  let (st_err2, _, _) = inject_bytes(&server, "/boom-inline").await;
  assert_eq!((st_err1, st_err2), (500, 500));

  ctx.fiber().dispose().await.unwrap();
}
