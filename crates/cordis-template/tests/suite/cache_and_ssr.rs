use std::collections::{HashMap, HashSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::Arc;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use std::sync::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::RwLock;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use cordis_fs::{Fs, WatchEventKind};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
use cordis_ssr::{PageInfo, RenderHead, RenderOptions};
#[cfg(not(target_arch = "wasm32"))]
use cordis_template::is_template_path;
use cordis_template::{
  CacheStatus, DEFAULT_MAX_ARTIFACTS, RenderContext, TemplateCache, TemplateConfig, TemplateError, TemplateRequest, TemplateService, TemplateValue, VmErrorKind, render_stream, render_to_string_async,
  render_via_ssr_document_stream_async,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use cordis_template::{TemplateInterceptMeta, mount_template_route, mount_template_stream_route};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::Notify;

#[cfg(not(target_arch = "wasm32"))]
use crate::{MemWatcherHarness, TempDir, attach_ready_watcher, wait_until_notified};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::{
  assert_html_security_headers, assert_single_permit_route_contention, drain_finalized_body, extract_csp_nonce, inject_bytes, inject_stream, install_custom_csp_middleware, observe_server_errors,
  start_server_with_templates, start_tcp_server_with_templates, tcp_get,
};
use crate::{call_path, collect_stream, compile, insert_templates, no_nonce_opts, props, register_templates, scoped_service, start_template_service, start_template_service_with_config};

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
  assert!(matches!(cache.compile_and_insert("bad.cordis", "{unclosed"), Err(TemplateError::Parse { .. })));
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
  assert!(cache.get_by_path("mid.cordis").is_some(), "reverse dependent mid.cordis must remain compiled after reload_source");
  assert!(cache.get_by_path("page.cordis").is_some(), "reverse dependent page.cordis must remain compiled after reload_source");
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

#[test]
fn single_async_slot_with_timeout_outside_tokio_runtime_does_not_panic() {
  struct ThreadWaker(std::thread::Thread);
  impl std::task::Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
      self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.unpark();
    }
  }
  struct YieldOnce(bool);
  impl std::future::Future for YieldOnce {
    type Output = Result<String, TemplateError>;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
      if !self.0 {
        self.0 = true;
        cx.waker().wake_by_ref();
        return std::task::Poll::Pending;
      }
      std::task::Poll::Ready(Ok("<p>resolved</p>".into()))
    }
  }

  let tpl = compile("<main><slot name=\"feed\" /></main>");
  let opts = RenderOptions::new().with_boundary_timeout(Some(Duration::from_secs(5))).with_render_timeout(Some(Duration::from_secs(10)));
  let ctx = RenderContext::new().with_options(opts).with_async_slot("feed", || YieldOnce(false));

  let waker = std::task::Waker::from(Arc::new(ThreadWaker(std::thread::current())));
  let mut cx = std::task::Context::from_waker(&waker);
  let empty = HashMap::new();
  let mut fut = std::pin::pin!(render_to_string_async(&tpl, &empty, &ctx));
  let html = loop {
    match fut.as_mut().poll(&mut cx) {
      std::task::Poll::Ready(res) => break res.unwrap(),
      std::task::Poll::Pending => std::thread::park(),
    }
  };
  assert_eq!(html, "<main><p>resolved</p></main>");
}

#[tokio::test(start_paused = true)]
async fn single_async_slot_failure_and_timeout_without_inline_fallback_emit_default_fallback() {
  let tpl_no_fb = compile("<main><slot name=\"feed\" /></main>");
  let expected_default = format!("<main>{}</main>", cordis_ssr::FALLBACK);

  let fail_ctx = RenderContext::new().with_async_slot("feed", || async { Err(TemplateError::Render("boom".into())) });
  let fail_html = render_to_string_async(&tpl_no_fb, &HashMap::new(), &fail_ctx).await.unwrap();
  assert_eq!(fail_html, expected_default);

  let timeout_opts = RenderOptions::new().with_boundary_timeout(Some(Duration::from_millis(50)));
  let timeout_ctx = RenderContext::new().with_options(timeout_opts).with_async_slot("feed", std::future::pending);
  let timeout_html = render_to_string_async(&tpl_no_fb, &HashMap::new(), &timeout_ctx).await.unwrap();
  assert_eq!(timeout_html, expected_default);

  // Inline fallback still takes precedence over default fallback when provided
  let tpl_with_fb = compile("<main><slot name=\"feed\"><em>inline</em></slot></main>");
  let inline_fail = render_to_string_async(&tpl_with_fb, &HashMap::new(), &fail_ctx).await.unwrap();
  assert_eq!(inline_fail, "<main><em>inline</em></main>");
  let inline_timeout = render_to_string_async(&tpl_with_fb, &HashMap::new(), &timeout_ctx).await.unwrap();
  assert_eq!(inline_timeout, "<main><em>inline</em></main>");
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
  for (bad, expected_reason) in [
    ("../tenant_b/secret.cordis", "escapes namespace `tenant_a`"),
    ("/tenant_b/secret.cordis", "is not allowed within namespace `tenant_a`"),
    ("a\\b.cordis", "is not allowed within namespace `tenant_a`"),
    ("a\0b.cordis", "is not allowed within namespace `tenant_a`"),
    (".", "is empty within namespace `tenant_a`"),
    ("", "is empty within namespace `tenant_a`"),
  ] {
    let err = call_path(&scoped_a, bad);
    assert!(matches!(&err, Err(TemplateError::Cache(msg)) if msg.contains(expected_reason)), "expected TemplateError::Cache containing `{expected_reason}` for `{bad}`, got {err:?}");
  }
  let escape_err = call_path(&scoped_a, "escape.cordis");
  assert!(
    matches!(&escape_err, Err(TemplateError::Cache(msg)) if msg.contains("escapes namespace `tenant_a`")),
    "transitive cross-namespace import must fail with namespace escape error, got {escape_err:?}"
  );

  // Nested monotonic fail-closed confinement
  let (sub_shared, scoped_shared) = scoped_service(&child_a, "tenant_a/shared");
  assert_eq!(call_path(&scoped_shared, "badge.cordis").unwrap().html, "<em></em>");
  let (_widened, scoped_widened) = scoped_service(&sub_shared, "tenant_a");
  assert_eq!(call_path(&scoped_widened, "badge.cordis").unwrap().html, "<em></em>");
  let widened_err = call_path(&scoped_widened, "card.cordis");
  assert!(
    matches!(&widened_err, Err(TemplateError::Cache(msg)) if msg.contains("tenant_a/shared/card.cordis") && msg.contains("not found in cache")),
    "nested intercept must remain confined to `tenant_a/shared`, got {widened_err:?}"
  );
  let (_disjoint, scoped_disjoint) = scoped_service(&child_a, "tenant_b");
  let disjoint_err = call_path(&scoped_disjoint, "secret.cordis");
  assert!(
    matches!(&disjoint_err, Err(TemplateError::Cache(msg)) if msg.contains("invalid template namespace")),
    "disjoint nested intercept must fail closed with invalid namespace error, got {disjoint_err:?}"
  );

  // Bounded per-shard scoped resolved cache under high namespace cardinality
  let (app2, svc2) = start_template_service_with_config(TemplateConfig { max_scoped_per_shard: 4, ..Default::default() }).await;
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

  // Real filesystem watcher with shared TempDir + readiness signal (zero wall-clock sleeps)
  let dir = TempDir::new("tpl-watch");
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

    let sym_dir = TempDir::new("tpl-symlink");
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
  // Missing Server / TemplateService errors
  let empty_ctx = cordis_core::Context::new();
  assert!(matches!(mount_template_route(&empty_ctx, "/x", "a.cordis", |_| HashMap::new()), Err(TemplateError::Render(_))));

  // Buffered & streaming routes, nested components, CSP nonce rotation, custom CSP preservation, error redaction, 404 before stream
  let (ctx, server, svc) = start_server_with_templates(None).await;
  let custom_csp = "default-src 'self'; script-src 'strict-dynamic'";
  install_custom_csp_middleware(&ctx, "/custom-csp", custom_csp);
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
  assert_html_security_headers(&hs);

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
  assert!(matches!(mount_template_route(&scoped_ctx, "/bad-mount", "../other/priv.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));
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
  assert_single_permit_route_contention(lim_cfg, "/hold", "hold", "done").await;

  // Real loopback TCP: streaming error redaction & disconnect triggers cancel-on-drop
  let tcp_cfg = TemplateConfig {
    limits: cordis_template::VmLimits { max_allocations: 2 * 1024 * 1024, ..Default::default() },
    max_concurrent_renders: 1,
    render_permit_timeout: Duration::from_secs(2),
    ..TemplateConfig::default()
  };
  let (tcp_ctx, tcp_srv, tcp_svc, addr) = start_tcp_server_with_templates(tcp_cfg).await;
  let tcp_errors = observe_server_errors(&tcp_ctx);
  let tcp_secret = "secret-live-tcp-stack-trace";
  tcp_svc.register_host_fn("tcp_boom", move |_| Err(tcp_secret.to_owned()));
  register_templates(&tcp_svc, &[("ok.cordis", "<p>tcp-ok</p>"), ("boom.cordis", "<p>{tcp_boom()}</p>"), ("big.cordis", "{#each xs as x}<p>{pad}</p>{/each}")]);
  mount_template_stream_route(&tcp_ctx, "/tcp-ok", "ok.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&tcp_ctx, "/tcp-err-buf", "boom.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&tcp_ctx, "/tcp-err-stream", "boom.cordis", |_| HashMap::new()).unwrap();
  let chunk_pad = "x".repeat(2048);
  mount_template_stream_route(&tcp_ctx, "/tcp-big", "big.cordis", move |_| {
    props([("xs", TemplateValue::List((0..512).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(chunk_pad.as_str()))])
  })
  .unwrap();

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

  let disabled_cfg = TemplateConfig { render_options: no_nonce_opts(), ..Default::default() };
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
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), max_scoped_per_shard: 4, ..Default::default() }));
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
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::from_secs(5), ..Default::default() }));

  // 1. Saturation past non-zero render_permit_timeout returns TEMPLATE_OVERLOADED
  let held = svc.acquire_render_permit().await.expect("initial permit must succeed");
  let err = svc.acquire_render_permit().await.expect_err("saturated permit must time out with TEMPLATE_OVERLOADED");
  assert_eq!(err, TemplateError::Overloaded);
  assert_eq!(err.redacted_message(), "TEMPLATE_OVERLOADED");

  // 2. Queued waiter succeeds once held permit is released before timeout
  let started = Arc::new(Notify::new());
  let waiter = tokio::spawn({
    let svc = Arc::clone(&svc);
    let started = Arc::clone(&started);
    async move {
      started.notify_one();
      svc.acquire_render_permit().await
    }
  });
  tokio::time::timeout(Duration::from_secs(5), started.notified()).await.expect("waiter task should start");
  tokio::time::advance(Duration::from_millis(10)).await;
  assert!(!waiter.is_finished(), "waiter must remain queued while permit is held");

  drop(held);
  let acquired =
    tokio::time::timeout(Duration::from_secs(5), waiter).await.expect("waiter task must finish promptly").expect("waiter task must not panic").expect("waiter must acquire permit once released");
  drop(acquired);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn direct_service_render_and_stream_enforce_max_concurrent_renders() {
  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let (app, svc) = start_template_service_with_config(cfg).await;
  svc.register_template("ns/p.cordis", "<p>hello</p>").unwrap();
  let (_, scoped) = scoped_service(&app, "ns");

  // 1. Direct render_stream holds permit until stream finishes
  let mut stream1 = svc.render_stream("ns/p.cordis", &HashMap::new()).expect("first stream must acquire permit");
  assert_eq!(svc.render("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  assert_eq!(svc.render_with_cancel("ns/p.cordis", &HashMap::new(), None), Err(TemplateError::Overloaded));
  assert_eq!(TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "p.cordis".into(), props: HashMap::new() }, None), Err(TemplateError::Overloaded));
  assert!(matches!(svc.render_stream("ns/p.cordis", &HashMap::new()), Err(TemplateError::Overloaded)));

  assert_eq!(collect_stream(&mut stream1).await, "<p>hello</p>");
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
  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_template("page.cordis", "<main>stream-body</main>").unwrap();
  mount_template_stream_route(&ctx, "/stream", "page.cordis", |_| HashMap::new()).unwrap();

  // Open first streaming response without draining it yet
  let resp1 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp1.status, 200);

  // While stream1 is still open, a second request must be rejected with 503 TEMPLATE_OVERLOADED
  let (st_busy, hdr_busy, _) = inject_bytes(&server, "/stream").await;
  assert_eq!(st_busy, 503);
  assert_eq!(hdr_busy.get("retry-after"), Some("1"));

  // Drain stream1 to completion; permit is released on Poll::Ready(None)
  assert_eq!(drain_finalized_body(resp1.body, "/stream").await, "<main>stream-body</main>");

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
  let (app, svc) = start_template_service_with_config(TemplateConfig { max_artifacts: 512, max_scoped_per_shard: 2, ..Default::default() }).await;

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
  // 1. Custom short render_timeout (25ms) cancels deterministically on Tokio's paused virtual clock
  //    well before the 5s fallback on both buffered & stream routes, with zero wall-clock assumptions.
  let custom_timeout = Duration::from_millis(25);
  let short_cfg = TemplateConfig { render_options: RenderOptions::default().with_render_timeout(Some(custom_timeout)), ..Default::default() };
  let (sctx, sserver, ssvc) = start_server_with_templates(Some(short_cfg)).await;
  assert_eq!(ssvc.render_timeout(), Some(custom_timeout));
  let serrors = observe_server_errors(&sctx);
  let (short_tx, short_rx) = std::sync::mpsc::channel::<()>();
  let short_rx = Arc::new(Mutex::new(short_rx));
  ssvc.register_host_fn("block_short", move |_| {
    let _ = short_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
    Ok(TemplateValue::String("never".into()))
  });
  ssvc.register_template("slow.cordis", "<p>{block_short()}</p>").unwrap();
  mount_template_route(&sctx, "/slow-buf", "slow.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&sctx, "/slow-stream", "slow.cordis", |_| HashMap::new()).unwrap();

  tokio::time::pause();
  for path in ["/slow-buf", "/slow-stream"] {
    let mut fut = Box::pin(inject_bytes(&sserver, path));
    tokio::select! {
      biased;
      _ = &mut fut => panic!("expected {path} to wait for custom render_timeout"),
      _ = tokio::task::yield_now() => {}
    }
    // Just before custom_timeout (24ms < 25ms): must still be pending.
    tokio::time::advance(Duration::from_millis(24)).await;
    tokio::select! {
      biased;
      _ = &mut fut => panic!("expected {path} to remain pending before custom render_timeout"),
      _ = tokio::task::yield_now() => {}
    }
    // Crossing custom_timeout (26ms < 5s default fallback): must cancel deterministically with 500.
    tokio::time::advance(Duration::from_millis(2)).await;
    let (st, _, _) = tokio::time::timeout(Duration::from_secs(5), fut).await.expect("timed-out route future must resolve promptly");
    assert_eq!(st, 500, "expected 500 timeout for {path}");
  }
  tokio::time::resume();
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
  let cfg = TemplateConfig {
    limits: cordis_template::VmLimits { max_allocations: 16 * 1024 * 1024, max_fuel: 250_000, max_loop_iterations: 4096, ..Default::default() },
    render_options: RenderOptions::default().with_max_output_bytes(Some(16 * 1024 * 1024)).with_render_timeout(Some(Duration::from_secs(5))),
    max_concurrent_renders: 1,
    render_permit_timeout: Duration::from_secs(2),
    ..TemplateConfig::default()
  };
  let (ctx, srv, svc, addr) = start_tcp_server_with_templates(cfg).await;

  let render_entered = Arc::new(Notify::new());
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

  register_templates(&svc, &[("ok.cordis", "<p>tcp-ok</p>"), ("large.cordis", "{#each xs as x}<p>{pad}</p>{/each}"), ("inflight.cordis", "{#each xs as x}{stream_step(x)}{/each}")]);

  mount_template_stream_route(&ctx, "/tcp-ok", "ok.cordis", |_| HashMap::new()).unwrap();
  let pad = "a".repeat(4096);
  mount_template_stream_route(&ctx, "/tcp-large", "large.cordis", move |_| {
    props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(pad.as_str()))])
  })
  .unwrap();
  mount_template_stream_route(&ctx, "/tcp-inflight", "inflight.cordis", |_| props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect()))])).unwrap();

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
  let (st_after, _, body_after) = tokio::time::timeout(Duration::from_secs(2), tcp_get(&addr, "/tcp-ok")).await.expect("subsequent TCP request must succeed after mid-stream disconnect");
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

  let (st_after2, _, body_after2) = tokio::time::timeout(Duration::from_secs(2), tcp_get(&addr, "/tcp-ok")).await.expect("subsequent TCP request must succeed after in-flight disconnect");
  assert_eq!((st_after2, body_after2.as_str()), (200, "<p>tcp-ok</p>"));
  assert!(render_steps.load(Ordering::Acquire) >= 1);
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must not leak after in-flight TCP disconnect");

  tokio::time::timeout(Duration::from_secs(5), srv.close()).await.expect("server close must drain cleanly");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn max_concurrent_renders_zero_clamps_to_single_permit_contention() {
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

  let stream = svc.render_stream("p.cordis", &HashMap::new()).expect("stream must acquire permit once released");
  assert_eq!(svc.render("p.cordis", &HashMap::new()), Err(TemplateError::Overloaded));
  assert_eq!(collect_stream(stream).await, "<p>clamped</p>");
  assert_eq!(svc.render("p.cordis", &HashMap::new()).unwrap().html, "<p>clamped</p>");

  #[cfg(feature = "server")]
  assert_single_permit_route_contention(cfg, "/hold-zero", "hold_zero", "ok").await;
}

fn with_concurrent_scoped_readers(svc: &cordis_core::Scoped<TemplateService>, scoped: &cordis_core::Scoped<TemplateService>, path: &str, rel: &str, allow_not_found: bool, writer: impl FnOnce()) {
  let start = Arc::new(std::sync::Barrier::new(5));
  let stop = Arc::new(AtomicBool::new(false));
  let mut readers = Vec::new();
  for tid in 0..4 {
    let (s, sc, p, r_path, b, st) = (svc.clone(), scoped.clone(), path.to_owned(), rel.to_owned(), Arc::clone(&start), Arc::clone(&stop));
    readers.push(std::thread::spawn(move || {
      let empty = HashMap::new();
      b.wait();
      while !st.load(Ordering::Acquire) {
        let res = if tid % 2 == 0 { s.render(&p, &empty) } else { call_path(&sc, &r_path) };
        match res {
          Ok(resp) => assert!(!resp.html.is_empty(), "concurrent reader observed empty html for `{p}`"),
          Err(TemplateError::Cache(_)) if allow_not_found => {}
          Err(other) => panic!("unexpected concurrent reader error for `{p}` (allow_not_found={allow_not_found}): {other:?}"),
        }
      }
    }));
  }
  start.wait();
  writer();
  stop.store(true, Ordering::Release);
  for r in readers {
    r.join().unwrap();
  }
}

#[tokio::test]
async fn resolved_cache_insert_if_version_discards_stale_entries_on_reload_and_invalidation() {
  let (app, svc) = start_template_service_with_config(TemplateConfig { render_options: no_nonce_opts(), ..Default::default() }).await;
  let (_child, scoped) = scoped_service(&app, "tenant");

  // 1. Concurrent reload waves (unscoped + scoped): stale in-flight resolutions must never poison ResolvedCache
  register_templates(&svc, &[("tenant/leaf.cordis", "<em>v0</em>"), ("tenant/page.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"v0\"><Leaf /></div>")]);

  let cache_arc = svc.cache();
  for wave in 1..=20 {
    with_concurrent_scoped_readers(&svc, &scoped, "tenant/page.cordis", "page.cordis", false, || {
      for step in 0..10 {
        let tag = format!("w{wave}-s{step}");
        let mut g = cache_arc.write().unwrap();
        g.compile_and_insert("tenant/leaf.cordis", &format!("<em>{tag}</em>")).unwrap();
        g.compile_and_insert("tenant/page.cordis", &format!("---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"{tag}\"><Leaf /></div>")).unwrap();
        drop(g);
        std::thread::yield_now();
      }
    });
    let expected = format!("<div data-v=\"w{wave}-s9\"><em>w{wave}-s9</em></div>");
    assert_eq!(svc.render("tenant/page.cordis", &HashMap::new()).unwrap().html, expected);
    assert_eq!(call_path(&scoped, "page.cordis").unwrap().html, expected);
  }

  // 2. Concurrent removal/invalidation: stale in-flight resolutions must never resurrect removed entries
  for round in 0..15 {
    let path = format!("tenant/ephemeral_{round}.cordis");
    let rel = format!("ephemeral_{round}.cordis");
    svc.register_template(&path, &format!("<p>r{round}</p>")).unwrap();
    with_concurrent_scoped_readers(&svc, &scoped, &path, &rel, true, || {
      std::thread::yield_now();
      cache_arc.write().unwrap().remove_path(&path);
    });
    assert!(matches!(svc.render(&path, &HashMap::new()), Err(TemplateError::Cache(_))), "unscoped stale insert resurrected removed template `{path}`");
    assert!(matches!(call_path(&scoped, &rel), Err(TemplateError::Cache(_))), "scoped stale insert resurrected removed template `{rel}`");
  }

  assert!(cache_arc.read().unwrap().ledger().verify().is_ok());
  app.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn set_max_scoped_shrink_evicts_excess_and_preserves_invariants() {
  let (app, svc) = start_template_service_with_config(TemplateConfig { max_artifacts: 64, max_scoped_per_shard: 16, ..Default::default() }).await;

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
  let (ctx, server, svc) = start_server_with_templates(None).await;
  let custom_csp = "default-src 'self'; script-src 'strict-dynamic'";
  install_custom_csp_middleware(&ctx, "/stream-custom-csp", custom_csp);
  svc.register_template("s.cordis", "<main><p>{msg}</p></main>").unwrap();
  mount_template_stream_route(&ctx, "/stream-default", "s.cordis", |_| props([("msg", "hello".into())])).unwrap();
  mount_template_stream_route(&ctx, "/stream-custom-csp", "s.cordis", |_| props([("msg", "custom".into())])).unwrap();

  let (st1, h1, b1) = inject_stream(&server, "/stream-default").await;
  assert_eq!((st1, b1.as_str()), (200, "<main><p>hello</p></main>"));
  let n1 = extract_csp_nonce(h1.get("content-security-policy").unwrap());
  assert_html_security_headers(&h1);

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
  let opts = no_nonce_opts().with_emit_link_headers(true);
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
  let (ctx, server, svc) = start_server_with_templates(None).await;
  register_templates(&svc, &[("fast.cordis", "<article><h1>{title}</h1><p>{body}</p></article>"), ("boom_inline.cordis", "<p>{1 / 0}</p>")]);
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

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn transitive_inline_safety_routes_loops_large_and_fanout_through_render_mounted() {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
  use std::task::{Context as TaskContext, Poll, Waker};

  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_render_timeout(Some(Duration::from_millis(15))),
    max_concurrent_renders: 1,
    limits: cordis_template::VmLimits { max_fuel: 5_000_000, max_loop_iterations: 500_000, max_allocations: 16 * 1024 * 1024, ..Default::default() },
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;

  let big_body = "x".repeat(20 * 1024);
  register_templates(
    &svc,
    &[
      ("small_child.cordis", "<span>{label}</span>"),
      ("small_root.cordis", "---\nimport Child from './small_child.cordis';\n---\n<p><Child label={msg} /></p>"),
      ("loop_root.cordis", "{#each xs as x}<span>{x}</span>{/each}"),
      ("slow_loop.cordis", "{#each outer as a}{#each inner as b}<i>{a}:{b}</i>{/each}{/each}"),
      ("big_child.cordis", &format!("<div>{big_body}</div>")),
      ("big_root.cordis", "---\nimport Big from './big_child.cordis';\n---\n<Big />"),
      // Fan-out component graph: L0 -> 2x L1 -> ... -> 2^9 = 512 leaf expansions (> 256 ops)
      ("fan_leaf.cordis", "<i>a</i>"),
      ("fan_1.cordis", "---\nimport F from './fan_leaf.cordis';\n---\n<F /><F />"),
      ("fan_2.cordis", "---\nimport F from './fan_1.cordis';\n---\n<F /><F />"),
      ("fan_3.cordis", "---\nimport F from './fan_2.cordis';\n---\n<F /><F />"),
      ("fan_4.cordis", "---\nimport F from './fan_3.cordis';\n---\n<F /><F />"),
      ("fan_5.cordis", "---\nimport F from './fan_4.cordis';\n---\n<F /><F />"),
      ("fan_6.cordis", "---\nimport F from './fan_5.cordis';\n---\n<F /><F />"),
      ("fan_7.cordis", "---\nimport F from './fan_6.cordis';\n---\n<F /><F />"),
      ("fan_8.cordis", "---\nimport F from './fan_7.cordis';\n---\n<F /><F />"),
      ("fan_root.cordis", "---\nimport F from './fan_8.cordis';\n---\n<F /><F />"),
      // Cyclic component graph: A -> B -> A
      ("cyc_b.cordis", "---\nimport A from './cyc_a.cordis';\n---\n<A />"),
      ("cyc_a.cordis", "---\nimport B from './cyc_b.cordis';\n---\n<B />"),
    ],
  );

  // Warm ResolvedCache for all entries so routes hit get_cached_for_render
  let loop_props = props([("xs", TemplateValue::List((0..20).map(TemplateValue::Int).collect()))]);
  let slow_loop_props = props([("outer", TemplateValue::List((0..400).map(TemplateValue::Int).collect())), ("inner", TemplateValue::List((0..400).map(TemplateValue::Int).collect()))]);
  assert_eq!(svc.render("small_root.cordis", &props([("msg", "ok".into())])).unwrap().html, "<p><span>ok</span></p>");
  assert!(svc.render("loop_root.cordis", &loop_props).is_ok());
  assert!(svc.render("slow_loop.cordis", &props([("outer", TemplateValue::List(vec![])), ("inner", TemplateValue::List(vec![]))])).is_ok());
  assert!(svc.render("big_root.cordis", &HashMap::new()).is_ok());
  assert!(svc.render("fan_root.cordis", &HashMap::new()).is_ok());
  assert!(matches!(svc.render("cyc_a.cordis", &HashMap::new()), Err(TemplateError::Render(ref msg)) if msg.contains("maximum component nesting depth")));

  mount_template_route(&ctx, "/small", "small_root.cordis", |_| props([("msg", "ok".into())])).unwrap();
  mount_template_route(&ctx, "/loop", "loop_root.cordis", move |_| loop_props.clone()).unwrap();
  mount_template_route(&ctx, "/slow-loop", "slow_loop.cordis", move |_| slow_loop_props.clone()).unwrap();
  mount_template_route(&ctx, "/big", "big_root.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&ctx, "/fan", "fan_root.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&ctx, "/cyc", "cyc_a.cordis", |_| HashMap::new()).unwrap();

  let waker = Waker::noop();
  let mut tcx = TaskContext::from_waker(waker);

  // 1. Small loop-free template with small imported component takes inline fast path (Ready on first poll)
  assert_eq!(svc.is_cached_inline_safe("small_root.cordis"), Some(true));
  let mut small_fut = Box::pin(server.inject(Request::new("GET", "/small", Headers::new(), None, BodyLimit::default())));
  match small_fut.as_mut().poll(&mut tcx) {
    Poll::Ready(resp) => {
      let FinalizedBody::Bytes(bytes) = resp.body else { panic!("expected bytes") };
      assert_eq!((resp.status, std::str::from_utf8(&bytes).unwrap()), (200, "<p><span>ok</span></p>"));
    }
    Poll::Pending => panic!("expected `/small` to complete synchronously on the inline fast path"),
  }

  // 2. Loop, large imported component, fan-out graph, and cyclic graph must NOT take inline fast path
  for (tpl, route, expected_status) in [("loop_root.cordis", "/loop", 200u16), ("big_root.cordis", "/big", 200), ("fan_root.cordis", "/fan", 200), ("cyc_a.cordis", "/cyc", 500)] {
    assert_eq!(svc.is_cached_inline_safe(tpl), Some(false), "expected `{tpl}` to be excluded from inline fast path");
    let resp = server.inject(Request::new("GET", route, Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(resp.status, expected_status, "unexpected status for `{route}`");
  }

  // 3. Heavy loop route honors render_timeout through render_mounted
  let (st_slow, _, _) = inject_bytes(&server, "/slow-loop").await;
  assert_eq!(st_slow, 500, "expected heavy loop route to time out via render_mounted");

  // 4. Client drop on non-inline loop route triggers CancelOnDrop and releases the single render permit
  {
    let mut drop_fut = Box::pin(server.inject(Request::new("GET", "/slow-loop", Headers::new(), None, BodyLimit::default())));
    assert!(matches!(drop_fut.as_mut().poll(&mut tcx), Poll::Pending));
    drop(drop_fut);
  }
  let (st_after_drop, _, body_after_drop) = inject_bytes(&server, "/small").await;
  assert_eq!((st_after_drop, body_after_drop.as_str()), (200, "<p><span>ok</span></p>"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bounded_waiting_maps_and_watcher_retargeting_and_gated_dir_events() {
  // 1. Missing-import churn under small max_artifacts cap bounds waiting maps (max_unbound = 2 * max_artifacts = 4)
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(2);
  let imports: String = (0..12).map(|i| format!("import M{i} from './m{i}.cordis';\n")).collect();
  let parent_src = format!("---\n{imports}---\n<p>parent</p>");
  cache.compile_and_insert("/app/parent.cordis", &parent_src).unwrap();
  assert!(cache.get_by_path("/app/parent.cordis").is_some());

  // Oldest waiting dep (m0) was evicted from bounded waiting queue -> removing/creating it does NOT evict parent
  let ev_old = cache.remove_path("/app/m0.cordis");
  assert!(ev_old.is_empty(), "evicted waiting dep m0 should not invalidate parent");
  assert!(cache.get_by_path("/app/parent.cordis").is_some());

  // Newest waiting dep (m11) is still tracked -> file event wakes and invalidates parent without evicting its compiled artifact
  let ev_new = cache.remove_path("/app/m11.cordis");
  assert!(!ev_new.is_empty(), "retained waiting dep m11 must invalidate parent");
  assert!(cache.get_by_path("/app/parent.cordis").is_some(), "waiting parent compiled artifact must remain bound");

  // 2. File creation and directory creation wake pruned waiting parents via watcher
  let wcache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = wcache.write().unwrap();
    c.set_max_artifacts(2);
    c.compile_and_insert("/root/page.cordis", "---\nimport Sub from './sub/missing.cordis';\n---\n<Sub />").unwrap();
    // Churn unbound entries to force /root/sub/missing.cordis from entries into waiting_parents_by_dep
    for i in 0..8 {
      let _ = c.intern_path(format!("/root/churn/u{i}.cordis"));
    }
    assert!(c.get_by_path("/root/page.cordis").is_some());
  }
  let harness = MemWatcherHarness::new("mem:///root", Arc::clone(&wcache));

  // Unrelated CreateDir / RemoveDir must skip cache invalidation (no callback emitted)
  harness.emit("mem:///root/unrelated_dir", WatchEventKind::CreateDir);
  harness.emit("mem:///root/unrelated_dir", WatchEventKind::RemoveDir);
  assert!(harness.take_events().is_empty(), "unrelated dir events must not trigger invalidation");
  assert!(wcache.read().unwrap().get_by_path("/root/page.cordis").is_some());

  // CreateDir on /root/sub wakes waiting parent /root/page.cordis
  harness.emit("mem:///root/sub", WatchEventKind::CreateDir);
  assert!(wcache.read().unwrap().get_by_path("/root/page.cordis").is_some(), "waiting parent remains compiled after CreateDir invalidation");
  let dir_events = harness.take_events();
  assert_eq!(dir_events.len(), 1);
  assert!(!dir_events[0].invalidated.is_empty(), "CreateDir must report invalidated waiting parent");

  // Re-insert and test file Create event waking pruned waiting parent
  {
    let mut c = wcache.write().unwrap();
    c.compile_and_insert("/root/page2.cordis", "---\nimport Missing from './missing2.cordis';\n---\n<Missing />").unwrap();
    for i in 0..8 {
      let _ = c.intern_path(format!("/root/churn2/u{i}.cordis"));
    }
  }
  harness.emit("mem:///root/missing2.cordis", WatchEventKind::Create);
  assert!(wcache.read().unwrap().get_by_path("/root/page2.cordis").is_some(), "waiting parent remains compiled after Create invalidation");
  let file_events = harness.take_events();
  assert_eq!(file_events.len(), 1);
  assert!(!file_events[0].invalidated.is_empty(), "Create must report invalidated waiting parent");

  // 3. Symlink root retargeting & deleted symlink root handling (unix)
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    use cordis_fs::{WatchEvent, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let tmp = TempDir::new("tpl-retarget");
    let target_a = tmp.path().join("target_a");
    let target_b = tmp.path().join("target_b");
    std::fs::create_dir_all(&target_a).unwrap();
    std::fs::create_dir_all(&target_b).unwrap();
    let link = tmp.path().join("link");
    symlink(&target_a, &link).unwrap();

    let canon_a = std::fs::canonicalize(&target_a).unwrap();
    let canon_b = std::fs::canonicalize(&target_b).unwrap();
    let link_url = url::Url::from_directory_path(&link).unwrap();

    let scache = Arc::new(RwLock::new(TemplateCache::new()));
    let watcher = Arc::new(Watcher::new(link_url.clone(), WatchOptions::default()));
    let _tw = TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&scache), None);

    // Prime canon_root with target_a
    scache.write().unwrap().compile_and_insert(link.join("a.cordis"), "<p>a</p>").unwrap();
    watcher.emit_event(WatchEvent { url: url::Url::from_file_path(canon_a.join("a.cordis")).unwrap(), kind: WatchEventKind::Modify });
    assert!(scache.read().unwrap().get_by_path(link.join("a.cordis")).is_none());

    // Retarget symlink link -> target_b
    std::fs::remove_file(&link).unwrap();
    symlink(&target_b, &link).unwrap();

    scache.write().unwrap().compile_and_insert(link.join("b.cordis"), "<p>b</p>").unwrap();
    scache.write().unwrap().compile_and_insert(canon_b.join("b.cordis"), "<p>b2</p>").unwrap();
    watcher.emit_event(WatchEvent { url: url::Url::from_file_path(canon_b.join("b.cordis")).unwrap(), kind: WatchEventKind::Modify });
    assert!(scache.read().unwrap().get_by_path(link.join("b.cordis")).is_none(), "retargeted symlink must invalidate raw link path");
    assert!(scache.read().unwrap().get_by_path(canon_b.join("b.cordis")).is_none(), "retargeted symlink must invalidate new canonical path");

    // Deleted symlink root must not panic on subsequent events
    std::fs::remove_file(&link).unwrap();
    scache.write().unwrap().compile_and_insert(link.join("c.cordis"), "<p>c</p>").unwrap();
    watcher.emit_event(WatchEvent { url: link_url, kind: WatchEventKind::RemoveDir });
    assert!(scache.read().unwrap().get_by_path(link.join("c.cordis")).is_none());
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn call_with_permit_and_cancel_enforces_single_permit_and_cancellation() {
  let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
  let (app, svc) = start_template_service_with_config(cfg).await;
  let (_child, scoped) = scoped_service(&app, "tenant");
  svc.register_template("tenant/hello.cordis", "<p>hi {name}</p>").unwrap();

  // Acquire the single permit upfront; concurrent try_acquire must fail with Overloaded
  let permit = svc.acquire_render_permit().await.unwrap();
  assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);

  // Passing the pre-acquired permit executes without dropping/re-acquiring and releases it on return
  let resp = TemplateService::call_with_permit_and_cancel(&scoped, TemplateRequest { path: "hello.cordis".into(), props: props([("name", "world".into())]) }, permit, None).unwrap();
  assert_eq!(resp.html, "<p>hi world</p>");
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must be released after call_with_permit_and_cancel returns");

  // Pre-cancelled flag returns Cancelled and releases permit
  let permit2 = svc.acquire_render_permit().await.unwrap();
  let cancel = Arc::new(AtomicBool::new(true));
  let err = TemplateService::call_with_permit_and_cancel(&scoped, TemplateRequest { path: "hello.cordis".into(), props: HashMap::new() }, permit2, Some(cancel)).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. }));
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must be released after cancelled call_with_permit_and_cancel");

  // Mid-render cancellation via host fn returns Cancelled and releases permit
  let cancel_mid = Arc::new(AtomicBool::new(false));
  let cancel_mid_cb = Arc::clone(&cancel_mid);
  svc.register_host_fn("trip_cancel", move |_| {
    cancel_mid_cb.store(true, Ordering::Release);
    Ok(TemplateValue::String("x".into()))
  });
  svc.register_template("tenant/mid.cordis", "{#each xs as x}{trip_cancel()}{/each}").unwrap();
  let permit3 = svc.acquire_render_permit().await.unwrap();
  let err_mid = TemplateService::call_with_permit_and_cancel(
    &scoped,
    TemplateRequest { path: "mid.cordis".into(), props: props([("xs", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)]))]) },
    permit3,
    Some(cancel_mid),
  )
  .unwrap_err();
  assert!(matches!(err_mid, TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. }));
  assert!(svc.try_acquire_render_permit().is_ok(), "permit must be released after mid-render cancellation");

  app.fiber().dispose().await.unwrap();
}

#[test]
fn resolved_cache_per_shard_isolation_and_delta_all_patching() {
  let svc = TemplateService::new();
  register_templates(
    &svc,
    &[
      ("graph_a/leaf.cordis", "<em>A</em>"),
      ("graph_a/page.cordis", "---\nimport LeafA from './leaf.cordis';\n---\n<main><LeafA /></main>"),
      ("graph_b/leaf.cordis", "<span>B0</span>"),
      ("graph_b/page.cordis", "---\nimport LeafB from './leaf.cordis';\n---\n<section><LeafB /></section>"),
      ("graph_b/solo.cordis", "<p>solo0</p>"),
    ],
  );

  // Warm Graph A and `all` caches
  let a_before = svc.render_context_for("graph_a/page.cordis").unwrap();
  let all_before = svc.render_context().unwrap();

  // Churning an import-free template on Graph B keeps Graph A's entry AND reuses `all.components` Arc
  for i in 1..=8 {
    svc.register_template("graph_b/solo.cordis", &format!("<p>solo{i}</p>")).unwrap();
  }
  let a_after_solo = svc.render_context_for("graph_a/page.cordis").unwrap();
  let all_after_solo = svc.render_context().unwrap();
  assert!(Arc::ptr_eq(&a_before.components, &a_after_solo.components), "unrelated Graph B churn must not evict Graph A resolved entry");
  assert!(Arc::ptr_eq(&all_before.components, &all_after_solo.components), "import-free single-path delta patch must preserve all.components Arc");

  // Churning Graph B leaf delta-patches `all` so `LeafB` updates while Graph A stays warm
  svc.register_template("graph_b/leaf.cordis", "<span>B1</span>").unwrap();
  let a_after_leaf = svc.render_context_for("graph_a/page.cordis").unwrap();
  assert!(Arc::ptr_eq(&a_before.components, &a_after_leaf.components), "Graph B dependency churn must not evict Graph A resolved entry");
  let all_after_leaf = svc.render_context().unwrap();
  let b_page_tpl = svc.get_by_path("graph_b/page.cordis").unwrap();
  assert_eq!(cordis_template::render_to_string(&b_page_tpl, &HashMap::new(), &all_after_leaf).unwrap(), "<section><span>B1</span></section>");

  // Removing an import from Graph B falls back cleanly to full rebuild without stale `LeafB`
  svc.register_template("graph_b/page.cordis", "<section>no-import</section>").unwrap();
  let all_after_drop = svc.render_context().unwrap();
  assert!(!all_after_drop.components.contains_key("LeafB"), "removed import must be dropped from rebuilt all graph");
  assert!(all_after_drop.components.contains_key("LeafA"), "unrelated Graph A component must remain in rebuilt all graph");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn resolved_cache_singleflight_coalesces_16_threads_and_recovers_from_errors() {
  let (app, svc_scoped) = start_template_service().await;
  let svc = Arc::new(TemplateService::new());
  register_templates(&svc, &[("sf/leaf.cordis", "<b>ok</b>"), ("sf/root.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div><Leaf /></div>")]);

  // 16-thread cold-miss barrier on `resolve_for_render_cached` shares one resolved Arc
  let threads = 16usize;
  let barrier = Arc::new(std::sync::Barrier::new(threads));
  let mut handles = Vec::with_capacity(threads);
  for _ in 0..threads {
    let (s, b) = (Arc::clone(&svc), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      b.wait();
      s.render_context_for("sf/root.cordis").unwrap()
    }));
  }
  let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  for rc in &results[1..] {
    assert!(Arc::ptr_eq(&results[0].components, &rc.components), "all 16 cold-miss threads must coalesce onto a single resolved Arc");
  }

  // 16-thread cold-miss barrier on `resolve_all_components_cached` shares one `all` Arc
  let barrier_all = Arc::new(std::sync::Barrier::new(threads));
  let mut handles_all = Vec::with_capacity(threads);
  for _ in 0..threads {
    let (s, b) = (Arc::clone(&svc), Arc::clone(&barrier_all));
    handles_all.push(std::thread::spawn(move || {
      b.wait();
      s.render_context().unwrap()
    }));
  }
  let all_results: Vec<_> = handles_all.into_iter().map(|h| h.join().unwrap()).collect();
  for rc in &all_results[1..] {
    assert!(Arc::ptr_eq(&all_results[0].components, &rc.components), "all 16 cold-miss threads on `all` must coalesce onto a single Arc");
  }

  // 16-thread cold-miss barrier on leader error wakes all followers cleanly and allows subsequent retry
  let barrier_err = Arc::new(std::sync::Barrier::new(threads));
  let mut handles_err = Vec::with_capacity(threads);
  for _ in 0..threads {
    let (s, b) = (Arc::clone(&svc), Arc::clone(&barrier_err));
    handles_err.push(std::thread::spawn(move || {
      b.wait();
      s.render("sf/missing.cordis", &HashMap::new())
    }));
  }
  for h in handles_err {
    let err = h.join().unwrap();
    assert!(matches!(err, Err(TemplateError::Cache(ref msg)) if msg.contains("not found in cache")), "expected cache miss error, got {err:?}");
  }
  svc.register_template("sf/missing.cordis", "<p>recovered</p>").unwrap();
  assert_eq!(svc.render("sf/missing.cordis", &HashMap::new()).unwrap().html, "<p>recovered</p>");

  // 16-thread cold-miss barrier on scoped `(path, namespace)` confinement error & valid render
  register_templates(&svc_scoped, &[("ns_sf/ok.cordis", "<p>scoped</p>"), ("ns_sf/escape.cordis", "---\nimport S from '../other/s.cordis';\n---\n<S />"), ("other/s.cordis", "<p>secret</p>")]);
  let (_child, scoped) = scoped_service(&app, "ns_sf");
  let barrier_sc = Arc::new(std::sync::Barrier::new(threads));
  let mut handles_sc = Vec::with_capacity(threads);
  for _ in 0..threads {
    let (sc, b) = (scoped.clone(), Arc::clone(&barrier_sc));
    handles_sc.push(std::thread::spawn(move || {
      b.wait();
      (call_path(&sc, "ok.cordis"), call_path(&sc, "escape.cordis"))
    }));
  }
  for h in handles_sc {
    let (ok_res, esc_res) = h.join().unwrap();
    assert_eq!(ok_res.unwrap().html, "<p>scoped</p>");
    assert!(matches!(esc_res, Err(TemplateError::Cache(ref msg)) if msg.contains("escapes namespace `ns_sf`")));
  }

  app.fiber().dispose().await.unwrap();
}

#[test]
fn compiled_template_postcard_roundtrip_preserves_summary_and_equality() {
  for src in ["<p>static</p>", "<p>{host_fn()}</p>", "{#each items as x}<li>{x}</li>{/each}", "---\nimport Card from './card.cordis';\n---\n<Card><p>{name}</p></Card>"] {
    let tpl = compile(src);
    let bytes = tpl.to_postcard().unwrap();
    let decoded = cordis_template::CompiledTemplate::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, tpl, "postcard round-trip must preserve compiled template and inline summary for `{src}`");
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn streaming_route_prepare_stream_failure_redacts_ssr_error() {
  for mode in [cordis_ssr::StreamingMode::InOrder, cordis_ssr::StreamingMode::OutOfOrder] {
    let cfg = TemplateConfig { render_options: cordis_ssr::RenderOptions::default().with_streaming_mode(mode).with_max_output_bytes(Some(4)), ..Default::default() };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    let errors = observe_server_errors(&ctx);
    let secret = "INTERNAL_STREAM_SECRET_98765";
    svc.register_template("app/oversized.cordis", &format!("<p>{secret}</p>")).unwrap();
    mount_template_stream_route(&ctx, "/stream-fail", "app/oversized.cordis", |_| HashMap::new()).unwrap();

    let (status, _, body) = inject_bytes(&server, "/stream-fail").await;
    assert_eq!(status, 500, "prepare_stream_with_options failure must return HTTP 500 for {mode:?}");
    assert!(!body.contains(secret), "response body must not leak template secret");
    assert!(!body.contains("output limit") && !body.contains("max_output_bytes"), "response body must not leak internal SSR error details: {body}");

    let observed = errors.lock().unwrap().clone();
    assert!(!observed.is_empty(), "expected redacted ServerErrorEvent for {mode:?}");
    for msg in &observed {
      assert!(msg.contains("template render error"), "expected redacted message in ServerErrorEvent, got: {msg}");
      assert!(!msg.contains(secret), "ServerErrorEvent must not leak template secret: {msg}");
      assert!(!msg.contains("limit") && !msg.contains("bytes") && !msg.contains('4'), "ServerErrorEvent must not leak raw SsrError details: {msg}");
    }
    ctx.fiber().dispose().await.unwrap();
  }
}

#[test]
fn recursive_estimated_size_and_spoofed_postcard_recomputation() {
  let big = "x".repeat(20 * 1024);
  // Nested StaticHtml > 16 KiB inside conditional, slot fallback, and component slot
  for src in [format!("{{#if show}}<div>{big}</div>{{/if}}"), format!("<slot>{big}</slot>"), format!("<Card><p>{big}</p></Card>")] {
    let tpl = compile(&src);
    assert!(tpl.estimated_size > 16 * 1024, "nested StaticHtml must be counted in estimated_size, got {}", tpl.estimated_size);

    // Spoofing estimated_size = 1 in postcard must be recomputed on decode
    let mut spoofed = tpl.clone();
    spoofed.estimated_size = 1;
    let decoded = cordis_template::CompiledTemplate::from_postcard(&spoofed.to_postcard().unwrap()).unwrap();
    assert_eq!(decoded.estimated_size, tpl.estimated_size, "validate_decoded must recompute true estimated_size");
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_inline_cap_falls_back_to_render_mounted_and_hmr_reload_serves_200() {
  let (ctx, server, svc) = start_server_with_templates(None).await;
  // 1. Small inline_safe template with oversized runtime prop (> 32 KiB inline cap, < 64 KiB VmLimits)
  svc.register_template("small.cordis", "<p>{payload}</p>").unwrap();
  let big_prop = "A".repeat(40 * 1024);
  let big_prop_cl = big_prop.clone();
  mount_template_route(&ctx, "/big-prop", "small.cordis", move |_| props([("payload", TemplateValue::String(big_prop_cl.clone()))])).unwrap();
  // Warm resolved cache so inline_safe path is attempted on second request
  let (st1, _, body1) = inject_bytes(&server, "/big-prop").await;
  assert_eq!(st1, 200);
  assert_eq!(body1, format!("<p>{big_prop}</p>"));
  let (st2, _, body2) = inject_bytes(&server, "/big-prop").await;
  assert_eq!(st2, 200);
  assert_eq!(body2, format!("<p>{big_prop}</p>"));

  // 2. Heavy frontmatter (> 256 bindings) renders cleanly via render_mounted
  let mut heavy_fm = String::from("---\nconst b0 = 1;\n");
  for i in 1..270 {
    heavy_fm.push_str(&format!("const b{i} = b{} + 1;\n", i - 1));
  }
  heavy_fm.push_str("---\n<span>{b269}</span>");
  svc.register_template("heavy_fm.cordis", &heavy_fm).unwrap();
  mount_template_route(&ctx, "/heavy-fm", "heavy_fm.cordis", |_| HashMap::new()).unwrap();
  let (st_fm, _, body_fm) = inject_bytes(&server, "/heavy-fm").await;
  assert_eq!((st_fm, body_fm.as_str()), (200, "<span>270</span>"));

  // 3. Component edit via reload_source keeps dependent page compiled & HTTP 200 with updated HTML
  svc.register_template("components/header.cordis", "<header>v1</header>").unwrap();
  svc.register_template("pages/home.cordis", "---\nimport Header from '../components/header.cordis';\n---\n<main><Header /></main>").unwrap();
  mount_template_route(&ctx, "/home", "pages/home.cordis", |_| HashMap::new()).unwrap();
  let (st_v1, _, body_v1) = inject_bytes(&server, "/home").await;
  assert_eq!((st_v1, body_v1.as_str()), (200, "<main><header>v1</header></main>"));

  {
    let cache = svc.cache();
    let mut guard = cache.write().unwrap();
    let (_, affected) = guard.reload_source("components/header.cordis", "<header>v2</header>").unwrap();
    assert_eq!(affected.len(), 2);
    assert!(guard.get_by_path("pages/home.cordis").is_some(), "dependent page must stay compiled after component reload");
  }
  let (st_v2, _, body_v2) = inject_bytes(&server, "/home").await;
  assert_eq!((st_v2, body_v2.as_str()), (200, "<main><header>v2</header></main>"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn hmr_delete_preserves_dependents_and_watcher_root_confinement() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::TemplateWatcher;

  // 1. Deleting a component evicts only the component while keeping dependent pages compiled and invalidating ResolvedCache
  let svc = TemplateService::new();
  svc.register_template("comp/badge.cordis", "<b>v1</b>").unwrap();
  svc.register_template("pages/index.cordis", "---\nimport Badge from '../comp/badge.cordis';\n---\n<div><Badge /></div>").unwrap();
  assert_eq!(svc.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<div><b>v1</b></div>");
  {
    let cache = svc.cache();
    let mut guard = cache.write().unwrap();
    let affected = guard.remove_path("comp/badge.cordis");
    assert_eq!(affected.len(), 2);
    assert!(guard.get_by_path("comp/badge.cordis").is_none());
    assert!(guard.get_by_path("pages/index.cordis").is_some(), "dependent page must remain compiled when imported component is deleted");
  }
  // Re-adding comp/badge.cordis immediately resolves cleanly for pages/index.cordis
  svc.register_template("comp/badge.cordis", "<b>v2</b>").unwrap();
  assert_eq!(svc.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<div><b>v2</b></div>");

  // 2. Standalone root-scoped TemplateWatcher (attach_with_root): strips root_dir, ignores out-of-root events, and evicts on Modify, Create, and Remove
  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("comp/header.cordis", "<header>h1</header>").unwrap();
    c.compile_and_insert("pages/home.cordis", "---\nimport Header from '../comp/header.cordis';\n---\n<Header />").unwrap();
  }
  let fs_watcher = Arc::new(Watcher::new(url::Url::parse("mem:///workspace").unwrap(), WatchOptions::default()));
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl = Arc::clone(&events);
  let _tw =
    TemplateWatcher::attach_with_root(Arc::clone(&fs_watcher), Some(std::path::PathBuf::from("/workspace/site-a")), Arc::clone(&cache), Some(Arc::new(move |inv| ev_cl.lock().unwrap().push(inv))));

  // Event outside root_dir (/workspace/site-b/...) is completely ignored
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-b/comp/header.cordis").unwrap(), kind: WatchEventKind::Remove });
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-b/comp/header.cordis").unwrap(), kind: WatchEventKind::Modify });
  assert!(events.lock().unwrap().is_empty(), "events outside root_dir must be ignored");
  assert!(cache.read().unwrap().get_by_path("comp/header.cordis").is_some());

  // Modify inside root_dir evicts comp/header.cordis in standalone immediate mode
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/header.cordis").unwrap(), kind: WatchEventKind::Modify });
  assert_eq!(events.lock().unwrap().len(), 1);
  assert!(cache.read().unwrap().get_by_path("comp/header.cordis").is_none(), "Modify in root-scoped standalone watcher must evict cached template");
  assert!(cache.read().unwrap().get_by_path("pages/home.cordis").is_some(), "dependent page must remain compiled");

  // Re-insert and verify Create inside root_dir also evicts in standalone immediate mode
  cache.write().unwrap().compile_and_insert("comp/header.cordis", "<header>h2</header>").unwrap();
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/header.cordis").unwrap(), kind: WatchEventKind::Create });
  assert_eq!(events.lock().unwrap().len(), 2);
  assert!(cache.read().unwrap().get_by_path("comp/header.cordis").is_none(), "Create in root-scoped standalone watcher must evict cached template");

  // Re-insert and verify Remove inside root_dir strips root_dir -> evicts comp/header.cordis while keeping pages/home.cordis compiled
  cache.write().unwrap().compile_and_insert("comp/header.cordis", "<header>h3</header>").unwrap();
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/header.cordis").unwrap(), kind: WatchEventKind::Remove });
  assert!(cache.read().unwrap().get_by_path("comp/header.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("pages/home.cordis").is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_decoupled_root_confinement_and_on_remove_only_eviction() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::{TemplateWatchEviction, TemplateWatchOptions, TemplateWatcher};

  // 1. Rooted + OnRemoveOnly: ignores outside files, does NOT pre-evict on Modify/Create/CreateDir (avoids 404s during debounce), evicts on Remove/RemoveDir
  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("comp/nav.cordis", "<nav>v1</nav>").unwrap();
    c.compile_and_insert("pages/index.cordis", "---\nimport Nav from '../comp/nav.cordis';\n---\n<Nav />").unwrap();
  }
  let fs_watcher = Arc::new(Watcher::new(url::Url::parse("mem:///workspace").unwrap(), WatchOptions::default()));
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl = Arc::clone(&events);
  let opts = TemplateWatchOptions::new().with_root_dir("/workspace/site-a").with_eviction(TemplateWatchEviction::OnRemoveOnly);
  let _rooted_deferred = TemplateWatcher::attach_with_options(Arc::clone(&fs_watcher), Arc::clone(&cache), opts, Some(Arc::new(move |inv| ev_cl.lock().unwrap().push(inv))));

  // Outside root_dir is ignored
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-b/comp/nav.cordis").unwrap(), kind: WatchEventKind::Modify });
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-b/comp/nav.cordis").unwrap(), kind: WatchEventKind::Remove });
  assert!(events.lock().unwrap().is_empty());
  assert!(cache.read().unwrap().get_by_path("comp/nav.cordis").is_some());

  // Inside root_dir: Modify, Create, CreateDir notify listener without pre-evicting live artifacts
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/nav.cordis").unwrap(), kind: WatchEventKind::Modify });
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/nav.cordis").unwrap(), kind: WatchEventKind::Create });
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp").unwrap(), kind: WatchEventKind::CreateDir });
  assert_eq!(events.lock().unwrap().len(), 2);
  assert!(events.lock().unwrap().iter().all(|inv: &cordis_template::TemplateWatchInvalidation| inv.invalidated.is_empty()));
  assert!(cache.read().unwrap().get_by_path("comp/nav.cordis").is_some(), "OnRemoveOnly must not pre-evict on Modify/Create/CreateDir");

  // Remove inside root_dir evicts comp/nav.cordis while keeping pages/index.cordis compiled
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site-a/comp/nav.cordis").unwrap(), kind: WatchEventKind::Remove });
  assert!(cache.read().unwrap().get_by_path("comp/nav.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("pages/index.cordis").is_some());

  // 2. Unrooted + OnRemoveOnly: prevents premature 404s during debounce even without root_dir confinement
  let cache2 = Arc::new(RwLock::new(TemplateCache::new()));
  cache2.write().unwrap().compile_and_insert("/workspace/app/page.cordis", "<p>live</p>").unwrap();
  let fs_watcher2 = Arc::new(Watcher::new(url::Url::parse("mem:///workspace/app").unwrap(), WatchOptions::default()));
  let events2 = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl2 = Arc::clone(&events2);
  let _unrooted_deferred = TemplateWatcher::attach_with_options(
    Arc::clone(&fs_watcher2),
    Arc::clone(&cache2),
    TemplateWatchOptions::new().with_eviction(TemplateWatchEviction::OnRemoveOnly),
    Some(Arc::new(move |inv| ev_cl2.lock().unwrap().push(inv))),
  );
  fs_watcher2.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/app/page.cordis").unwrap(), kind: WatchEventKind::Modify });
  assert_eq!(events2.lock().unwrap().len(), 1);
  assert!(cache2.read().unwrap().get_by_path("/workspace/app/page.cordis").is_some(), "unrooted OnRemoveOnly must keep live artifact during debounce");
  fs_watcher2.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/app/page.cordis").unwrap(), kind: WatchEventKind::Remove });
  assert!(cache2.read().unwrap().get_by_path("/workspace/app/page.cordis").is_none());
}

#[test]
fn scoped_components_delta_patch_compaction_across_many_reloads() {
  let svc = TemplateService::new();
  svc.register_template("comp/item.cordis", "<span>v0</span>").unwrap();
  for i in 0..80 {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("<p>p{i}-v0</p>")).unwrap();
  }
  let rc_before = svc.render_context().unwrap();
  // Trigger >64 patched reloads to exercise both delta overlay and compaction threshold
  for i in 0..80 {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("<p>p{i}-v1</p>")).unwrap();
    assert_eq!(svc.render(format!("pages/p{i}.cordis"), &HashMap::new()).unwrap().html, format!("<p>p{i}-v1</p>"));
  }
  let rc_after = svc.render_context().unwrap();
  // Previously captured RenderContext remains valid and unaffected by subsequent delta patches
  let tpl0 = svc.get_by_path("pages/p0.cordis").unwrap();
  assert_eq!(cordis_template::render_to_string(&tpl0, &HashMap::new(), &rc_before).unwrap(), "<p>p0-v1</p>");
  assert_eq!(cordis_template::render_to_string(&tpl0, &HashMap::new(), &rc_after).unwrap(), "<p>p0-v1</p>");
}

#[test]
fn config_schema_validates_render_options_and_limits_in_sync_with_template_config() {
  use cordis_spec::{ConfigObject, ConfigValue};
  use cordis_ssr::{ErrorMode, NoncePolicy, StreamingMode};
  use serde_json::json;

  fn to_config_value(v: &serde_json::Value) -> ConfigValue {
    match v {
      serde_json::Value::Null => ConfigValue::Null,
      serde_json::Value::Bool(b) => ConfigValue::Bool(*b),
      serde_json::Value::Number(n) => n.as_i64().map(ConfigValue::Int).unwrap_or_else(|| ConfigValue::Float(n.as_f64().unwrap())),
      serde_json::Value::String(s) => ConfigValue::String(s.clone()),
      serde_json::Value::Array(arr) => ConfigValue::Array(arr.iter().map(to_config_value).collect()),
      serde_json::Value::Object(map) => {
        let mut obj = ConfigObject::with_capacity(map.len());
        for (k, val) in map {
          obj.insert(k.clone(), to_config_value(val));
        }
        ConfigValue::Object(obj)
      }
    }
  }

  let schema = cordis_template::config_schema();
  let validate = |v: &serde_json::Value| schema.validate(&to_config_value(v));

  // Empty config is valid
  let empty = json!({});
  validate(&empty).unwrap();
  let _empty_cfg: TemplateConfig = serde_json::from_value(empty).unwrap();

  // Full valid config with all limit fields and all 8 render_options subfields
  let full = json!({
    "max_fuel": 50_000,
    "max_depth": 16,
    "max_loop_iterations": 1_000,
    "max_allocations": 2_048,
    "max_artifacts": 128,
    "max_source_bytes": 65_536,
    "max_scoped_per_shard": 32,
    "max_concurrent_renders": 8,
    "render_permit_timeout_ms": 0,
    "render_options": {
      "nonce_policy": "disabled",
      "error_mode": "strict",
      "streaming_mode": "in_order",
      "boundary_timeout_ms": 250,
      "render_timeout_ms": 1_500,
      "max_output_bytes": 1_048_576,
      "max_suspense_boundaries": 16,
      "emit_link_headers": true
    }
  });
  validate(&full).unwrap();
  let cfg: TemplateConfig = serde_json::from_value(full).unwrap();
  assert_eq!(cfg.limits.max_fuel, 50_000);
  assert_eq!(cfg.limits.max_depth, 16);
  assert_eq!(cfg.limits.max_loop_iterations, 1_000);
  assert_eq!(cfg.limits.max_allocations, 2_048);
  assert_eq!(cfg.max_artifacts, 128);
  assert_eq!(cfg.max_source_bytes, 65_536);
  assert_eq!(cfg.max_scoped_per_shard, 32);
  assert_eq!(cfg.max_concurrent_renders, 8);
  assert_eq!(cfg.render_permit_timeout, Duration::ZERO);
  assert_eq!(cfg.render_options.nonce_policy, NoncePolicy::Disabled);
  assert_eq!(cfg.render_options.error_mode, ErrorMode::Strict);
  assert_eq!(cfg.render_options.streaming_mode, StreamingMode::InOrder);
  assert_eq!(cfg.render_options.boundary_timeout, Some(Duration::from_millis(250)));
  assert_eq!(cfg.render_options.render_timeout, Some(Duration::from_millis(1_500)));
  assert_eq!(cfg.render_options.max_output_bytes, Some(1_048_576));
  assert_eq!(cfg.render_options.max_suspense_boundaries, Some(16));
  assert!(cfg.render_options.emit_link_headers);

  // Zero timeouts disable boundary/render timeouts
  let zero_timeouts = json!({
    "render_permit_timeout_ms": 0,
    "render_options": {
      "boundary_timeout_ms": 0,
      "render_timeout_ms": 0,
      "emit_link_headers": false
    }
  });
  validate(&zero_timeouts).unwrap();
  let zero_cfg: TemplateConfig = serde_json::from_value(zero_timeouts).unwrap();
  assert_eq!(zero_cfg.render_options.boundary_timeout, None);
  assert_eq!(zero_cfg.render_options.render_timeout, None);
  assert!(!zero_cfg.render_options.emit_link_headers);

  // Every accepted enum variant/alias passes both schema validation and TemplateConfig deserialization
  for (val, expected) in
    [("per_request", NoncePolicy::PerRequest), ("per-request", NoncePolicy::PerRequest), ("perrequest", NoncePolicy::PerRequest), ("disabled", NoncePolicy::Disabled), ("none", NoncePolicy::Disabled)]
  {
    let payload = json!({ "render_options": { "nonce_policy": val } });
    validate(&payload).unwrap_or_else(|e| panic!("nonce_policy `{val}` should pass schema: {e}"));
    let parsed: TemplateConfig = serde_json::from_value(payload).unwrap();
    assert_eq!(parsed.render_options.nonce_policy, expected);
  }
  for (val, expected) in [("fallback", ErrorMode::Fallback), ("strict", ErrorMode::Strict)] {
    let payload = json!({ "render_options": { "error_mode": val } });
    validate(&payload).unwrap_or_else(|e| panic!("error_mode `{val}` should pass schema: {e}"));
    let parsed: TemplateConfig = serde_json::from_value(payload).unwrap();
    assert_eq!(parsed.render_options.error_mode, expected);
  }
  for (val, expected) in [
    ("out_of_order", StreamingMode::OutOfOrder),
    ("out-of-order", StreamingMode::OutOfOrder),
    ("outoforder", StreamingMode::OutOfOrder),
    ("in_order", StreamingMode::InOrder),
    ("in-order", StreamingMode::InOrder),
    ("inorder", StreamingMode::InOrder),
  ] {
    let payload = json!({ "render_options": { "streaming_mode": val } });
    validate(&payload).unwrap_or_else(|e| panic!("streaming_mode `{val}` should pass schema: {e}"));
    let parsed: TemplateConfig = serde_json::from_value(payload).unwrap();
    assert_eq!(parsed.render_options.streaming_mode, expected);
  }

  // Invalid enum values are rejected
  for (payload, field) in [
    (json!({ "render_options": { "nonce_policy": "static" } }), "nonce_policy"),
    (json!({ "render_options": { "error_mode": "lenient" } }), "error_mode"),
    (json!({ "render_options": { "streaming_mode": "buffered" } }), "streaming_mode"),
  ] {
    let schema_err = validate(&payload).unwrap_err().to_string();
    assert!(schema_err.contains(field), "expected schema error mentioning `{field}`, got: {schema_err}");
    let serde_err = serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string();
    assert!(serde_err.contains("unknown variant") || serde_err.contains("invalid"), "unexpected serde error for `{field}`: {serde_err}");
  }

  // Zero values for positive-only limits are rejected
  for field in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard", "max_concurrent_renders"] {
    let payload = json!({ field: 0 });
    let schema_err = validate(&payload).unwrap_err().to_string();
    assert!(schema_err.contains(field), "expected schema error mentioning `{field}`, got: {schema_err}");
    let serde_err = serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string();
    assert!(serde_err.contains(">= 1") || serde_err.contains("nonzero") || serde_err.contains("zero") || serde_err.contains("at least 1"), "unexpected serde error for zero `{field}`: {serde_err}");
  }
  for field in ["max_output_bytes", "max_suspense_boundaries"] {
    let payload = json!({ "render_options": { field: 0 } });
    let schema_err = validate(&payload).unwrap_err().to_string();
    assert!(schema_err.contains(field), "expected schema error mentioning `{field}`, got: {schema_err}");
    let serde_err = serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string();
    assert!(
      serde_err.contains(">= 1") || serde_err.contains("nonzero") || serde_err.contains("zero") || serde_err.contains("at least 1"),
      "unexpected serde error for zero `render_options.{field}`: {serde_err}"
    );
  }

  // Negative values for non-negative timeout fields are rejected
  for (payload, field) in [
    (json!({ "render_permit_timeout_ms": -1 }), "render_permit_timeout_ms"),
    (json!({ "render_options": { "boundary_timeout_ms": -1 } }), "boundary_timeout_ms"),
    (json!({ "render_options": { "render_timeout_ms": -1 } }), "render_timeout_ms"),
  ] {
    let schema_err = validate(&payload).unwrap_err().to_string();
    assert!(schema_err.contains(field), "expected schema error mentioning `{field}`, got: {schema_err}");
    let serde_err = serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string();
    assert!(serde_err.contains("invalid value") || serde_err.contains("expected u64"), "unexpected serde error for negative `{field}`: {serde_err}");
  }

  // Unknown fields at top level and inside render_options are rejected
  for (payload, field) in [
    (json!({ "unknown_top_level": 1 }), "unknown_top_level"),
    (json!({ "render_options": { "unknown_render_opt": true } }), "unknown_render_opt"),
    (json!({ "render_options": { "emit_link_headers": "yes" } }), "emit_link_headers"),
  ] {
    let schema_err = validate(&payload).unwrap_err().to_string();
    assert!(schema_err.contains(field), "expected schema error mentioning `{field}`, got: {schema_err}");
    let serde_err = serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string();
    assert!(serde_err.contains("unknown field") || serde_err.contains("invalid type"), "unexpected serde error for `{field}`: {serde_err}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn cache_dir_prefix_index_invalidation_and_single_file_no_sibling_eviction() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::{TemplateWatchEviction, TemplateWatchOptions, TemplateWatcher};

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  let (id_c, id_d) = {
    let mut c = cache.write().unwrap();
    let id_c = c.compile_and_insert("a/b/c.cordis", "<p>c</p>").unwrap().id;
    let id_d = c.compile_and_insert("a/b/sub/d.cordis", "<p>d</p>").unwrap().id;
    c.compile_and_insert("a/b2/e.cordis", "<p>e</p>").unwrap();
    c.compile_and_insert("a/other.cordis", "<p>other</p>").unwrap();
    c.compile_and_insert("x/y.cordis", "<p>y</p>").unwrap();
    c.compile_and_insert("/site/abs/p1.cordis", "<p>p1</p>").unwrap();
    c.compile_and_insert("/site/abs/sub/p2.cordis", "<p>p2</p>").unwrap();
    c.compile_and_insert("/site/abs_sibling.cordis", "<p>sib</p>").unwrap();
    // Waiting dependency under a/b/missing.cordis
    c.compile_and_insert("pages/waiter.cordis", "---\nimport M from '../a/b/missing.cordis';\n---\n<M />").unwrap();
    (id_c, id_d)
  };

  let fs_watcher = Arc::new(Watcher::new(url::Url::parse("mem:///site").unwrap(), WatchOptions::default()));
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl = Arc::clone(&events);
  let _w = TemplateWatcher::attach_with_options(
    Arc::clone(&fs_watcher),
    Arc::clone(&cache),
    TemplateWatchOptions::new().with_root_dir("/site").with_eviction(TemplateWatchEviction::Immediate),
    Some(Arc::new(move |inv| ev_cl.lock().unwrap().push(inv))),
  );

  // Directory-prefix invalidation evicts nested children under `a/b` without touching `a/b2`, `a/other`, `x/y`, or `/site/abs/...`
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/a/b").unwrap(), kind: WatchEventKind::RemoveDir });
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 1);
    assert!(evs[0].invalidated.contains(&id_c));
    assert!(evs[0].invalidated.contains(&id_d));
  }
  {
    let r = cache.read().unwrap();
    assert!(r.get_by_path("a/b/c.cordis").is_none());
    assert!(r.get_by_path("a/b/sub/d.cordis").is_none());
    assert!(r.get_by_path("a/b2/e.cordis").is_some(), "prefix boundary must not evict sibling dir a/b2");
    assert!(r.get_by_path("a/other.cordis").is_some());
    assert!(r.get_by_path("x/y.cordis").is_some());
    assert!(r.get_by_path("/site/abs/p1.cordis").is_some());
    assert!(r.get_by_path("/site/abs/sub/p2.cordis").is_some());
  }

  // Absolute directory-prefix invalidation evicts `/site/abs/**` without touching `/site/abs_sibling.cordis`
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/abs").unwrap(), kind: WatchEventKind::RemoveDir });
  {
    let r = cache.read().unwrap();
    assert!(r.get_by_path("/site/abs/p1.cordis").is_none());
    assert!(r.get_by_path("/site/abs/sub/p2.cordis").is_none());
    assert!(r.get_by_path("/site/abs_sibling.cordis").is_some());
  }

  // Single-file WatchEventKind::Any evicts only that file and skips prefix scans (leaves siblings intact)
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///site/a/other.cordis").unwrap(), kind: WatchEventKind::Any });
  let r = cache.read().unwrap();
  assert!(r.get_by_path("a/other.cordis").is_none());
  assert!(r.get_by_path("a/b2/e.cordis").is_some());
  assert!(r.get_by_path("x/y.cordis").is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_on_remove_only_preserves_cache_on_any_and_root_create_dir() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::{TemplateWatchEviction, TemplateWatchOptions, TemplateWatcher};

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    c.compile_and_insert("pages/home.cordis", "<p>home</p>").unwrap();
    c.compile_and_insert("comp/card.cordis", "<div>card</div>").unwrap();
  }
  let fs_watcher = Arc::new(Watcher::new(url::Url::parse("mem:///workspace").unwrap(), WatchOptions::default()));
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl = Arc::clone(&events);
  let _w = TemplateWatcher::attach_with_options(
    Arc::clone(&fs_watcher),
    Arc::clone(&cache),
    TemplateWatchOptions::new().with_root_dir("/workspace/site").with_eviction(TemplateWatchEviction::OnRemoveOnly),
    Some(Arc::new(move |inv| ev_cl.lock().unwrap().push(inv))),
  );

  // Root CreateDir, root Any, template file Any, and subdirectory Any must NOT prematurely evict under OnRemoveOnly
  for (url, kind) in [
    ("mem:///workspace/site", WatchEventKind::CreateDir),
    ("mem:///workspace/site", WatchEventKind::Any),
    ("mem:///workspace/site/pages/home.cordis", WatchEventKind::Any),
    ("mem:///workspace/site/pages", WatchEventKind::Any),
  ] {
    fs_watcher.emit_event(WatchEvent { url: url::Url::parse(url).unwrap(), kind });
  }
  {
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 4, "listener must be notified for root CreateDir and Any events");
    assert!(evs.iter().all(|e| e.invalidated.is_empty()), "OnRemoveOnly must not evict on Any or root CreateDir");
  }
  {
    let r = cache.read().unwrap();
    assert!(r.get_by_path("pages/home.cordis").is_some());
    assert!(r.get_by_path("comp/card.cordis").is_some());
  }

  // RemoveDir still evicts the removed subtree
  fs_watcher.emit_event(WatchEvent { url: url::Url::parse("mem:///workspace/site/pages").unwrap(), kind: WatchEventKind::RemoveDir });
  assert!(cache.read().unwrap().get_by_path("pages/home.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("comp/card.cordis").is_some());
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[test]
fn watcher_rotated_canonical_root_retains_prev_root_for_confinement() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::{TemplateWatchEviction, TemplateWatchOptions, TemplateWatcher};
  use std::os::unix::fs::symlink;

  struct Cleanup(std::path::PathBuf);
  impl Drop for Cleanup {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }
  let base = std::env::temp_dir().join(format!("cordis-tpl-rot-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
  std::fs::create_dir_all(&base).unwrap();
  let _cleanup = Cleanup(base.clone());

  let v1 = base.join("v1");
  let v2 = base.join("v2");
  let outside = base.join("outside");
  std::fs::create_dir_all(v1.join("pages")).unwrap();
  std::fs::create_dir_all(v2.join("pages")).unwrap();
  std::fs::create_dir_all(outside.join("pages")).unwrap();
  let current = base.join("current");
  symlink(&v1, &current).unwrap();
  let v1_canon = std::fs::canonicalize(&v1).unwrap();
  let outside_canon = std::fs::canonicalize(&outside).unwrap();

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  cache.write().unwrap().compile_and_insert("pages/home.cordis", "<p>v1</p>").unwrap();

  let root_url = url::Url::from_directory_path(&current).unwrap();
  let fs_watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_cl = Arc::clone(&events);
  let _w = TemplateWatcher::attach_with_options(
    Arc::clone(&fs_watcher),
    Arc::clone(&cache),
    TemplateWatchOptions::new().with_root_dir(&current).with_eviction(TemplateWatchEviction::Immediate),
    Some(Arc::new(move |inv| ev_cl.lock().unwrap().push(inv))),
  );

  // Rotate `current` symlink from v1 -> v2
  std::fs::remove_file(&current).unwrap();
  symlink(&v2, &current).unwrap();

  // An unrelated path outside both current and previous canonical roots is still dropped
  let outside_url = url::Url::from_file_path(outside_canon.join("pages/home.cordis")).unwrap();
  fs_watcher.emit_event(WatchEvent { url: outside_url, kind: WatchEventKind::Modify });
  assert!(events.lock().unwrap().is_empty());
  assert!(cache.read().unwrap().get_by_path("pages/home.cordis").is_some());

  // An in-flight event emitted under the previous canonical root (`v1`) is NOT dropped after rotation
  let old_root_url = url::Url::from_file_path(v1_canon.join("pages/home.cordis")).unwrap();
  fs_watcher.emit_event(WatchEvent { url: old_root_url, kind: WatchEventKind::Modify });
  assert_eq!(events.lock().unwrap().len(), 1);
  assert!(cache.read().unwrap().get_by_path("pages/home.cordis").is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn buffered_render_and_service_enforce_max_output_bytes() {
  use cordis_template::{TemplateCompiler, render_to_string};

  let tpl = TemplateCompiler::new().compile("<p>0123456789</p>").unwrap();
  let exact_len = "<p>0123456789</p>".len();

  // Exact limit succeeds in render_to_string
  let mut ctx = RenderContext::new();
  ctx.options.max_output_bytes = Some(exact_len);
  assert_eq!(render_to_string(&tpl, &HashMap::new(), &ctx).unwrap(), "<p>0123456789</p>");

  // 1 byte below limit fails in render_to_string
  ctx.options.max_output_bytes = Some(exact_len - 1);
  let err = render_to_string(&tpl, &HashMap::new(), &ctx).expect_err("render_to_string must enforce max_output_bytes");
  assert!(err.to_string().contains("max_output_bytes"), "unexpected error: {err}");

  // TemplateService::render enforces configured render_options.max_output_bytes
  let mut cfg = TemplateConfig::default();
  cfg.render_options.max_output_bytes = Some(exact_len - 1);
  let svc = TemplateService::with_config(cfg);
  svc.register_template("pages/limit.cordis", "<p>0123456789</p>").unwrap();
  let svc_err = svc.render("pages/limit.cordis", &HashMap::new()).expect_err("TemplateService::render must enforce max_output_bytes");
  assert!(svc_err.to_string().contains("max_output_bytes"), "unexpected error: {svc_err}");

  // Exact limit succeeds in TemplateService::render
  let mut ok_cfg = TemplateConfig::default();
  ok_cfg.render_options.max_output_bytes = Some(exact_len);
  let ok_svc = TemplateService::with_config(ok_cfg);
  ok_svc.register_template("pages/limit.cordis", "<p>0123456789</p>").unwrap();
  assert_eq!(ok_svc.render("pages/limit.cordis", &HashMap::new()).unwrap().html, "<p>0123456789</p>");
}

#[test]
fn template_service_buffered_render_enforces_max_output_bytes() {
  let mut cfg = TemplateConfig::default();
  cfg.render_options.max_output_bytes = Some(16);
  let svc = TemplateService::with_config(cfg);
  svc.register_template("pages/msg.cordis", "<p>{msg}</p>").unwrap();

  let ok = svc.render("pages/msg.cordis", &props([("msg", "hello".into())])).unwrap();
  assert_eq!(ok.html, "<p>hello</p>");

  let err = svc.render("pages/msg.cordis", &props([("msg", "0123456789abcdef".into())])).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected max_output_bytes error, got {err:?}");
}

#[tokio::test]
async fn single_async_slot_zero_budget_and_static_output_limit_skip_polling() {
  let tpl = compile(r#"<div>0123456789<slot name="feed" /></div>"#);

  // 1. render_timeout == Duration::ZERO must fail/fallback without polling producer
  let polls_zero = Arc::new(AtomicUsize::new(0));
  let pz = Arc::clone(&polls_zero);
  let mut ctx = RenderContext::new().with_async_slot("feed", move || {
    let pz = Arc::clone(&pz);
    async move {
      pz.fetch_add(1, Ordering::SeqCst);
      Ok("<p>ready</p>".into())
    }
  });
  ctx.options.render_timeout = Some(Duration::ZERO);
  ctx.options.error_mode = cordis_ssr::ErrorMode::Strict;
  let err = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("timed out")), "expected timeout error, got {err:?}");
  assert_eq!(polls_zero.load(Ordering::SeqCst), 0, "zero render_timeout must not poll async slot producer");

  ctx.options.error_mode = cordis_ssr::ErrorMode::Fallback;
  let fb = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap();
  assert!(fb.contains(cordis_ssr::FALLBACK), "Fallback mode with zero budget must emit default FALLBACK, got {fb}");
  assert_eq!(polls_zero.load(Ordering::SeqCst), 0, "zero render_timeout in Fallback mode must not poll producer");

  // 2. Static prefix+suffix already exceeding max_output_bytes must reject before polling producer
  let polls_limit = Arc::new(AtomicUsize::new(0));
  let pl = Arc::clone(&polls_limit);
  let mut lim_ctx = RenderContext::new().with_async_slot("feed", move || {
    let pl = Arc::clone(&pl);
    async move {
      pl.fetch_add(1, Ordering::SeqCst);
      Ok("<p>ready</p>".into())
    }
  });
  lim_ctx.options.max_output_bytes = Some(8);
  let err = render_to_string_async(&tpl, &HashMap::new(), &lim_ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected max_output_bytes error, got {err:?}");
  assert_eq!(polls_limit.load(Ordering::SeqCst), 0, "exceeded static max_output_bytes must not poll async slot producer");
}

#[tokio::test]
async fn template_stream_releases_render_permit_immediately_on_ssr_error() {
  use futures_util::StreamExt as _;
  let mut cfg = TemplateConfig { max_concurrent_renders: 1, ..TemplateConfig::default() };
  cfg.render_options.max_output_bytes = Some(4);
  let svc = TemplateService::with_config(cfg);
  svc.register_template("pages/err.cordis", "<div>hello world</div>").unwrap();

  let mut stream = svc.render_stream("pages/err.cordis", &HashMap::new()).unwrap();

  // While stream has not erred yet, permit is held
  assert!(svc.try_acquire_render_permit().is_err(), "permit must be held while stream is active");

  let mut saw_err = false;
  while let Some(item) = stream.next().await {
    if let Err(e) = item {
      assert!(e.to_string().contains("max output bytes"), "unexpected stream error: {e:?}");
      saw_err = true;
      break;
    }
  }
  assert!(saw_err, "stream must yield SSR output-limit error");

  // Permit must be released immediately on SSR error even BEFORE `stream` is dropped
  assert!(svc.try_acquire_render_permit().is_ok(), "render permit must be released immediately on SSR stream error while stream is still live");
  drop(stream);
}
